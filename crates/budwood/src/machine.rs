//! Runs a loaded program: VM setup, a pool of persistent vCPU worker threads
//! multiplexing guest threads M:N, and the exit loop that turns guest
//! exceptions into system calls, page faults and signals.
//!
//! Threads share the process behind one lock (see [`lx::process`]); a call
//! that sleeps parks its guest thread's register context on its waiter
//! callback and frees the vCPU for another runnable thread. Before a thread
//! returns to the program it acts on its signals, which may enter a
//! handler; a thread sent a signal while it runs on a vCPU is stopped with
//! `hv_vcpus_exit` so that it does. The program ends with the first of
//! `exit_group`, a fatal signal, its last thread's `exit` or a runtime error:
//! that outcome is kept, every worker vCPU is stopped and every sleeping call
//! interrupted.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::Scope;
use std::time::{Duration, Instant};

use hvf::{MemFlags, Reg, Stage2, SysReg, Vcpu, VcpuExit, Vm};
use lx::arch::{esr, sysreg};
use lx::binder::host::HostService;
use lx::cpu::Cpu;
use lx::creds::Credentials;
use lx::errno::Errno;
use lx::exception::{self, SignalAddress, Trap};
use lx::fs::{DatagramService, Follow, IdMap, Root, SocketType, StreamService, Tmpfs};
use lx::kernel::{ExitNotice, ExitStatus, Kernel, PidInUse};
use lx::layout::{HOST_PAGE_SIZE, KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
use lx::loader::LoadError;
use lx::mem::{GuestRam, OutOfMemory};
use lx::mm::{AddressSpace, FaultOutcome, Flush, SegvCode};
use lx::network::Network;
use lx::process::{ExecArgs, Identity, Process, Tid};
use lx::shared::{IpaMapper, WindowSpace};
use lx::sigframe::UserRegs;
use lx::signal::Signal;
use lx::syscall::{
    self, Block, Delivery, ExternalSignal, Fault, NewProcess, NewThread, SignalOutcome,
    SyscallError, SyscallResult,
};
use lx::vendor::Vendor;
use lx::wait::Waiter;

use crate::bpfloader::PERMISSIONS;
use crate::clipboard;
use crate::init::{Request, Services};
use crate::lmkd::{Apps, Pressure, Victim};
use crate::names::{self, Names};
use crate::priority;
use crate::properties::PropertyService;
use crate::scheduler::{Ready, Scheduler, ThreadContext};
use crate::shim;
use crate::text;

/// How to run the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Guest RAM in bytes.
    pub ram_size: u64,
    /// Print every system call to stderr.
    pub trace: bool,
    /// Return `ENOSYS` for unimplemented system calls instead of stopping.
    pub permissive: bool,
    /// Give the program `/dev/null` as its standard streams, as Android's
    /// init gives a service, instead of budwood's own.
    pub null_stdio: bool,
    /// Let programs use the Mac's network, but for the Mac itself, of which
    /// they reach only these addresses. Without it there is no network.
    pub network: Option<Vec<SocketAddr>>,
}

/// A socket made for the program as Android's init makes a service's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitSocket {
    /// Its name: it is bound at `/dev/socket/<name>`.
    pub name: String,
    /// Its type.
    pub kind: SocketType,
}

impl InitSocket {
    /// The permissions init's services ask of their sockets.
    const MODE: u32 = 0o660;
    /// Whose they are: root's and system's, as Zygote's is.
    const OWNER: (u32, u32) = (0, 1000);

    /// Where it is bound in the guest.
    pub fn path(&self) -> Vec<u8> {
        format!("/dev/socket/{}", self.name).into_bytes()
    }

    /// The environment variable naming its descriptor: as init's
    /// `PublishSocket` and Bionic's `android_get_control_socket` spell it,
    /// with what isn't a letter or digit as `_`.
    pub fn variable(&self) -> String {
        let name: String = self
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("ANDROID_SOCKET_{name}")
    }
}

/// What the Mac's CPUs can do, which programs run on themselves.
fn mac_cpu() -> Cpu {
    static CPU: OnceLock<Cpu> = OnceLock::new();
    *CPU.get_or_init(|| Cpu::new(|name| lx::system_number(name) == Some(1)))
}

/// What to run, and where.
#[derive(Debug)]
pub struct Launch<'a> {
    /// The host directory that is the guest's `/`.
    pub root: &'a Path,
    /// The guest's starting directory.
    pub cwd: &'a [u8],
    /// The program's guest path.
    pub program: &'a [u8],
    /// `argv`, including `argv[0]`.
    pub args: &'a [Vec<u8>],
    /// `envp`.
    pub env: &'a [Vec<u8>],
    /// Process and user IDs.
    pub ids: Identity,
    /// The process group and session the program starts in.
    pub session: (u32, u32),
    /// How host file owners appear in the guest.
    pub owners: IdMap,
    /// Read-only files to provide at these guest paths.
    pub provided: Vec<(Vec<u8>, Arc<[u8]>)>,
    /// Services taking the datagrams sent to these socket paths.
    pub services: Vec<(Vec<u8>, Arc<dyn DatagramService>)>,
    /// Services taking the connections made to these socket paths.
    pub connection_services: Vec<(Vec<u8>, Arc<dyn StreamService>)>,
    /// Sockets to make for the program, as init would.
    pub sockets: Vec<InitSocket>,
    /// File systems to mount before the program starts, at guest paths.
    pub tmpfs: Vec<(Vec<u8>, Arc<Tmpfs>)>,
    /// Host directories to bind at guest paths before the program starts,
    /// after the file systems, as `mount --bind` does.
    pub binds: Vec<(Vec<u8>, PathBuf)>,
    /// Views of Android's shared storage, in the same way, which every app
    /// may pass through to its own folder.
    pub shared_storage: Vec<crate::android::SharedView>,
    /// What apps see it as, which Android's media service keeps.
    pub shared_system: Arc<lx::fuse::FileSystem>,
    /// Whether to mount the control groups, as Android's init does.
    pub cgroups: bool,
    /// The group that sees every process in `/proc`, if others see only
    /// those they may trace.
    pub sees_processes: Option<u32>,
    /// Binder services budwood answers, by the name servicemanager gives
    /// them.
    pub binder_services: Vec<(String, Arc<dyn HostService>)>,
    /// Android's property service, with its area, if the system has one.
    pub properties: Option<PropertyService>,
    /// The BPF objects to pin before the program starts, as Android's
    /// loader would have.
    pub bpf: Vec<crate::bpfloader::Ready>,
    /// What answers the calls of the vendor's libraries, if there are any.
    pub vendor: Option<Arc<dyn Vendor>>,
    /// The input devices.
    pub inputs: Vec<Arc<lx::input::Device>>,
    /// What says what the keyboard types, if there is one.
    pub keyboard: Option<Arc<crate::input::Inputs>>,
    /// The bytes `AT_RANDOM` points to.
    pub random: [u8; 16],
    /// Init's services, which control messages start and stop, if the
    /// system has them.
    pub init_services: Option<Arc<Services>>,
    /// The speaker audioserver plays through, if it runs.
    pub audio: Option<Arc<crate::audio_hal::Module>>,
    /// The sensors system_server listens to, if it may run.
    pub sensors: Option<Arc<crate::sensors::Sensors>>,
    /// How important Android says its apps are, to end some when the Mac runs
    /// short of memory.
    pub apps: Arc<Apps>,
}

/// Mounts the control groups in `root`, where and with the owner and mode
/// Android's `cgroups.json` has them, and makes the two groups init makes
/// there for the system's processes and the apps'.
fn mount_cgroups(kernel: &Kernel, root: &Root, owners: IdMap) -> Result<(), Errno> {
    use std::os::unix::fs::PermissionsExt as _;
    const AT: &[u8] = b"/sys/fs/cgroup";
    const SYSTEM: u32 = 1000;
    let fs = kernel.cgroups().file_system()?;
    for group in ["", "system", "apps"] {
        let host = fs.host().join(group);
        if !group.is_empty() {
            std::fs::create_dir(&host).map_err(|e| Errno::from_io(&e))?;
            kernel.cgroups().made_directory(&host)?;
        }
        lx::fs::chown_path(owners, &host, SYSTEM, SYSTEM)?;
        std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o775))
            .map_err(|e| Errno::from_io(&e))?;
    }
    root.mount(AT, fs.host().to_path_buf(), Some(fs));
    Ok(())
}

/// How the program ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It called `exit` or `exit_group`.
    Exited(u8),
    /// It was killed by a signal.
    Signaled {
        /// The signal.
        signal: Signal,
        /// What caused it, with addresses.
        detail: String,
        /// The message the program recorded before aborting, if any.
        abort_message: Option<String>,
    },
}

impl Outcome {
    /// Killed by `signal`; the abort message is filled in on the way out.
    fn signaled(signal: Signal, detail: String) -> Self {
        Self::Signaled {
            signal,
            detail,
            abort_message: None,
        }
    }
}

/// Why the runtime could not run the program to completion.
#[derive(Debug)]
pub enum RunError {
    /// Setting up guest memory failed.
    Memory(io::Error),
    /// The root or working directory is unusable.
    Root(Errno),
    /// The program could not be loaded.
    Load {
        /// Its guest path.
        program: String,
        /// Why.
        error: LoadError,
    },
    /// Hypervisor.framework refused an operation.
    Hypervisor(hvf::Error),
    /// The program made a system call the runtime cannot perform (strict
    /// mode).
    Syscall {
        /// The call number.
        number: u64,
        /// Its arguments.
        args: [u64; 6],
        /// The program counter after the `svc`.
        pc: u64,
        /// What is missing.
        error: SyscallError,
    },
    /// Guest RAM ran out.
    OutOfMemory,
    /// The vCPU stopped in a way that indicates a runtime bug.
    Internal(String),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(e) => write!(f, "cannot allocate guest memory: {e}"),
            Self::Root(errno) => write!(f, "cannot use the root or working directory: {errno:?}"),
            Self::Load { program, error } => write!(f, "cannot load {program}: {error}"),
            Self::Hypervisor(e) => write!(f, "hypervisor: {e}"),
            Self::Syscall {
                number,
                args,
                pc,
                error,
            } => {
                let name = syscall::name(*number).unwrap_or("unknown");
                write!(
                    f,
                    "system call {name} ({number}) {error}, called at pc {pc:#x} with args {args:#x?}; \
                     rerun with --permissive to return ENOSYS instead"
                )
            }
            Self::OutOfMemory => write!(f, "guest RAM exhausted (raise it with --memory)"),
            Self::Internal(what) => write!(f, "internal error: {what}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<hvf::Error> for RunError {
    fn from(e: hvf::Error) -> Self {
        Self::Hypervisor(e)
    }
}

impl From<OutOfMemory> for RunError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

/// Loads the program and runs it to completion.
pub fn run(config: &Config, launch: &Launch<'_>) -> Result<Outcome, RunError> {
    // Declaration order is drop order in reverse: the VM is destroyed (each
    // vCPU with its thread, before that) before the memory it maps is
    // released.
    let shim_memory = GuestRam::new(KERNEL_BASE, KERNEL_SIZE).map_err(RunError::Memory)?;
    shim_memory.write(KERNEL_BASE, &shim::assemble());

    let kernel = Kernel::new();
    let ram = Arc::new(GuestRam::new(RAM_IPA_BASE, config.ram_size).map_err(RunError::Memory)?);
    let mm = address_space(&ram)?;
    // A permanent shim-only page table that outlives every worker vCPU, so
    // newly spawned workers can safely boot their MMU even if the process that
    // spawned them exits or calls `execve` before the worker starts.
    // Its ASID is 0, which no process gets.
    let boot_mm = address_space(&ram)?;
    let boot_ttbr = boot_mm.translation_table_base();
    for (path, contents) in &launch.provided {
        kernel.provide_file(path, Arc::clone(contents));
    }
    for device in &launch.inputs {
        kernel.add_input(Arc::clone(device));
    }
    let at = crate::input::DIRECTORY.as_bytes();
    if let Some(keyboard) = &launch.keyboard
        && let Some((_, directory)) = launch.tmpfs.iter().find(|(path, _)| path == at)
    {
        keyboard.attach(&kernel, launch.root, directory.host());
    }
    if let Some(reachable) = &config.network {
        let permissions = |pin: &crate::bpfloader::Ready| pin.map(PERMISSIONS).cloned();
        let network = Network::new(reachable.clone());
        kernel.set_network(match launch.bpf.iter().find_map(permissions) {
            Some(permissions) => network.with_permissions(permissions),
            None => network,
        });
        kernel.serve_streams(names::SOCKET_PATH, Arc::new(Names::default()));
    }
    if let Some(group) = launch.sees_processes {
        kernel.hide_processes(group);
    }
    if let Some(vendor) = &launch.vendor {
        kernel.set_vendor(Arc::clone(vendor));
    }
    for (path, service) in &launch.services {
        kernel.serve_datagrams(path, Arc::clone(service));
    }
    for (path, service) in &launch.connection_services {
        kernel.serve_streams(path, Arc::clone(service));
    }
    if !launch.inputs.is_empty() {
        text::follow(|interface, codes, ear| kernel.overhear_binder(interface, codes, ear));
        clipboard::follow(|interface, codes, ear| kernel.overhear_binder(interface, codes, ear));
    }
    for (name, service) in &launch.binder_services {
        kernel.serve_binder(name, Arc::clone(service));
    }
    if let Some(audio) = &launch.audio {
        audio.attach(&kernel);
    }
    if let Some(sensors) = &launch.sensors {
        sensors.attach(&kernel);
    }
    if let Some(properties) = &launch.properties {
        properties
            .attach(&kernel)
            .map_err(|e| RunError::Internal(format!("cannot serve the property area: {e:?}")))?;
    }
    let root = Root::new(launch.root).with_ids(launch.owners);
    for (at, tmpfs) in &launch.tmpfs {
        root.mount(at, tmpfs.host().to_path_buf(), Some(Arc::clone(tmpfs)));
    }
    if launch.cgroups {
        mount_cgroups(&kernel, &root, launch.owners)
            .map_err(|errno| RunError::Internal(format!("cannot make the cgroups: {errno:?}")))?;
    }
    for (at, host) in &launch.binds {
        root.mount(at, host.clone(), None);
    }
    for view in &launch.shared_storage {
        let (host, owner) = (view.host.clone(), crate::vold::MEDIA_RW);
        if view.kept {
            root.mount_kept(&view.at, host, owner, Arc::clone(&launch.shared_system));
        } else {
            root.mount_passable(&view.at, host, owner);
        }
    }
    for pin in &launch.bpf {
        pin.pin(&kernel, launch.owners)
            .map_err(|e| RunError::Internal(format!("cannot pin a BPF object: {e}")))?;
    }
    let _in_use = claim_root(launch.root, &root);
    if let (Some(properties), Some(services)) = (&launch.properties, &launch.init_services) {
        properties.control(Arc::clone(services));
    }
    let mut process =
        Process::new(&kernel, mm, launch.ids, root.clone(), launch.cwd).map_err(RunError::Root)?;
    if config.null_stdio {
        process.null_stdio().map_err(|errno| {
            RunError::Internal(format!("cannot open /dev/null for the program: {errno:?}"))
        })?;
    }
    let (pgid, sid) = launch.session;
    process.set_session(pgid, sid);
    for limit in launch.init_services.iter().flat_map(|s| s.limits()) {
        process
            .set_limit(limit.resource, limit.soft, limit.hard)
            .map_err(|errno| RunError::Internal(format!("cannot set a limit: {errno:?}")))?;
    }
    let mut env = launch.env.to_vec();
    for socket in &launch.sockets {
        let fd = process
            .bind_init_socket(
                &socket.path(),
                socket.kind,
                InitSocket::MODE,
                InitSocket::OWNER,
                false,
            )
            .map_err(|errno| {
                RunError::Internal(format!("cannot make socket {}: {errno:?}", socket.name))
            })?;
        env.push(format!("{}={fd}", socket.variable()).into_bytes());
    }
    let first_env = launch.env;
    let exec = ExecArgs {
        args: launch.args,
        env: &env,
        cpu: mac_cpu(),
        random: launch.random,
    };
    let loaded = process
        .execve(launch.program, &exec)
        .map_err(|error| RunError::Load {
            program: String::from_utf8_lossy(launch.program).into_owned(),
            error,
        })?;
    // No vCPU has run, so nothing can hold a stale translation.
    if let Some(flush) = process.mm.take_flush_request(0) {
        process.mm.finish_flush(flush);
    }
    let root_pid = process.ids().pid;
    let process = kernel
        .add(process)
        .map_err(|PidInUse(pid)| RunError::Internal(format!("process {pid} already exists")))?;

    let vm = Vm::new()?;
    map_guest_memory(&vm, lock(&process).mm.ram(), &shim_memory)?;
    let window_space = WindowSpace::new(Box::new(Windows(vm.stage2())));
    window_space.use_above_ram(config.ram_size);
    lock(&process)
        .mm
        .set_window_space(Arc::clone(&window_space));
    let processes = Mutex::new(HashMap::from([(root_pid, Arc::clone(&process))]));
    // Declared after the VM, so dropped before it.
    let windows = CloseWindows(window_space);
    let ipa_bits = Vm::default_ipa_bits()?;
    let host_cpus = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    let vcpu_cap = usize::try_from(Vm::max_vcpu_count()?).unwrap_or(usize::MAX);
    let scheduler = Scheduler::new(host_cpus.min(vcpu_cap).clamp(1, shim::MAX_TRAP_SLOTS));
    let main_regs = Box::new(UserRegs {
        pc: loaded.entry,
        sp: loaded.stack_pointer,
        pstate: sysreg::SPSR_EL0T,
        ..UserRegs::default()
    });
    scheduler.add_thread(Ready::Run(ThreadContext {
        pid: root_pid,
        tid: root_pid,
        exec_gen: 0,
        process: Arc::clone(&process),
        regs: main_regs,
        tpidr_el0: 0,
        urgent: false,
    }));
    let shared = Shared {
        config,
        vm: &vm,
        shim_memory: &shim_memory,
        kernel: &kernel,
        root_pid,
        processes: &processes,
        tcr: sysreg::tcr_el1(sysreg::ips_for_ipa_bits(ipa_bits).ok_or_else(|| {
            RunError::Internal(format!("unexpected IPA size of {ipa_bits} bits"))
        })?),
        boot_ttbr,
        scheduler,
        outcome: Mutex::new(None),
        warned: Mutex::new(HashSet::new()),
        init: Init {
            services: launch.init_services.as_deref(),
            apps: &launch.apps,
            properties: launch.properties.as_ref(),
            ram: &ram,
            root,
            window_space: &windows.0,
            env: first_env,
            random: launch.random,
        },
    };
    // The calling thread serves as worker 0; `clone` spawns more workers up to
    // the pool cap, and one timer thread drives deadlines and preemption.
    std::thread::scope(|scope| {
        let timer_shared = &shared;
        let timer = std::thread::Builder::new()
            .name("budwood-timer".into())
            .spawn_scoped(scope, move || {
                // It gives threads their turns, and mostly sleeps.
                priority::in_time();
                let _guard = PanicGuard(timer_shared);
                timer_shared.scheduler.run_timer(timer_shared.vm);
                timer_shared.kernel.alarms().close();
            });
        if let Err(error) = timer {
            shared.finish(Err(RunError::Internal(format!(
                "cannot start scheduler timer: {error}"
            ))));
            return;
        }
        let alarm_shared = &shared;
        let alarms = std::thread::Builder::new()
            .name("budwood-alarms".into())
            .spawn_scoped(
                scope,
                priority::kept(move || {
                    let _guard = PanicGuard(alarm_shared);
                    alarm_shared.send_alarms();
                }),
            );
        if let Err(error) = alarms {
            shared.finish(Err(RunError::Internal(format!(
                "cannot start the thread for alarms: {error}"
            ))));
            return;
        }
        if let Some(services) = shared.init.services {
            let init_shared = &shared;
            let init = std::thread::Builder::new()
                .name("budwood-init".into())
                .spawn_scoped(
                    scope,
                    priority::kept(move || {
                        let _guard = PanicGuard(init_shared);
                        serve_services(init_shared, scope, services);
                    }),
                );
            if let Err(error) = init {
                shared.finish(Err(RunError::Internal(format!(
                    "cannot start init's services: {error}"
                ))));
                return;
            }
        }
        run_worker(&shared, scope, 0);
    });

    let outcome = shared
        .outcome
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let mut outcome = outcome.unwrap_or_else(|| {
        Err(RunError::Internal(
            "every thread stopped without an outcome".into(),
        ))
    })?;
    if let Outcome::Signaled { abort_message, .. } = &mut outcome {
        *abort_message = lock(&process).abort_message();
    }
    Ok(outcome)
}

/// `flock`'s exclusive lock, if no one else holds the file's.
const TRY_EXCLUSIVE: libc::c_int = libc::LOCK_EX | libc::LOCK_NB;

/// Says that this budwood uses the root at `root_path`, until what it gives
/// is dropped, and has `/dev/socket` start afresh if no other uses it now:
/// another's sockets there are not stale.
fn claim_root(root_path: &Path, root: &Root) -> Option<std::fs::File> {
    let claim = std::fs::File::open(root_path).ok()?;
    let lock = |operation| {
        // SAFETY: flock has no memory-safety preconditions.
        unsafe { libc::flock(claim.as_raw_fd(), operation) == 0 }
    };
    // Each user of the root holds the lock shared, so only one alone there
    // gets it to itself. Others then wait here until it has cleaned.
    if lock(TRY_EXCLUSIVE) {
        clean_dev_socket(root_path, root);
    }
    lock(libc::LOCK_SH);
    Some(claim)
}

/// Removes stale Unix socket files left under `/dev/socket` by earlier runs
/// of a rooted guest (matching Android's init starting with a fresh tmpfs for
/// `/dev/socket`). Non-socket entries and the host root `/` are never touched.
fn clean_dev_socket(root_path: &Path, root: &Root) {
    if root_path == Path::new("/") {
        return;
    }
    let Ok(resolved) = root.resolve(b"/", b"/dev/socket", Follow::No) else {
        return;
    };
    let Ok(meta) = std::fs::symlink_metadata(&resolved.host) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&resolved.host) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_socket()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn map_guest_memory(vm: &Vm, ram: &GuestRam, shim: &GuestRam) -> Result<(), RunError> {
    let size =
        |region: &GuestRam| usize::try_from(region.len()).expect("mapped regions fit in usize");
    let rwx = MemFlags::READ | MemFlags::WRITE | MemFlags::EXEC;
    // SAFETY: `run` declares both regions before the VM, so they outlive it,
    // and `GuestRam` regions are 16 KiB aligned.
    unsafe { vm.map(ram.host_base(), ram.ipa_base(), size(ram), rwx) }?;
    // SAFETY: as above.
    unsafe { vm.map(shim.host_base(), shim.ipa_base(), size(shim), rwx) }?;
    Ok(())
}

/// Puts windows on shared files into the VM.
#[derive(Debug)]
struct Windows(Stage2);

impl IpaMapper for Windows {
    unsafe fn map(
        &self,
        host: NonNull<u8>,
        ipa: u64,
        len: u64,
        writable: bool,
    ) -> Result<(), Errno> {
        let mut flags = MemFlags::READ | MemFlags::EXEC;
        if writable {
            flags = flags | MemFlags::WRITE;
        }
        let len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
        // SAFETY: the caller keeps the host memory mapped until `unmap`.
        unsafe { self.0.map(host, ipa, len, flags) }.map_err(|_| Errno::ENOMEM)
    }

    fn unmap(&self, ipa: u64, len: u64) {
        let len = usize::try_from(len).expect("it was mapped");
        let unmapped = self.0.unmap(ipa, len);
        debug_assert!(unmapped.is_ok(), "{unmapped:?}");
    }
}

/// Takes every window out of the VM when dropped, while the VM still exists:
/// the stage-2 handle must not outlive it.
struct CloseWindows(Arc<WindowSpace>);

impl Drop for CloseWindows {
    fn drop(&mut self) {
        self.0.shut_down();
    }
}

/// Locks a mutex, even one a panicking thread held: the runtime then stops,
/// and it only reads what it needs to report.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// `si_code` values for memory faults (`include/uapi/asm-generic/siginfo.h`).
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const BUS_ADRERR: i32 = 2;

/// What every worker thread of the running VM shares.
struct Shared<'a> {
    config: &'a Config,
    vm: &'a Vm,
    /// Host backing for the EL1 shim page and its per-vCPU [`shim::TrapSlot`]s.
    shim_memory: &'a GuestRam,
    kernel: &'a Arc<Kernel>,
    /// The initial process ID: when it exits, the VM exits with its outcome.
    root_pid: u32,
    /// Every live process in the VM, kept alive while its threads run.
    processes: &'a Mutex<HashMap<u32, Arc<Mutex<Process>>>>,
    /// `TCR_EL1`, the same for every vCPU.
    tcr: u64,
    /// Permanent shim-only `TTBR0_EL1` used to boot every worker vCPU.
    boot_ttbr: u64,
    /// M:N thread scheduler, running vCPU registry, and deadline/preempt timer.
    scheduler: Arc<Scheduler>,
    /// How the program ended: the first outcome wins.
    outcome: Mutex<Option<Result<Outcome, RunError>>>,
    /// System calls already warned about in permissive mode.
    warned: Mutex<HashSet<u64>>,
    /// What starting init's services takes.
    init: Init<'a>,
}

/// What starting one of init's services takes: the first process's RAM,
/// mounts and environment, and where the services' state is kept.
struct Init<'a> {
    services: Option<&'a Services>,
    apps: &'a Apps,
    properties: Option<&'a PropertyService>,
    ram: &'a Arc<GuestRam>,
    root: Root,
    window_space: &'a Arc<WindowSpace>,
    env: &'a [Vec<u8>],
    random: [u8; 16],
}

impl Shared<'_> {
    fn stopping(&self) -> bool {
        self.scheduler.is_stopping()
    }

    /// Ends the VM with `result`, unless it has already ended: stops every
    /// worker vCPU and interrupts every sleeping call in every process. Must
    /// not be called with any process lock held.
    fn finish(&self, result: Result<Outcome, RunError>) {
        {
            let mut outcome = lock(&self.outcome);
            if outcome.is_some() {
                return;
            }
            *outcome = Some(result);
        }
        self.kernel.alarms().close();
        // Mark stopping and stop every worker vCPU before waking sleepers so
        // woken callbacks drop cleanly instead of re-entering the run queue.
        if let Err(error) = self.scheduler.stop(self.vm) {
            // Best effort: the outcome is already decided.
            let _ = writeln!(
                io::stderr(),
                "budwood: cannot stop the other threads: {error}"
            );
        }
        let live: Vec<Arc<Mutex<Process>>> = lock(self.processes).values().cloned().collect();
        for process in live {
            lock(&process).interrupt_all();
        }
    }

    /// Handles the exit of process `pid` with `outcome`. If `pid` is the root
    /// process, returns `Some(outcome)` to end the VM; otherwise stops all
    /// remaining threads of the child process, records its zombie status in the
    /// kernel, delivers its exit signal (`SIGCHLD`) to its parent, and returns
    /// `None`. Must not be called with any process lock held.
    fn handle_process_exit(
        &self,
        pid: u32,
        outcome: Outcome,
        caller: Option<Tid>,
    ) -> Result<Option<Outcome>, RunError> {
        if pid == self.root_pid {
            return Ok(Some(outcome));
        }
        let Some(process) = lock(self.processes).remove(&pid) else {
            return Ok(None);
        };
        if let Some(index) = self.init.services.and_then(|s| s.exited(pid)) {
            self.set_status(index, "stopped");
        }
        self.scheduler.stop_process(self.vm, pid, caller)?;
        {
            let mut process = lock(&process);
            process.interrupt_all();
            // Before the exit is recorded, as Linux closes an exiting
            // process's files before telling its parent: other references
            // to the process may outlive this one.
            process.close_files();
        }
        // Dropping `process` releases only this child's own window references
        // without shutting down the VM's shared `WindowSpace`.
        drop(process);
        let status = match outcome {
            Outcome::Exited(code) => ExitStatus::Exited(code),
            Outcome::Signaled { signal, .. } => ExitStatus::Signaled(signal),
        };
        let told = self.tell_parent(pid, |kernel| kernel.record_exit(pid, status));
        self.kernel.end_tracing(pid);
        told
    }

    /// Stops every thread of process `pid` until `SIGCONT`, records the stop
    /// transition in the kernel, and notifies its parent (unless `SA_NOCLDSTOP`).
    /// Must not be called with any process lock held.
    fn handle_process_stop(
        &self,
        pid: u32,
        signal: Signal,
        caller: Option<Tid>,
    ) -> Result<Option<Outcome>, RunError> {
        self.scheduler.stop_job(self.vm, pid, caller)?;
        self.tell_parent(pid, |kernel| kernel.record_stop(pid, signal))
    }

    /// Resumes every stopped thread of process `pid` on `SIGCONT`, records the
    /// continue transition in the kernel, and notifies its parent (unless
    /// `SA_NOCLDSTOP`). Must not be called with any process lock held.
    fn handle_process_continue(&self, pid: u32) -> Result<Option<Outcome>, RunError> {
        self.scheduler.continue_job(pid);
        self.tell_parent(pid, |kernel| kernel.record_continue(pid))
    }

    /// Records what became of process `pid` with `record`, and sends its
    /// parent the signal for it.
    fn tell_parent(
        &self,
        pid: u32,
        record: impl FnOnce(&Kernel) -> Option<ExitNotice>,
    ) -> Result<Option<Outcome>, RunError> {
        let Some(told) = self.kernel.tell_parent(pid, record) else {
            return Ok(None);
        };
        self.scheduler.kick_threads(self.vm, &told.kicks)?;
        self.apply_signal_outcome(told.pid, told.outcome)
    }

    fn apply_signal_outcome(
        &self,
        pid: u32,
        outcome: SignalOutcome,
    ) -> Result<Option<Outcome>, RunError> {
        match outcome {
            SignalOutcome::Delivered => Ok(None),
            SignalOutcome::Killed(sig) => self.handle_process_exit(
                pid,
                Outcome::signaled(sig, format!("killed by {}", sig.name())),
                None,
            ),
            SignalOutcome::Stopped(sig) => self.handle_process_stop(pid, sig, None),
            SignalOutcome::Continued => self.handle_process_continue(pid),
        }
    }

    /// Sends processes signals as their timers go off, until the VM ends.
    fn send_alarms(&self) {
        while let Some(due) = self.kernel.alarms().next_due() {
            match self.deliver_external_signal(&ExternalSignal::alarm(&due)) {
                Ok(None) => {}
                Ok(Some(outcome)) => self.finish(Ok(outcome)),
                Err(error) => self.finish(Err(error)),
            }
        }
    }

    /// Has the running threads of process `pid` leave their vCPUs, which
    /// makes them see what was written to its memory from outside: a page
    /// may have moved.
    fn renew_memory(&self, pid: u32) -> Result<(), RunError> {
        let Some(process) = self.kernel.process(pid) else {
            return Ok(());
        };
        let threads = lock(&process).thread_ids();
        self.scheduler.kick_threads(self.vm, &threads)?;
        Ok(())
    }

    /// Delivers a cross-process signal to every target process (caller must not
    /// hold any process lock).
    fn deliver_external_signal(&self, ext: &ExternalSignal) -> Result<Option<Outcome>, RunError> {
        for &target_pid in &ext.targets {
            let Some(target_arc) = self.kernel.process(target_pid) else {
                continue;
            };
            let (outcome, kicks) = {
                let mut target = lock(&target_arc);
                let outcome = ext.deliver(&mut target);
                let kicks = target.take_kicks();
                (outcome, kicks)
            };
            self.scheduler.kick_threads(self.vm, &kicks)?;
            if let Some(root_outcome) = self.apply_signal_outcome(target_pid, outcome)? {
                return Ok(Some(root_outcome));
            }
        }
        Ok(None)
    }
}

/// Reads a thread's user registers, which the vCPU holds in `ELR_EL1`
/// (pc), `SPSR_EL1` (pstate) and `SP_EL0` while the shim runs.
fn read_user_regs(vcpu: &Vcpu<'_>) -> Result<UserRegs, hvf::Error> {
    let mut regs = UserRegs::default();
    for (n, value) in (0u8..).zip(regs.x.iter_mut()) {
        *value = vcpu.reg(Reg::x(n))?;
    }
    for (n, value) in (0u8..).zip(regs.v.iter_mut()) {
        *value = vcpu.simd_fp_reg(n)?;
    }
    regs.fpcr = vcpu.reg(Reg::FPCR)?;
    regs.fpsr = vcpu.reg(Reg::FPSR)?;
    regs.sp = vcpu.sys_reg(SysReg::SP_EL0)?;
    regs.pc = vcpu.sys_reg(SysReg::ELR_EL1)?;
    regs.pstate = vcpu.sys_reg(SysReg::SPSR_EL1)?;
    Ok(regs)
}

/// Writes back what [`read_user_regs`] read.
fn write_user_regs(vcpu: &mut Vcpu<'_>, regs: &UserRegs) -> Result<(), hvf::Error> {
    for (n, &value) in (0u8..).zip(&regs.x) {
        vcpu.set_reg(Reg::x(n), value)?;
    }
    for (n, &value) in (0u8..).zip(&regs.v) {
        vcpu.set_simd_fp_reg(n, value)?;
    }
    vcpu.set_reg(Reg::FPCR, regs.fpcr)?;
    vcpu.set_reg(Reg::FPSR, regs.fpsr)?;
    vcpu.set_sys_reg(SysReg::SP_EL0, regs.sp)?;
    vcpu.set_sys_reg(SysReg::ELR_EL1, regs.pc)?;
    vcpu.set_sys_reg(SysReg::SPSR_EL1, regs.pstate)?;
    Ok(())
}

/// Configures a worker's persistent vCPU before booting its MMU via `shim::BOOT`.
fn configure_worker_vcpu(
    vcpu: &mut Vcpu<'_>,
    shared: &Shared<'_>,
    slot_id: usize,
) -> Result<(), RunError> {
    let common = [
        (SysReg::VBAR_EL1, KERNEL_BASE + shim::VECTORS_OFFSET),
        (SysReg::MAIR_EL1, sysreg::MAIR_EL1),
        (SysReg::TCR_EL1, shared.tcr),
        (SysReg::TTBR0_EL1, shared.boot_ttbr),
        (SysReg::TTBR1_EL1, 0),
        (SysReg::CPACR_EL1, sysreg::CPACR_EL1_FP_ENABLED),
        (SysReg::CNTKCTL_EL1, sysreg::CNTKCTL_EL1_EL0_COUNTERS),
        (SysReg::SCTLR_EL1, sysreg::sctlr_el1(false)),
        (SysReg::SP_EL1, shim::trap_slot_guest_addr(slot_id)),
        (SysReg::ELR_EL1, 0),
        (SysReg::SPSR_EL1, sysreg::SPSR_EL0T),
        (SysReg::SP_EL0, 0),
        (SysReg::TPIDR_EL0, 0),
    ];
    for (reg, value) in common {
        vcpu.set_sys_reg(reg, value)?;
    }
    // The boot code installs SCTLR_EL1 from x0, clears x0, and exits via
    // VECTOR_BOOT_DONE right before `eret`.
    vcpu.set_reg(Reg::x(0), sysreg::sctlr_el1(true))?;
    vcpu.set_reg(Reg::PC, KERNEL_BASE + shim::BOOT_OFFSET)?;
    vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
    Ok(())
}

/// Ends the program if a runtime thread panics, so that the others stop
/// instead of running on without it.
struct PanicGuard<'a>(&'a Shared<'a>);

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0
                .finish(Err(RunError::Internal("a runtime thread panicked".into())));
        }
    }
}

/// Runs a persistent vCPU worker on the calling host thread until the program
/// ends or every guest thread exits.
fn run_worker<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    slot_id: usize,
) {
    let _guard = PanicGuard(shared);
    match drive_worker(shared, scope, slot_id) {
        Ok(Some(outcome)) => shared.finish(Ok(outcome)),
        Ok(None) => {}
        Err(error) => shared.finish(Err(error)),
    }
}

/// Runs `shim::BOOT` so the MMU is enabled and `x0` is zeroed before the vCPU
/// is registered for cross-thread kicks.
fn boot_vcpu(vcpu: &mut Vcpu<'_>) -> Result<(), RunError> {
    match vcpu.run()? {
        VcpuExit::Exception { syndrome, .. }
            if esr::ec(syndrome) == esr::EC_HVC64
                && esr::hvc_immediate(syndrome) == shim::VECTOR_BOOT_DONE =>
        {
            Ok(())
        }
        other => Err(RunError::Internal(format!(
            "unexpected exit during vCPU boot: {other:?}"
        ))),
    }
}

fn drive_worker<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    slot_id: usize,
) -> Result<Option<Outcome>, RunError> {
    let mut vcpu = Vcpu::new(shared.vm)?;
    configure_worker_vcpu(&mut vcpu, shared, slot_id)?;
    boot_vcpu(&mut vcpu)?;
    let handle = vcpu.handle();
    shared.scheduler.register_worker(handle);
    let slot_offset = usize::try_from(shim::TRAP_SLOTS_OFFSET)
        .expect("TRAP_SLOTS_OFFSET fits in usize")
        + slot_id * shim::TRAP_SLOT_STRIDE;
    debug_assert!(
        slot_offset + shim::TRAP_SLOT_STRIDE <= usize::try_from(KERNEL_SIZE).unwrap_or(0)
    );
    // SAFETY: `shim_memory` has size `KERNEL_SIZE` aligned to `HOST_PAGE_SIZE`,
    // `slot_id < MAX_TRAP_SLOTS`, and `TRAP_SLOT_STRIDE == align_of::<TrapSlot>()`,
    // so the pointer lies in bounds and is properly aligned for `TrapSlot`.
    let slot_ptr = unsafe { shared.shim_memory.host_base().as_ptr().add(slot_offset) }
        .cast::<shim::TrapSlot>();
    // SAFETY: `shim_memory` outlives `'env` and is zero-initialized, `TrapSlot`
    // uses `AtomicU64` fields for every word mutated by the guest vCPU, and
    // this worker exclusively owns `slot_id`.
    let slot = unsafe { &*slot_ptr };
    let mut worker = Worker {
        shared,
        scope,
        vcpu: &mut vcpu,
        urgency: priority::Urgency::new(),
        space: LoadedSpace {
            slot_id,
            ttbr0: shared.boot_ttbr,
        },
        slot,
    };
    let result = worker.run();
    // Unregistered before it is destroyed, so `stop` never targets a vCPU
    // that no longer exists.
    shared.scheduler.unregister_worker(handle);
    result
}

/// Parks a guest thread blocked on a syscall `block` until its [`Waiter`]
/// wakes, times out, or is interrupted, freeing the worker's vCPU immediately.
fn park_syscall(
    scheduler: &Arc<Scheduler>,
    ctx: ThreadContext,
    block: Block,
    arg0: u64,
    call: Option<String>,
) {
    let waiter = block.waiter_arc();
    let deadline = block.deadline();
    let sched = Arc::clone(scheduler);
    waiter.on_end(move |end| {
        sched.enqueue(Ready::FinishSyscall {
            ctx,
            block,
            end,
            arg0,
            call,
        });
    });
    if let Some(deadline) = deadline {
        scheduler.register_deadline(deadline, waiter);
    }
}

/// Parks a guest thread blocked on a `userfaultfd` page wait, or stopped for
/// its tracer, until `waiter` ends, freeing the worker's vCPU immediately.
fn park_page_wait(scheduler: &Arc<Scheduler>, ctx: ThreadContext, waiter: &Waiter) {
    let sched = Arc::clone(scheduler);
    waiter.on_end(move |_end| {
        sched.enqueue(Ready::FinishPageWait { ctx });
    });
}

/// The address space a worker's vCPU has loaded.
struct LoadedSpace {
    /// The worker's slot, by which the ASIDs know its vCPU.
    slot_id: usize,
    /// The `TTBR0_EL1` programmed in the vCPU.
    ttbr0: u64,
}

impl LoadedSpace {
    /// Has `vcpu`, which must not be registered as running, run in
    /// `process`'s address space from now on. Its registers may change.
    fn switch(
        &mut self,
        shared: &Shared<'_>,
        vcpu: &mut Vcpu<'_>,
        process: &mut Process,
    ) -> Result<(), RunError> {
        let switch = process.take_on(self.slot_id);
        if switch.flush_all {
            // The page tables loaded last may be gone, and those to load may
            // have the ASID of others that are still in the TLB.
            self.load(vcpu, shared.boot_ttbr)?;
            run_flush(shared, vcpu, shim::FLUSH_EVERY_OFFSET)?;
        }
        self.load(vcpu, switch.ttbr0)
    }

    fn load(&mut self, vcpu: &mut Vcpu<'_>, ttbr0: u64) -> Result<(), RunError> {
        if ttbr0 != self.ttbr0 {
            vcpu.set_sys_reg(SysReg::TTBR0_EL1, ttbr0)?;
            self.ttbr0 = ttbr0;
        }
        Ok(())
    }
}

/// Runs the shim's flush routine at `offset` on `vcpu` until it is done, or the
/// program ends. If the vCPU is registered as running, the caller is to say
/// after it that it exited, as this takes the kicks that ask it to.
fn run_flush(shared: &Shared<'_>, vcpu: &mut Vcpu<'_>, offset: u64) -> Result<(), RunError> {
    vcpu.set_reg(Reg::PC, KERNEL_BASE + offset)?;
    vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
    loop {
        match vcpu.run()? {
            VcpuExit::Canceled if shared.stopping() => return Ok(()),
            VcpuExit::Canceled => {}
            VcpuExit::Exception { syndrome, .. }
                if esr::ec(syndrome) == esr::EC_HVC64
                    && esr::hvc_immediate(syndrome) == shim::VECTOR_FLUSH_DONE =>
            {
                vcpu.set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
                return Ok(());
            }
            other => {
                return Err(RunError::Internal(format!(
                    "unexpected exit during a TLB flush: {other:?}"
                )));
            }
        }
    }
}

struct Worker<'a, 'scope, 'env, 'vm> {
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    vcpu: &'a mut Vcpu<'vm>,
    urgency: priority::Urgency,
    space: LoadedSpace,
    /// Host view of this worker's exclusive [`shim::TrapSlot`] in `shim_memory`.
    slot: &'env shim::TrapSlot,
}

impl<'scope, 'env> Worker<'_, 'scope, 'env, '_> {
    fn run(&mut self) -> Result<Option<Outcome>, RunError> {
        while let Some(ready) = self.shared.scheduler.next_ready() {
            if let Some(outcome) = self.run_ready(ready)? {
                return Ok(Some(outcome));
            }
        }
        Ok(None)
    }

    fn load_context(&mut self, ctx: &ThreadContext, process: &mut Process) -> Result<(), RunError> {
        self.space.switch(self.shared, self.vcpu, process)?;
        write_user_regs(self.vcpu, &ctx.regs)?;
        self.vcpu.set_sys_reg(SysReg::TPIDR_EL0, ctx.tpidr_el0)?;
        self.vcpu
            .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
        self.vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
        Ok(())
    }

    fn lock_live_thread<'p>(
        &self,
        pid: u32,
        tid: Tid,
        exec_gen: u64,
        process_arc: &'p Arc<Mutex<Process>>,
    ) -> Option<MutexGuard<'p, Process>> {
        if self.shared.scheduler.is_process_dead(pid) {
            self.shared.scheduler.finish_thread();
            return None;
        }
        let mut process = lock(process_arc);
        if process.exec_gen() != exec_gen || !process.has_thread(tid) {
            drop(process);
            self.shared.scheduler.finish_thread();
            return None;
        }
        process.switch_to(tid);
        Some(process)
    }

    fn run_exit_loop<'p>(
        &mut self,
        ctx: &ThreadContext,
        process_arc: &'p Arc<Mutex<Process>>,
        mut process: MutexGuard<'p, Process>,
        after_block: Option<Option<u64>>,
    ) -> Result<Option<Outcome>, RunError> {
        // Load guest context and register as running while holding `process` so
        // a concurrent `execve` cannot free the page tables or collide on `tid`.
        self.load_context(ctx, &mut process)?;
        let cpu_time = Arc::clone(process.cpu_time());
        let urgent = process.is_real_time();
        self.urgency.set(urgent);
        let mut exit_loop = ExitLoop::new(
            self.shared,
            self.scope,
            ctx.pid,
            ctx.tid,
            ctx.exec_gen,
            urgent,
            process_arc,
            self.vcpu,
            &mut self.space,
            self.slot,
        );
        let res = match after_block {
            Some(syscall) => exit_loop.run_after_block(process, syscall),
            None => exit_loop.run_loaded(process),
        };
        exit_loop.cleanup();
        cpu_time.count();
        res
    }

    fn run_ready(&mut self, ready: Ready) -> Result<Option<Outcome>, RunError> {
        match ready {
            Ready::Run(ctx) => {
                let process_arc = Arc::clone(&ctx.process);
                let Some(process) =
                    self.lock_live_thread(ctx.pid, ctx.tid, ctx.exec_gen, &process_arc)
                else {
                    return Ok(None);
                };
                self.run_exit_loop(&ctx, &process_arc, process, None)
            }
            Ready::FinishSyscall {
                mut ctx,
                block,
                end,
                arg0,
                call,
            } => {
                let (pid, tid, exec_gen) = (ctx.pid, ctx.tid, ctx.exec_gen);
                let process_arc = Arc::clone(&ctx.process);
                let Some(mut process) = self.lock_live_thread(pid, tid, exec_gen, &process_arc)
                else {
                    return Ok(None);
                };
                let result = Ok(process.finish_block(&block, end));
                if self.shared.stopping() {
                    return Ok(None);
                }
                if let Ok(SyscallResult::Block(next_block)) = result {
                    drop(process);
                    park_syscall(&self.shared.scheduler, ctx, next_block, arg0, call);
                    return Ok(None);
                }
                if let Some(call) = &call {
                    let thread = (tid != process.ids().pid).then_some(tid);
                    trace(thread, call, &result);
                }
                let value = match result {
                    Ok(SyscallResult::Return(value)) => value,
                    Ok(SyscallResult::Exit(status)) => {
                        drop(process);
                        self.shared.scheduler.finish_thread();
                        return self.shared.handle_process_exit(
                            pid,
                            Outcome::Exited(status),
                            Some(tid),
                        );
                    }
                    Ok(SyscallResult::ThreadExit) => {
                        drop(process);
                        self.shared.scheduler.finish_thread();
                        return Ok(None);
                    }
                    Ok(SyscallResult::Killed(signal)) => {
                        drop(process);
                        self.shared.scheduler.finish_thread();
                        return self.shared.handle_process_exit(
                            pid,
                            Outcome::signaled(
                                signal,
                                format!("sent by the program itself at pc {:#x}", ctx.regs.pc),
                            ),
                            Some(tid),
                        );
                    }
                    Ok(SyscallResult::Block(_)) => unreachable!("handled above"),
                    Ok(
                        SyscallResult::Stopped(_)
                        | SyscallResult::Spawn(_)
                        | SyscallResult::SigReturn
                        | SyscallResult::Yield
                        | SyscallResult::Membarrier
                        | SyscallResult::Fork(_)
                        | SyscallResult::Exec(_)
                        | SyscallResult::Signal(_)
                        | SyscallResult::ProcessFile(_)
                        | SyscallResult::Flush(_)
                        | SyscallResult::Read(_)
                        | SyscallResult::Wait(_),
                    )
                    | Err(_) => {
                        unreachable!(
                            "finish_block only returns Return, Exit, ThreadExit, Killed, or Block"
                        )
                    }
                };
                ctx.regs.x[0] = value;
                self.run_exit_loop(&ctx, &process_arc, process, Some(Some(arg0)))
            }
            Ready::FinishPageWait { ctx } => {
                let process_arc = Arc::clone(&ctx.process);
                let Some(mut process) =
                    self.lock_live_thread(ctx.pid, ctx.tid, ctx.exec_gen, &process_arc)
                else {
                    return Ok(None);
                };
                process.end_page_wait();
                if self.shared.stopping() {
                    return Ok(None);
                }
                self.run_exit_loop(&ctx, &process_arc, process, Some(None))
            }
        }
    }
}

struct ExitLoop<'a, 'scope, 'env, 'vm> {
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    pid: u32,
    tid: Tid,
    exec_gen: u64,
    /// Whether it is a thread of real time, that has not used up its turn.
    urgent: bool,
    process: &'a Arc<Mutex<Process>>,
    vcpu: &'a mut Vcpu<'vm>,
    space: &'a mut LoadedSpace,
    /// Host view of this worker's exclusive [`shim::TrapSlot`] in `shim_memory`.
    slot: &'env shim::TrapSlot,
    /// True while the vCPU sits at `shim::RELOAD_RETURN_OFFSET` after
    /// `VECTOR_LOWER_EL_SYNC` (`hvc #8`): guest `x0` lives in `self.slot.x0`
    /// while hardware `Reg::x(0)` holds `SP_EL0` as scratch.
    x0_in_slot: bool,
    /// A flush this vCPU was sent to perform; its frames are freed once the
    /// vCPU exits again, which proves the flush ran.
    flush: Option<Flush>,
    /// The number of the last flush this vCPU was sent to perform for the
    /// thread, or 0: later ones by other threads may not have run yet.
    last_flush: u64,
    /// Whether `self.tid` is currently registered in `scheduler.running`.
    registered_running: bool,
}

/// Result of delivering pending signals before resuming guest code.
enum SignalAction {
    /// Resume guest execution.
    Continue,
    /// The process ended with `Outcome`.
    Stop(Outcome),
    /// A stop signal stopped the process until `SIGCONT`.
    JobStop(Signal),
}

/// What to do after handling an exit.
enum Next {
    /// Run the guest thread again on this vCPU.
    Resume,
    /// The guest thread exited, parked on a waiter, yielded its vCPU, or the
    /// program is ending: return this vCPU to the worker pool.
    Leave,
    /// This guest process ended with `Outcome`.
    Stop(Outcome),
}

impl<'a, 'scope, 'env, 'vm> ExitLoop<'a, 'scope, 'env, 'vm> {
    #[expect(clippy::too_many_arguments)]
    fn new(
        shared: &'env Shared<'env>,
        scope: &'scope Scope<'scope, 'env>,
        pid: u32,
        tid: Tid,
        exec_gen: u64,
        urgent: bool,
        process: &'a Arc<Mutex<Process>>,
        vcpu: &'a mut Vcpu<'vm>,
        space: &'a mut LoadedSpace,
        slot: &'env shim::TrapSlot,
    ) -> Self {
        Self {
            shared,
            scope,
            pid,
            tid,
            exec_gen,
            urgent,
            process,
            vcpu,
            space,
            slot,
            x0_in_slot: false,
            flush: None,
            last_flush: 0,
            registered_running: false,
        }
    }

    fn current_x0(&self) -> Result<u64, hvf::Error> {
        if self.x0_in_slot {
            Ok(self.slot.x0())
        } else {
            self.vcpu.reg(Reg::x(0))
        }
    }

    fn set_guest_x0(&mut self, value: u64) -> Result<(), hvf::Error> {
        if self.x0_in_slot {
            self.slot.set_x0(value);
            Ok(())
        } else {
            self.vcpu.set_reg(Reg::x(0), value)
        }
    }

    /// Copies guest `x0` from `self.slot` into hardware `Reg::x(0)` and advances
    /// `PC` to `shim::RETURN_OFFSET` (`eret`).
    fn restore_slot_x0(&mut self) -> Result<(), hvf::Error> {
        self.vcpu.set_reg(Reg::x(0), self.slot.x0())?;
        self.vcpu
            .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
        self.x0_in_slot = false;
        Ok(())
    }

    /// Moves guest `x0` from `self.slot` into hardware `Reg::x(0)` when it has
    /// not yet been reloaded by `ldr x0, [sp]`.
    fn sync_x0_to_vcpu(&mut self) -> Result<(), hvf::Error> {
        if self.x0_in_slot {
            self.restore_slot_x0()?;
        }
        Ok(())
    }

    fn read_user_regs(&self) -> Result<UserRegs, hvf::Error> {
        let mut regs = read_user_regs(self.vcpu)?;
        if self.x0_in_slot {
            regs.x[0] = self.slot.x0();
        }
        Ok(regs)
    }

    fn write_user_regs(&mut self, regs: &UserRegs) -> Result<(), hvf::Error> {
        write_user_regs(self.vcpu, regs)?;
        if self.x0_in_slot {
            self.vcpu
                .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
            self.x0_in_slot = false;
        }
        Ok(())
    }

    fn mark_running(&mut self) {
        if !self.registered_running {
            self.shared.scheduler.begin_running(
                self.pid,
                self.tid,
                self.urgent,
                self.vcpu.handle(),
            );
            self.registered_running = true;
        }
    }

    fn unmark_running(&mut self) {
        if self.registered_running {
            self.shared.scheduler.end_running(self.tid);
            self.registered_running = false;
        }
    }

    fn cleanup(&mut self) {
        self.unmark_running();
        if let Some(flush) = self.flush.take() {
            lock(self.process).mm.return_flush(flush);
        }
    }

    fn save_context(&self) -> Result<ThreadContext, RunError> {
        Ok(ThreadContext {
            pid: self.pid,
            tid: self.tid,
            exec_gen: self.exec_gen,
            process: Arc::clone(self.process),
            regs: Box::new(self.read_user_regs()?),
            tpidr_el0: self.vcpu.sys_reg(SysReg::TPIDR_EL0)?,
            urgent: self.urgent,
        })
    }

    fn stop_this_process(&mut self, outcome: Outcome) -> Result<Option<Outcome>, RunError> {
        self.unmark_running();
        if let Some(flush) = self.flush.take() {
            lock(self.process).mm.return_flush(flush);
        }
        self.shared.scheduler.finish_thread();
        self.shared
            .handle_process_exit(self.pid, outcome, Some(self.tid))
    }

    /// Locks `self.process` and selects `self.tid`, returning `None` (and
    /// finishing this thread if its process died or `execve` killed it) when
    /// the thread should leave the vCPU.
    fn relock_live(&mut self) -> Option<MutexGuard<'a, Process>> {
        if self.shared.stopping() {
            return None;
        }
        if self.shared.scheduler.is_process_dead(self.pid) {
            self.unmark_running();
            self.shared.scheduler.finish_thread();
            return None;
        }
        let mut process = lock(self.process);
        if process.exec_gen() != self.exec_gen || !process.has_thread(self.tid) {
            drop(process);
            self.unmark_running();
            self.shared.scheduler.finish_thread();
            return None;
        }
        process.switch_to(self.tid);
        Some(process)
    }

    /// Relocks `self.process` and, only if this thread still belongs to the
    /// current exec generation, registers it in `scheduler.running`.
    fn relock_and_mark_running(&mut self) -> Option<MutexGuard<'a, Process>> {
        let process = self.relock_live()?;
        self.mark_running();
        Some(process)
    }

    /// Does `work` for a call with the process unlocked and this thread not
    /// counted as running, as for a signal to another process. `None` when
    /// the thread should leave the vCPU after it.
    fn unlocked<T>(
        &mut self,
        process: MutexGuard<'a, Process>,
        work: impl FnOnce() -> T,
    ) -> Option<(MutexGuard<'a, Process>, T)> {
        self.unmark_running();
        drop(process);
        let done = work();
        Some((self.relock_and_mark_running()?, done))
    }

    /// Parks this thread while its process is stopped by job control (caller
    /// must already be unmarked from `running` and hold no process lock).
    fn park_unlocked(&mut self, stop_signal: Option<Signal>) -> Result<Next, RunError> {
        if let Some(signal) = stop_signal
            && let Some(root_outcome) =
                self.shared
                    .handle_process_stop(self.pid, signal, Some(self.tid))?
        {
            return Ok(Next::Stop(root_outcome));
        }
        let ctx = self.save_context()?;
        self.shared.scheduler.enqueue(Ready::Run(ctx));
        Ok(Next::Leave)
    }

    /// Parks this thread while its process is stopped by job control. If
    /// `stop_signal` is `Some`, initiates the process-wide stop first.
    fn park_for_job_stop(
        &mut self,
        mut process: MutexGuard<'_, Process>,
        stop_signal: Option<Signal>,
    ) -> Result<Next, RunError> {
        if let Some(flush) = self.flush.take() {
            process.mm.return_flush(flush);
        }
        self.unmark_running();
        drop(process);
        self.park_unlocked(stop_signal)
    }

    fn run_loaded(
        &mut self,
        mut process: MutexGuard<'a, Process>,
    ) -> Result<Option<Outcome>, RunError> {
        if self.shared.stopping() {
            return Ok(None);
        }
        // Register in `running` while holding `process` before checking signals
        // so any signal sent after we unlock `process` is guaranteed to kick
        // this vCPU and no stale pre-exec thread can collide on `tid`.
        self.mark_running();
        let next = if self.shared.scheduler.is_process_stopped(self.pid) {
            self.park_for_job_stop(process, None)?
        } else {
            match self.deliver_signals(&mut process, None)? {
                SignalAction::Continue => self.resume_unless_traced(process)?,
                SignalAction::Stop(outcome) => Next::Stop(outcome),
                SignalAction::JobStop(signal) => self.park_for_job_stop(process, Some(signal))?,
            }
        };
        match next {
            Next::Resume => self.run_loop(),
            Next::Leave => Ok(None),
            Next::Stop(outcome) => self.stop_this_process(outcome),
        }
    }

    fn run_after_block(
        &mut self,
        process: MutexGuard<'a, Process>,
        syscall: Option<u64>,
    ) -> Result<Option<Outcome>, RunError> {
        self.mark_running();
        match self.return_to_program(process, Delivery::Nothing, &UserRegs::default(), syscall)? {
            Next::Resume => self.run_loop(),
            Next::Leave => Ok(None),
            Next::Stop(outcome) => self.stop_this_process(outcome),
        }
    }

    fn run_loop(&mut self) -> Result<Option<Outcome>, RunError> {
        loop {
            if self.shared.stopping() {
                return Ok(None);
            }
            if self.shared.scheduler.is_process_dead(self.pid) {
                self.unmark_running();
                self.shared.scheduler.finish_thread();
                return Ok(None);
            }
            if self.shared.scheduler.is_process_stopped(self.pid) {
                let Some(process) = self.relock_live() else {
                    return Ok(None);
                };
                self.enter_shim()?;
                match self.park_for_job_stop(process, None)? {
                    Next::Leave => return Ok(None),
                    Next::Stop(outcome) => return self.stop_this_process(outcome),
                    Next::Resume => {}
                }
            }
            match self.handle_exit()? {
                Next::Resume => {}
                Next::Leave => return Ok(None),
                Next::Stop(outcome) => return self.stop_this_process(outcome),
            }
        }
    }

    fn handle_exit(&mut self) -> Result<Next, RunError> {
        let exit = loop {
            self.x0_in_slot = false;
            let exit = self.vcpu.run()?;
            self.shared.scheduler.ack_exit(self.tid);
            if matches!(exit, VcpuExit::Canceled)
                && !self.shared.stopping()
                && self
                    .vcpu
                    .reg(Reg::PC)?
                    .checked_sub(KERNEL_BASE)
                    .is_some_and(shim::in_trap_entry)
            {
                continue;
            }
            break exit;
        };
        let syndrome = match exit {
            // `finish` stopped it, and the loop sees that, or another
            // thread sent it a signal.
            VcpuExit::Canceled => return self.kicked(),
            VcpuExit::Exception {
                syndrome,
                virtual_address,
                physical_address,
            } if esr::ec(syndrome) != esr::EC_HVC64 => {
                if matches!(esr::ec(syndrome), esr::EC_DABT_LOWER | esr::EC_IABT_LOWER)
                    && let Some(next) = self.past_the_end(virtual_address, physical_address)?
                {
                    return Ok(next);
                }
                // Only the shim's HVCs should reach the host; anything else
                // (a stage-2 fault, say) is a runtime bug.
                return Err(RunError::Internal(format!(
                    "vCPU exception to EL2: ESR {syndrome:#x}, address {virtual_address:#x} \
                     (IPA {physical_address:#x}), pc {:#x}",
                    self.vcpu.reg(Reg::PC)?
                )));
            }
            VcpuExit::Exception { syndrome, .. } => syndrome,
            other => {
                return Err(RunError::Internal(format!(
                    "unexpected vCPU exit {other:?}"
                )));
            }
        };
        let vector = esr::hvc_immediate(syndrome);
        if vector != shim::VECTOR_LOWER_EL_SYNC {
            return Err(RunError::Internal(format!(
                "unexpected exception vector {vector}: ESR_EL1 {:#x}, ELR_EL1 {:#x}, FAR_EL1 {:#x}",
                self.vcpu.sys_reg(SysReg::ESR_EL1)?,
                self.vcpu.sys_reg(SysReg::ELR_EL1)?,
                self.vcpu.sys_reg(SysReg::FAR_EL1)?
            )));
        }
        self.x0_in_slot = true;
        let esr_el1 = self.slot.esr_el1();
        let far = if matches!(esr::ec(esr_el1), esr::EC_DABT_LOWER | esr::EC_IABT_LOWER) {
            self.slot.far_el1()
        } else {
            0
        };

        let Some(mut process) = self.relock_live() else {
            return Ok(Next::Leave);
        };
        // The guest ran since the last flush request, so it performed it.
        if let Some(flush) = self.flush.take() {
            process.mm.finish_flush(flush);
        }
        match exception::classify(esr_el1, far) {
            Trap::Syscall => self.syscall(process),
            Trap::PageFault { addr, access } => match process.mm.handle_fault(addr, access)? {
                FaultOutcome::Resolved => self.resume(&mut process),
                FaultOutcome::Segv(code) => {
                    let fault = Fault {
                        signal: Signal::SIGSEGV,
                        code: match code {
                            SegvCode::MapErr => SEGV_MAPERR,
                            SegvCode::AccErr => SEGV_ACCERR,
                        },
                        addr,
                    };
                    self.fault(&mut process, fault, |pc| {
                        format!("{access:?} access to {addr:#x} at pc {pc:#x} ({code:?})")
                    })
                }
                FaultOutcome::Bus => {
                    let fault = Fault {
                        signal: Signal::SIGBUS,
                        code: BUS_ADRERR,
                        addr,
                    };
                    self.fault(&mut process, fault, |pc| {
                        format!(
                            "{access:?} access to {addr:#x} at pc {pc:#x}, a page past the end \
                             of its file or left to a userfaultfd"
                        )
                    })
                }
                FaultOutcome::Userfault(uffd) => {
                    let waiter = process.wait_for_page(&uffd, addr, access);
                    // Closing the context while this thread sleeps frees
                    // it, which wakes the thread.
                    drop(uffd);
                    if let Some(waiter) = waiter {
                        self.unmark_running();
                        drop(process);
                        let ctx = self.save_context()?;
                        park_page_wait(&self.shared.scheduler, ctx, &waiter);
                        return Ok(Next::Leave);
                    }
                    // The access runs again, after any signal's handler.
                    let regs = self.read_user_regs()?;
                    self.return_to_program(process, Delivery::Nothing, &regs, None)
                }
            },
            Trap::Signal {
                signal,
                code,
                addr,
                cause,
            } => {
                let addr = match addr {
                    SignalAddress::Fault(addr) => addr,
                    SignalAddress::Pc => self.vcpu.sys_reg(SysReg::ELR_EL1)?,
                    SignalAddress::Sp => self.slot.sp_el0(),
                };
                let fault = Fault { signal, code, addr };
                self.fault(&mut process, fault, |pc| format!("{cause} at pc {pc:#x}"))
            }
        }
    }

    /// Handles an exit because the Mac has no memory for `ipa`, which the
    /// program reached for at `addr`: `SIGBUS` if that is of a file, which
    /// another program has cut. `None` if it is not.
    fn past_the_end(&mut self, addr: u64, ipa: u64) -> Result<Option<Next>, RunError> {
        let in_program = self.vcpu.reg(Reg::CPSR)? & sysreg::PSTATE_MODE == sysreg::SPSR_EL0T;
        let Some(mut process) = self.relock_live() else {
            return Ok(Some(Next::Leave));
        };
        if !in_program || !process.mm.is_of_a_file(ipa) {
            return Ok(None);
        }
        self.enter_shim()?;
        let fault = Fault {
            signal: Signal::SIGBUS,
            code: BUS_ADRERR,
            addr,
        };
        let next = self.fault(&mut process, fault, |pc| {
            format!("access to {addr:#x} at pc {pc:#x}, past the end of its file")
        });
        next.map(Some)
    }

    /// Delivers a fault: its handler runs, or the process ends with
    /// `detail`, given the faulting pc.
    fn fault(
        &mut self,
        process: &mut Process,
        fault: Fault,
        detail: impl FnOnce(u64) -> String,
    ) -> Result<Next, RunError> {
        let mut regs = self.read_user_regs()?;
        let pc = regs.pc;
        match process.deliver_fault(&mut regs, fault) {
            Delivery::Killed(signal) => Ok(Next::Stop(Outcome::signaled(signal, detail(pc)))),
            delivery => match self.enter(delivery, &regs)? {
                SignalAction::Stop(outcome) => Ok(Next::Stop(outcome)),
                SignalAction::Continue => self.resume(process),
                SignalAction::JobStop(_) => unreachable!("faults never job-stop"),
            },
        }
    }

    /// Carries out a delivery whose registers are `regs`: writes them back
    /// for a handler, says how the process ended, or requests a job stop.
    fn enter(&mut self, delivery: Delivery, regs: &UserRegs) -> Result<SignalAction, RunError> {
        Ok(match delivery {
            Delivery::Nothing => SignalAction::Continue,
            Delivery::Handler | Delivery::Restart => {
                self.write_user_regs(regs)?;
                SignalAction::Continue
            }
            Delivery::Killed(signal) => SignalAction::Stop(Outcome::signaled(
                signal,
                format!("sent by the program itself, pending at pc {:#x}", regs.pc),
            )),
            Delivery::Stopped(signal) => {
                self.write_user_regs(regs)?;
                SignalAction::JobStop(signal)
            }
            Delivery::BadStack(signal) => SignalAction::Stop(Outcome::signaled(
                Signal::SIGSEGV,
                format!(
                    "no room for a {} handler's frame below sp {:#x}",
                    signal.name(),
                    regs.sp
                ),
            )),
        })
    }

    /// Acts on the current thread's signals before it returns to the
    /// program, from a system call whose first argument was `syscall`, if
    /// it is: one a signal cut short runs again or fails with `EINTR`.
    fn deliver_signals(
        &mut self,
        process: &mut Process,
        syscall: Option<u64>,
    ) -> Result<SignalAction, RunError> {
        let restarting = syscall.is_some()
            && Errno::from_syscall_return(self.current_x0()?).is_some_and(Errno::is_restart);
        if !restarting && !process.has_deliverable_signal() {
            return Ok(SignalAction::Continue);
        }
        let mut regs = self.read_user_regs()?;
        let delivery = process.deliver_signal(&mut regs, syscall);
        self.enter(delivery, &regs)
    }

    /// Handles a `Canceled` exit: unless the program is ending, another
    /// thread sent this one a signal, the process was job-stopped, or the
    /// scheduler preempted it so a waiting thread can run.
    fn kicked(&mut self) -> Result<Next, RunError> {
        let Some(mut process) = self.relock_live() else {
            return Ok(Next::Leave);
        };
        let stopped = self.shared.scheduler.is_process_stopped(self.pid);
        let has_signal = process.has_deliverable_signal();
        let yield_vcpu = self.shared.scheduler.should_yield(self.tid);
        let traced = process.stops_for_tracer();
        let needs_flush = process.mm.needs_flush(self.last_flush);
        if !stopped && !has_signal && !yield_vcpu && !traced && !needs_flush {
            return Ok(Next::Resume);
        }
        self.enter_shim()?;
        if stopped {
            return self.park_for_job_stop(process, None);
        }
        // Any flush stays with `self.flush` or the address space: this exit
        // proves nothing about it.
        if has_signal {
            match self.deliver_signals(&mut process, None)? {
                SignalAction::Continue => {}
                SignalAction::Stop(outcome) => return Ok(Next::Stop(outcome)),
                SignalAction::JobStop(signal) => {
                    return self.park_for_job_stop(process, Some(signal));
                }
            }
        }
        if yield_vcpu {
            self.urgent = false;
            return self.park_for_job_stop(process, None);
        }
        self.resume_unless_traced(process)
    }

    /// [`Self::resume`], unless the thread is to stop for its tracer: then it
    /// is parked until that lets it go on. The vCPU must hold the program's
    /// registers as an exception leaves them.
    fn resume_unless_traced(
        &mut self,
        mut process: MutexGuard<'_, Process>,
    ) -> Result<Next, RunError> {
        if !process.stops_for_tracer() {
            return self.resume(&mut process);
        }
        let ctx = self.save_context()?;
        let waiter = process.stop_for_tracer(&ctx.regs, ctx.tpidr_el0);
        if let Some(flush) = self.flush.take() {
            process.mm.return_flush(flush);
        }
        self.unmark_running();
        drop(process);
        park_page_wait(&self.shared.scheduler, ctx, &waiter);
        Ok(Next::Leave)
    }

    /// Makes the vCPU hold the program's registers the way an exception
    /// leaves them, if it was stopped in the program rather than in the
    /// shim: pc and pstate go to `ELR_EL1` and `SPSR_EL1`, and it resumes
    /// at an `eret`. If it was stopped inside a flush routine while guest
    /// `x0` was parked in `TPIDR_EL1`, restores `x0` and rewinds `PC` to
    /// the start of the flush routine so signal delivery sees the real `x0`.
    fn enter_shim(&mut self) -> Result<(), RunError> {
        let cpsr = self.vcpu.reg(Reg::CPSR)?;
        let pc = self.vcpu.reg(Reg::PC)?;
        if cpsr & sysreg::PSTATE_MODE == sysreg::SPSR_EL0T {
            self.vcpu.set_sys_reg(SysReg::ELR_EL1, pc)?;
            self.vcpu.set_sys_reg(SysReg::SPSR_EL1, cpsr)?;
            self.vcpu
                .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
            self.vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
        } else if let Some(offset) = pc.checked_sub(KERNEL_BASE) {
            if offset == shim::RELOAD_RETURN_OFFSET {
                self.restore_slot_x0()?;
            } else if let Some(restart) = shim::flush_scratch_start(offset) {
                let saved_x0 = self.vcpu.sys_reg(SysReg::TPIDR_EL1)?;
                self.vcpu.set_reg(Reg::x(0), saved_x0)?;
                self.vcpu.set_reg(Reg::PC, KERNEL_BASE + restart)?;
            }
        }
        Ok(())
    }

    /// Stops the vCPUs of threads that were sent a signal while running.
    fn kick(&self, threads: &[Tid]) -> Result<(), RunError> {
        self.shared
            .scheduler
            .kick_threads(self.shared.vm, threads)?;
        Ok(())
    }

    /// Resumes the guest thread, first having it invalidate stale
    /// translations (and the I-cache when new code became executable) if the
    /// call or fault asked for that.
    fn resume(&mut self, process: &mut Process) -> Result<Next, RunError> {
        if let Some(flush) = process.mm.take_flush_request(self.last_flush) {
            self.last_flush = flush.number();
            let needs_icache = match &mut self.flush {
                Some(existing) => {
                    existing.extend(flush);
                    existing.needs_icache()
                }
                None => {
                    let icache = flush.needs_icache();
                    self.flush = Some(flush);
                    icache
                }
            };
            let offset = if needs_icache {
                shim::FLUSH_ICACHE_OFFSET
            } else {
                shim::FLUSH_TLB_OFFSET
            };
            self.sync_x0_to_vcpu()?;
            self.vcpu.set_reg(Reg::PC, KERNEL_BASE + offset)?;
        }
        Ok(Next::Resume)
    }

    fn syscall(&mut self, mut process: MutexGuard<'a, Process>) -> Result<Next, RunError> {
        let number = self.slot.syscall_number();
        let args = self.slot.syscall_args();
        let call = self
            .shared
            .config
            .trace
            .then(|| process.describe_call(number, &args));
        let sp = self.slot.sp_el0();
        let filtered = if process.has_filters() {
            let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
            process.filter_call(pc, number, args)
        } else {
            None
        };
        let mut result = match filtered {
            Some(instead) => Ok(instead),
            None => process.syscall_at(sp, number, args),
        };
        while let Ok(SyscallResult::ProcessFile(file)) = result {
            let read = || self.shared.kernel.process_file(&file);
            let Some((relocked, contents)) = self.unlocked(process, read) else {
                return Ok(Next::Leave);
            };
            process = relocked;
            process.answer(file, contents);
            result = process.syscall_at(sp, number, args);
        }
        if let Ok(SyscallResult::Flush(flush)) = result {
            let Some((relocked, value)) = self.unlocked(process, || flush.run()) else {
                return Ok(Next::Leave);
            };
            process = relocked;
            result = Ok(SyscallResult::Return(value));
        }
        if let Ok(SyscallResult::Read(reading)) = result {
            let Some((relocked, read)) = self.unlocked(process, || reading.run()) else {
                return Ok(Next::Leave);
            };
            process = relocked;
            let value = process.finish_reading(&reading, read);
            result = Ok(SyscallResult::Return(value));
        }
        if let Ok(SyscallResult::Wait(rest)) = result {
            let (shared, finishes) = (self.shared, rest.finishes());
            // It goes before the process is locked again: a thread that has
            // it locked may wait for that.
            let Some((relocked, value)) = self.unlocked(process, move || {
                let value = rest.run();
                let renewed = rest.disturbs().map(|pid| shared.renew_memory(pid));
                renewed.transpose().map(|_| value)
            }) else {
                return Ok(Next::Leave);
            };
            process = relocked;
            let mut value = value?;
            if finishes {
                value = process.finish_vendor_call(value);
            }
            result = Ok(SyscallResult::Return(value));
        }
        if let Ok(SyscallResult::Block(block)) = result {
            self.unmark_running();
            drop(process);
            let ctx = self.save_context()?;
            park_syscall(&self.shared.scheduler, ctx, block, args[0], call);
            return Ok(Next::Leave);
        }
        if let Some(call) = call {
            let thread = (self.tid != process.ids().pid).then_some(self.tid);
            trace(thread, &call, &result);
        }
        let value = match result {
            Ok(SyscallResult::Return(value)) => value,
            Ok(SyscallResult::Exit(status)) => return Ok(Next::Stop(Outcome::Exited(status))),
            // Any flush the thread's last calls requested is left for the
            // next thread that resumes: the invalidation is broadcast.
            Ok(SyscallResult::ThreadExit) => {
                self.unmark_running();
                self.shared.scheduler.finish_thread();
                return Ok(Next::Leave);
            }
            Ok(SyscallResult::Killed(signal)) => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                return Ok(Next::Stop(Outcome::signaled(
                    signal,
                    format!("sent by the program itself at pc {pc:#x}"),
                )));
            }
            Ok(SyscallResult::Stopped(signal)) => {
                self.set_guest_x0(0)?;
                return self.park_for_job_stop(process, Some(signal));
            }
            Ok(SyscallResult::Spawn(thread)) => self.spawn(thread)?,
            Ok(SyscallResult::Block(_)) => unreachable!("sleeps are parked above"),
            Ok(
                SyscallResult::ProcessFile(_)
                | SyscallResult::Flush(_)
                | SyscallResult::Read(_)
                | SyscallResult::Wait(_),
            ) => {
                unreachable!("done above")
            }
            Ok(SyscallResult::SigReturn) => {
                let mut regs = self.read_user_regs()?;
                let delivery = process.sigreturn(&mut regs);
                // Restored registers, or a handler for a bad frame.
                self.write_user_regs(&regs)?;
                return self.return_to_program(process, delivery, &regs, None);
            }
            Ok(SyscallResult::Yield) => {
                // Signals it has come first, as after any call.
                if self.shared.scheduler.has_waiting() && !process.has_deliverable_signal() {
                    self.set_guest_x0(0)?;
                    return self.park_for_job_stop(process, None);
                }
                0
            }
            Ok(SyscallResult::Membarrier) => {
                // Leave `running` and drop the process lock before kicking and
                // waiting for peer vCPUs so concurrent `membarrier` callers
                // never wait on each other.
                self.unmark_running();
                drop(process);
                self.shared
                    .scheduler
                    .membarrier(self.shared.vm, self.pid, self.tid)?;
                let Some(relocked) = self.relock_and_mark_running() else {
                    return Ok(Next::Leave);
                };
                process = relocked;
                0
            }
            Ok(SyscallResult::Fork(child_info)) => {
                let child = process
                    .take_forked_child()
                    .ok_or_else(|| RunError::Internal("fork produced no child process".into()))?;
                let borrow = child.borrow();
                let multi_threaded = process.thread_count() > 1;
                let flush = process.mm.take_flush_request(self.last_flush);
                drop(process);
                self.start_forked_child(child, child_info, multi_threaded, flush)?;
                let Some(relocked) = self.relock_live() else {
                    return Ok(Next::Leave);
                };
                process = relocked;
                if let Some(borrow) = borrow
                    && let SyscallResult::Block(block) =
                        process.await_borrower(borrow, child_info.pid)
                {
                    self.unmark_running();
                    drop(process);
                    let ctx = self.save_context()?;
                    park_syscall(&self.shared.scheduler, ctx, block, args[0], None);
                    return Ok(Next::Leave);
                }
                u64::from(child_info.pid)
            }
            Ok(SyscallResult::Exec(loaded)) => {
                let retired = process.take_retired_mm();
                let new_exec_gen = process.exec_gen();
                drop(process);
                let old_tid = self.tid;
                self.unmark_running();
                self.shared
                    .scheduler
                    .stop_other_threads(self.shared.vm, self.pid, old_tid)?;
                drop(retired);
                if self.shared.stopping() {
                    return Ok(Next::Leave);
                }
                self.tid = self.pid;
                self.exec_gen = new_exec_gen;
                let mut process = lock(self.process);
                self.space.switch(self.shared, self.vcpu, &mut process)?;
                let fresh_regs = UserRegs {
                    pc: loaded.entry,
                    sp: loaded.stack_pointer,
                    pstate: sysreg::SPSR_EL0T,
                    ..UserRegs::default()
                };
                self.write_user_regs(&fresh_regs)?;
                self.vcpu.set_sys_reg(SysReg::TPIDR_EL0, 0)?;
                self.vcpu
                    .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
                self.vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
                (self.flush, self.last_flush) = (None, 0);
                process.switch_to(self.tid);
                self.mark_running();
                return self.resume(&mut process);
            }
            Ok(SyscallResult::Signal(ext)) => {
                // Leave `running` before delivering cross-process signals so
                // concurrent mutual job-stop calls never wait on each other.
                self.unmark_running();
                drop(process);
                if let Some(root_outcome) = self.shared.deliver_external_signal(&ext)? {
                    return Ok(Next::Stop(root_outcome));
                }
                match ext.self_outcome {
                    SignalOutcome::Killed(sig) => {
                        let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                        return Ok(Next::Stop(Outcome::signaled(
                            sig,
                            format!("sent by the program itself at pc {pc:#x}"),
                        )));
                    }
                    SignalOutcome::Stopped(sig) => {
                        self.set_guest_x0(0)?;
                        if let Some(flush) = self.flush.take() {
                            lock(self.process).mm.return_flush(flush);
                        }
                        return self.park_unlocked(Some(sig));
                    }
                    SignalOutcome::Delivered | SignalOutcome::Continued => {}
                }
                let Some(relocked) = self.relock_and_mark_running() else {
                    return Ok(Next::Leave);
                };
                process = relocked;
                0
            }
            Err(error) if self.shared.config.permissive => {
                if lock(&self.shared.warned).insert(number) {
                    let name = syscall::name(number).unwrap_or("unknown");
                    // Best effort, like tracing.
                    let _ = writeln!(
                        io::stderr(),
                        "budwood: warning: system call {name} ({number}) {error}; returning ENOSYS"
                    );
                }
                Errno::ENOSYS.as_syscall_return()
            }
            Err(error) => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                return Err(RunError::Syscall {
                    number,
                    args,
                    pc,
                    error,
                });
            }
        };
        self.set_guest_x0(value)?;
        self.return_to_program(
            process,
            Delivery::Nothing,
            &UserRegs::default(),
            Some(args[0]),
        )
    }

    /// Finishes a system call whose first argument was `syscall` (`None`
    /// for `rt_sigreturn`, which no signal restarts): signals it sent to
    /// running threads reach them, and this thread acts on its own (after
    /// `delivery`, which `rt_sigreturn` may have made) before it resumes.
    fn return_to_program(
        &mut self,
        mut process: MutexGuard<'_, Process>,
        delivery: Delivery,
        regs: &UserRegs,
        syscall: Option<u64>,
    ) -> Result<Next, RunError> {
        self.kick(&process.take_kicks())?;
        // Something else woke it: its signals wait too.
        if process.is_held_by_tracer() {
            return self.resume_unless_traced(process);
        }
        if let Delivery::Killed(_) | Delivery::BadStack(_) = delivery
            && let SignalAction::Stop(outcome) = self.enter(delivery, regs)?
        {
            return Ok(Next::Stop(outcome));
        }
        match self.deliver_signals(&mut process, syscall)? {
            SignalAction::Continue => self.resume_unless_traced(process),
            SignalAction::Stop(outcome) => Ok(Next::Stop(outcome)),
            SignalAction::JobStop(signal) => self.park_for_job_stop(process, Some(signal)),
        }
    }

    /// Enqueues a thread `clone` created as a copy of this one, growing the
    /// worker vCPU pool up to its cap if needed. Returns the creator's
    /// `clone` result.
    fn spawn(&mut self, thread: NewThread) -> Result<u64, RunError> {
        let mut regs = Box::new(self.read_user_regs()?);
        // `clone` returns 0 in the new thread.
        regs.x[0] = 0;
        if let Some(stack) = thread.stack {
            regs.sp = stack;
        }
        let tpidr_el0 = thread.tls.unwrap_or(self.vcpu.sys_reg(SysReg::TPIDR_EL0)?);
        let tid = thread.tid;
        self.shared.scheduler.add_thread(Ready::Run(ThreadContext {
            pid: self.pid,
            tid,
            exec_gen: self.exec_gen,
            process: Arc::clone(self.process),
            regs,
            tpidr_el0,
            urgent: false,
        }));
        self.maybe_spawn_worker();
        Ok(tid.into())
    }

    /// Flushes stale writable translations in the parent's ASID (so CoW pages
    /// are protected across every vCPU before the child starts), registers the
    /// child process, and enqueues its main thread.
    fn start_forked_child(
        &mut self,
        child: Process,
        info: NewProcess,
        multi_threaded: bool,
        flush: Option<Flush>,
    ) -> Result<(), RunError> {
        let mut child_regs = Box::new(self.read_user_regs()?);
        child_regs.x[0] = 0;
        if let Some(stack) = info.stack {
            child_regs.sp = stack;
        }
        let child_tls = info.tls.unwrap_or(self.vcpu.sys_reg(SysReg::TPIDR_EL0)?);

        // Broadcast `TLBI ASIDE1IS` on the parent's ASID before the child runs
        // so no vCPU can still write through a stale writable translation.
        if flush.is_some() || self.flush.is_some() {
            self.unmark_running();
            if multi_threaded {
                self.shared
                    .scheduler
                    .membarrier(self.shared.vm, self.pid, self.tid)?;
            }
            // Counted as running, so that a sibling's `execve` waits for the
            // flush, which needs the page tables, before it frees them.
            let is_current = self.mark_running_if_current();
            if is_current {
                self.run_sync_flush()?;
                // A sibling may have kicked it out of the flush.
                self.shared.scheduler.ack_exit(self.tid);
            }
            let mut parent = lock(self.process);
            let is_current = is_current && parent.exec_gen() == self.exec_gen;
            for flush in flush.into_iter().chain(self.flush.take()) {
                if is_current {
                    parent.mm.finish_flush(flush);
                } else {
                    // It is not the program's that runs now, and says nothing
                    // of that one's flushes.
                    parent.mm.return_flush(flush);
                }
            }
            drop(parent);
            if !is_current {
                self.unmark_running();
            }
        }

        let child_arc =
            self.shared.kernel.add(child).map_err(|PidInUse(pid)| {
                RunError::Internal(format!("process {pid} already exists"))
            })?;
        lock(self.shared.processes).insert(info.pid, Arc::clone(&child_arc));
        self.shared.scheduler.add_thread(Ready::Run(ThreadContext {
            pid: info.pid,
            tid: info.pid,
            exec_gen: 0,
            process: child_arc,
            regs: child_regs,
            tpidr_el0: child_tls,
            urgent: false,
        }));
        self.maybe_spawn_worker();
        Ok(())
    }

    /// Registers this thread in `scheduler.running` if it still belongs to the
    /// program its process runs. Returns whether it does.
    fn mark_running_if_current(&mut self) -> bool {
        // Held for as long, as `execve` looks for who runs after it had it.
        let process = lock(self.process);
        let is_current = !self.shared.scheduler.is_process_dead(self.pid)
            && process.exec_gen() == self.exec_gen
            && process.has_thread(self.tid);
        if is_current {
            self.mark_running();
        }
        is_current
    }

    /// Runs `shim::FLUSH_SYNC` synchronously on this vCPU so `TLBI ASIDE1IS;
    /// DSB ISH; ISB` completes before returning to EL2.
    fn run_sync_flush(&mut self) -> Result<(), RunError> {
        self.sync_x0_to_vcpu()?;
        run_flush(self.shared, self.vcpu, shim::FLUSH_SYNC_OFFSET)
    }

    fn maybe_spawn_worker(&self) {
        spawn_worker(self.shared, self.scope);
    }
}

/// Grows the worker vCPU pool by one, up to its cap, for a thread just
/// queued.
fn spawn_worker<'scope, 'env>(shared: &'env Shared<'env>, scope: &'scope Scope<'scope, 'env>) {
    if let Some(slot_id) = shared.scheduler.try_claim_worker_slot() {
        let spawned = std::thread::Builder::new()
            .name("budwood-worker".into())
            .spawn_scoped(
                scope,
                priority::kept(move || run_worker(shared, scope, slot_id)),
            );
        if spawned.is_err() {
            // Worker 0 is already running, so the queued thread still runs.
            shared.scheduler.release_worker_slot(slot_id);
        }
    }
}

/// A new address space in `ram` with the shim mapped.
fn address_space(ram: &Arc<GuestRam>) -> Result<AddressSpace, RunError> {
    let mut mm = AddressSpace::new(Arc::clone(ram))?;
    let shim_code_len = HOST_PAGE_SIZE;
    mm.map_reserved(KERNEL_BASE, shim_code_len, KERNEL_SIZE - shim_code_len)
        .map_err(|e| RunError::Internal(format!("cannot map the shim: {e:?}")))?;
    Ok(mm)
}

/// How often init's thread looks whether the VM is stopping, between
/// requests.
const INIT_POLL: Duration = Duration::from_millis(100);

/// How often init's thread looks whether the Mac is short of memory, and how
/// long an app that ends has to give back its own before the next must.
const MEMORY_POLL: Duration = Duration::from_millis(500);

/// Does what control messages ask of init's `services` until the VM stops,
/// as init's main loop would, and ends apps while the Mac is short of memory,
/// or little is left of what programs may use, as `lmkd` would.
fn serve_services<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    services: &Services,
) {
    let mut looked = Instant::now();
    let mut ending = None;
    while !shared.stopping() {
        let request = services.next(INIT_POLL);
        let result = if let Some(request) = request {
            match request {
                Request::Start(index) => shared.start_service(scope, services, index),
                Request::Stop(index) => shared.stop_service(services, index),
            }
        } else {
            let apps = shared.init.apps;
            let rested = looked.elapsed() >= MEMORY_POLL;
            // Programs can take what is left faster than macOS runs short,
            // so for that the next ends as soon as the last has.
            let full = (rested || ending.is_none_or(|pid| shared.kernel.process(pid).is_none()))
                .then(|| apps.expendable(shared.init.ram.free()))
                .flatten();
            let (who, least) = if full.is_some() {
                ("Android", full)
            } else if rested {
                looked = Instant::now();
                ("the Mac", Pressure::now().expendable())
            } else {
                continue;
            };
            let Some(victim) = least.and_then(|least| apps.choose(least)) else {
                continue;
            };
            looked = Instant::now();
            ending = Some(victim.pid);
            shared.end_app(victim, who)
        };
        match result {
            Ok(None) => {}
            Ok(Some(outcome)) => return shared.finish(Ok(outcome)),
            Err(error) => return shared.finish(Err(error)),
        }
    }
}

impl<'env> Shared<'env> {
    /// Sets service `index`'s `init.svc.` property to `status`.
    fn set_status(&self, index: usize, status: &str) {
        if let (Some(services), Some(properties)) = (self.init.services, self.init.properties) {
            let name = crate::init::status_property(&services.get(index).name);
            properties.set(&name, status);
        }
    }

    /// Starts service `index` unless it runs, as init would: a new process
    /// of its user, with its limits, init's environment and the service's,
    /// its sockets, `/dev/null` for its standard files, a session of its own,
    /// and budwood for its parent. A service that cannot start is said so
    /// and stays stopped, as init leaves it.
    fn start_service<'scope>(
        &'env self,
        scope: &'scope Scope<'scope, 'env>,
        services: &Services,
        index: usize,
    ) -> Result<Option<Outcome>, RunError> {
        if services.running(index).is_some() {
            return Ok(None);
        }
        let service = services.get(index);
        let pid = self.kernel.alloc_id();
        let mm = address_space(self.init.ram)?;
        let ids = Identity {
            pid,
            ppid: 0,
            uid: service.uid,
            gid: service.gid,
        };
        let errno = |e: Errno| format!("{e:?}");
        let loaded = (|| {
            let mut process =
                Process::new(self.kernel, mm, ids, self.init.root.clone(), b"/").map_err(errno)?;
            process.set_credentials(Credentials::service(
                service.uid,
                service.gid,
                &service.groups,
                service.capabilities,
            ));
            for limit in services.limits().iter().chain(&service.rlimits) {
                process
                    .set_limit(limit.resource, limit.soft, limit.hard)
                    .map_err(errno)?;
            }
            process.null_stdio().map_err(errno)?;
            process.set_session(pid, pid);
            let mut env = self.init.env.to_vec();
            env.extend(
                service
                    .env
                    .iter()
                    .map(|(k, v)| format!("{k}={v}").into_bytes()),
            );
            for socket in &service.sockets {
                let path = format!("/dev/socket/{}", socket.name);
                let fd = process
                    .bind_init_socket(
                        path.as_bytes(),
                        socket.kind,
                        socket.mode,
                        socket.owner,
                        socket.pass_credentials,
                    )
                    .map_err(errno)?;
                let variable = InitSocket {
                    name: socket.name.clone(),
                    kind: socket.kind,
                }
                .variable();
                env.push(format!("{variable}={fd}").into_bytes());
            }
            let exec = ExecArgs {
                args: &service.args,
                env: &env,
                cpu: mac_cpu(),
                random: self.init.random,
            };
            let loaded = process
                .execve(service.program(), &exec)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((process, loaded))
        })();
        let (mut process, loaded) = match loaded {
            Ok(started) => started,
            Err(error) => {
                self.warn(&format!("cannot start service {}: {error}", service.name));
                self.set_status(index, "stopped");
                return Ok(None);
            }
        };
        // No vCPU has run in it, so nothing can hold a stale translation.
        if let Some(flush) = process.mm.take_flush_request(0) {
            process.mm.finish_flush(flush);
        }
        process
            .mm
            .set_window_space(Arc::clone(self.init.window_space));
        let process = self
            .kernel
            .add(process)
            .map_err(|PidInUse(pid)| RunError::Internal(format!("process {pid} already exists")))?;
        lock(self.processes).insert(pid, Arc::clone(&process));
        services.started(index, pid);
        self.set_status(index, "running");
        self.scheduler.add_thread(Ready::Run(ThreadContext {
            pid,
            tid: pid,
            exec_gen: 0,
            process,
            regs: Box::new(UserRegs {
                pc: loaded.entry,
                sp: loaded.stack_pointer,
                pstate: sysreg::SPSR_EL0T,
                ..UserRegs::default()
            }),
            tpidr_el0: 0,
            urgent: false,
        }));
        spawn_worker(self, scope);
        Ok(None)
    }

    /// Stops service `index` if it runs, as init does: `SIGKILL`.
    fn stop_service(&self, services: &Services, index: usize) -> Result<Option<Outcome>, RunError> {
        let Some(pid) = services.running(index) else {
            return Ok(None);
        };
        self.deliver_external_signal(&ExternalSignal::from_outside(vec![pid], Signal::SIGKILL))
    }

    /// Ends the app `victim`, if it is still the same one, as `who` is short
    /// of memory. Android starts it again if it is opened.
    fn end_app(&self, victim: Victim, who: &str) -> Result<Option<Outcome>, RunError> {
        let Some(process) = self.kernel.process(victim.pid) else {
            return Ok(None);
        };
        let name = {
            let process = lock(&process);
            if process.credentials().uid.real != victim.uid {
                return Ok(None);
            }
            process.name()
        };
        let pid = victim.pid;
        self.warn(&format!("{who} is short of memory: ending {name} ({pid})"));
        let kill = ExternalSignal::from_outside(vec![pid], Signal::SIGKILL);
        self.deliver_external_signal(&kill)
    }

    /// Says `message` on budwood's standard error.
    fn warn(&self, message: &str) {
        let _ = writeln!(io::stderr(), "budwood: {message}");
    }
}

/// Formats a call for `--trace`, as [`Process::describe_call`] described
/// it, and its result, strace style. Calls from threads other than the main
/// one name the thread.
fn format_trace(
    thread: Option<Tid>,
    call: &str,
    result: &Result<SyscallResult, SyscallError>,
) -> String {
    let outcome = match result {
        Ok(SyscallResult::Return(value)) => match Errno::from_syscall_return(*value) {
            Some(errno) => format!("-{} {errno:?}", -value.cast_signed()),
            None => format!("{value:#x}"),
        },
        Ok(SyscallResult::Exit(status)) => format!("exit {status}"),
        Ok(SyscallResult::ThreadExit) => "thread exit".into(),
        Ok(SyscallResult::Killed(signal)) => format!("killed by {signal}"),
        Ok(SyscallResult::Stopped(signal)) => format!("stopped by {signal}"),
        Ok(SyscallResult::Spawn(thread)) => format!("{:#x} (new thread)", thread.tid),
        Ok(SyscallResult::Block(_)) => "blocked".into(),
        Ok(SyscallResult::ProcessFile(_)) => "asks another process".into(),
        Ok(SyscallResult::Flush(_)) => "flushes".into(),
        Ok(SyscallResult::Read(_)) => "reads".into(),
        Ok(SyscallResult::Wait(_)) => "waits".into(),
        Ok(SyscallResult::SigReturn) => "registers restored".into(),
        Ok(SyscallResult::Yield | SyscallResult::Membarrier | SyscallResult::Signal(_)) => {
            "0x0".into()
        }
        Ok(SyscallResult::Fork(child)) => format!("{:#x} (new process)", child.pid),
        Ok(SyscallResult::Exec(loaded)) => format!("exec entry {:#x}", loaded.entry),
        Err(error) => error.to_string(),
    };
    match thread {
        Some(tid) => format!("[tid {tid}] {call} = {outcome}"),
        None => format!("{call} = {outcome}"),
    }
}

fn trace(thread: Option<Tid>, call: &str, result: &Result<SyscallResult, SyscallError>) {
    // Tracing is best effort: a closed stderr must not stop the guest.
    let _ = writeln!(
        io::stderr(),
        "[budwood] {}",
        format_trace(thread, call, result)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use lx::syscall::table::nr;

    #[test]
    fn dev_socket_is_cleaned_only_when_no_other_budwood_uses_the_root() {
        let dir = std::env::temp_dir().join(format!("budwood-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("dev/socket")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let root = Root::new(&dir);
        let socket = dir.join("dev/socket/s");
        let bind = || drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        bind();
        let first = claim_root(&dir, &root);
        assert!(!socket.exists(), "left by an earlier run");
        bind();
        let second = claim_root(&dir, &root);
        assert!(socket.exists(), "the first may be using it");
        // The second still uses the root.
        drop(first);
        let third = claim_root(&dir, &root);
        assert!(socket.exists());
        drop((second, third));
        assert!(claim_root(&dir, &root).is_some());
        assert!(!socket.exists(), "no one is left");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(claim_root(&dir, &root).is_none());
    }

    #[test]
    fn trace_formats_results() {
        let call = "write(0x1, 0x1000, 0x5, 0x0, 0x0, 0x0)";
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Return(5))),
            format!("{call} = 0x5")
        );
        assert_eq!(
            format_trace(
                None,
                call,
                &Ok(SyscallResult::Return(Errno::EFAULT.as_syscall_return()))
            ),
            format!("{call} = -14 EFAULT")
        );
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Killed(Signal::SIGABRT))),
            format!("{call} = killed by SIGABRT (6)")
        );
        assert_eq!(
            format_trace(None, call, &Err(SyscallError::Unimplemented)),
            format!("{call} = not implemented")
        );
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Exit(3))),
            format!("{call} = exit 3")
        );
        assert_eq!(
            format_trace(Some(77), call, &Ok(SyscallResult::ThreadExit)),
            format!("[tid 77] {call} = thread exit")
        );
        let thread = NewThread {
            tid: 0x50,
            stack: None,
            tls: None,
        };
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Spawn(thread))),
            format!("{call} = 0x50 (new thread)")
        );
    }

    #[test]
    fn strict_mode_error_explains_the_way_out() {
        let error = RunError::Syscall {
            number: nr::CLONE3,
            args: [0; 6],
            pc: 0x40_1000,
            error: SyscallError::Unimplemented,
        };
        let message = error.to_string();
        assert!(
            message.contains("clone3 (435) not implemented"),
            "{message}"
        );
        assert!(message.contains("--permissive"), "{message}");
    }
}
