//! The files under `/proc` and `/sys` that programs read to learn about
//! themselves and the machine, generated from the process's state, and
//! files the runtime provides.

use std::cell::RefCell;
use std::sync::PoisonError;

use crate::creds::{Credentials, Ids};
use crate::errno::Errno;
use crate::fs::{DirEntry, Listing, OpenFile};
use crate::kernel::Kernel;
use crate::layout::PAGE_SIZE;
use crate::mem::GuestRam;
use crate::process::{Process, Tid};
use crate::selinux::{AttrFile, AttrName};
use crate::syscall::may_access;
use crate::vma::{Backing, Vma, VmaKind};

/// Where the name column starts in `/proc/self/maps` (Linux pads the
/// fields before it to 72 characters, then adds a space).
const MAPS_NAME_COLUMN: usize = 72;

/// The number of CPUs the guest sees: as many as the host has, up to 64.
pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(64)
}

/// How fast the slower CPUs and the others get, in kHz: what the first Apple
/// Silicon's do, which later ones exceed. macOS does not say.
const CPU_SPEEDS: [u32; 2] = [2_064_000, 3_204_000];

/// `/proc/cpuinfo`: each CPU, with the features that `hwcap` (`AT_HWCAP`) has.
fn cpuinfo(hwcap: u64) -> String {
    /// The features' names, by their bits.
    const NAMES: [&str; 2] = ["fp", "asimd"];
    let features: String = (NAMES.iter().enumerate())
        .filter(|(bit, _)| hwcap & (1 << bit) != 0)
        .map(|(_, name)| format!(" {name}"))
        .collect();
    // The architectural timer's rate, doubled, which Linux gives as BogoMIPS.
    // The maker is Apple; which part it is, is not known.
    (0..cpu_count())
        .map(|cpu| {
            format!(
                "processor\t: {cpu}\nBogoMIPS\t: 48.00\nFeatures\t:{features}\n\
                 CPU implementer\t: 0x61\nCPU architecture: 8\nCPU variant\t: 0x0\n\
                 CPU part\t: 0x000\nCPU revision\t: 0\n\n"
            )
        })
        .collect()
}

/// The file at `path` in `/sys/devices/system/cpu`: which CPUs there are, or
/// how fast one gets.
fn cpu_file(path: &[u8]) -> Option<String> {
    let cpus = cpu_count();
    let path = std::str::from_utf8(path).ok()?;
    if matches!(path, "possible" | "present" | "online") {
        return Some(format!("0-{}\n", cpus - 1));
    }
    let (cpu, file) = path.strip_prefix("cpu")?.split_once("/cpufreq/")?;
    let is_number = !cpu.is_empty() && cpu.bytes().all(|b| b.is_ascii_digit());
    let cpu: usize = cpu.parse().ok().filter(|&cpu| is_number && cpu < cpus)?;
    let is_fast = cpu >= crate::platform::slow_cpus();
    matches!(file, "cpuinfo_max_freq" | "scaling_max_freq")
        .then(|| format!("{}\n", CPU_SPEEDS[usize::from(is_fast)]))
}

/// One `/proc/self/maps` line, without the newline. `None` for ranges that
/// Linux would not list.
fn maps_line(vma: &Vma) -> Option<String> {
    let (offset, name): (u64, Option<String>) = match (&vma.kind, &vma.backing) {
        (VmaKind::Reserved, _) => return None,
        (_, Backing::File { file, offset }) => (
            *offset,
            Some(String::from_utf8_lossy(file.name()).into_owned()),
        ),
        (_, Backing::Shared { window, offset, .. }) => (
            *offset,
            Some(String::from_utf8_lossy(window.file().name()).into_owned()),
        ),
        (VmaKind::Heap, _) => (0, Some("[heap]".into())),
        (VmaKind::Stack, _) => (0, Some("[stack]".into())),
        (VmaKind::SigPage, _) => (0, Some("[sigpage]".into())),
        (VmaKind::Vdso, _) => (0, Some("[vdso]".into())),
        _ => (0, vma.name.as_ref().map(|name| format!("[anon:{name}]"))),
    };
    let flag = |on: bool, c: char| if on { c } else { '-' };
    // Device and inode are not tracked; Linux shows 00:00 and 0 for
    // anonymous memory.
    let shared = matches!(vma.backing, Backing::Shared { .. });
    let header = format!(
        "{:08x}-{:08x} {}{}{}{} {offset:08x} 00:00 0 ",
        vma.start,
        vma.end,
        flag(vma.prot.read, 'r'),
        flag(vma.prot.write, 'w'),
        flag(vma.prot.exec, 'x'),
        if shared { 's' } else { 'p' },
    );
    Some(match name {
        Some(name) => format!("{header:<MAPS_NAME_COLUMN$} {name}"),
        None => header,
    })
}

/// `ARM64`'s vmalloc area, in KiB, as Linux 6.12 has it for 4 KiB pages and
/// 39-bit addresses: half of the kernel's 512 GiB, without 2 GiB of modules,
/// 4 GiB of page descriptors, and 1 GiB and 8 MiB beside those.
const VMALLOC_TOTAL_KB: u64 = 261_087_232;

/// How much of `ram` programs are told there is, is handed out and is free,
/// in KiB.
///
/// Like Linux, which keeps a 64-byte `struct page` for each 4 KiB page, the
/// total leaves out a 64th. It is so never a round number of GiB, which
/// Unreal Engine 4's allocator does not survive: it takes the low 32 bits of
/// the total, and crashes if they are 0.
///
/// No more is free than the host has `available`, if it says: guest RAM is
/// taken from it page by page.
pub(crate) fn ram_in_kb(ram: &GuestRam, available: Option<u64>) -> [u64; 3] {
    let kb = |bytes: u64| bytes / 1024;
    let total = kb(ram.len() - ram.len() / 64);
    let used = kb(ram.allocated_frames() * PAGE_SIZE).min(total);
    [
        total,
        used,
        (total - used).min(available.map_or(u64::MAX, kb)),
    ]
}

/// `/proc/meminfo` for the guest's RAM `ram`: every line Linux has, so
/// that parsers find what they look for. The frames handed out are the
/// programs' anonymous memory; host files are mapped as windows, outside
/// RAM, so there is no page cache, and there is no swap.
fn meminfo(ram: &GuestRam, available: Option<u64>) -> String {
    let [total, used, free] = ram_in_kb(ram, available);
    let mut text = String::new();
    let mut line = |label: &str, value: u64, unit: &str| {
        text.push_str(&format!("{:<16}{value:>8}{unit}\n", format!("{label}:")));
    };
    for (label, value) in [
        ("MemTotal", total),
        ("MemFree", free),
        ("MemAvailable", free),
        ("Buffers", 0),
        ("Cached", 0),
        ("SwapCached", 0),
        ("Active", used),
        ("Inactive", 0),
        ("Active(anon)", used),
        ("Inactive(anon)", 0),
        ("Active(file)", 0),
        ("Inactive(file)", 0),
        ("Unevictable", 0),
        ("Mlocked", 0),
        ("SwapTotal", 0),
        ("SwapFree", 0),
        ("Zswap", 0),
        ("Zswapped", 0),
        ("Dirty", 0),
        ("Writeback", 0),
        ("AnonPages", used),
        ("Mapped", 0),
        ("Shmem", 0),
        ("KReclaimable", 0),
        ("Slab", 0),
        ("SReclaimable", 0),
        ("SUnreclaim", 0),
        ("KernelStack", 0),
        ("ShadowCallStack", 0),
        ("PageTables", 0),
        ("SecPageTables", 0),
        ("NFS_Unstable", 0),
        ("Bounce", 0),
        ("WritebackTmp", 0),
        // Linux's default overcommit ratio, 50%, with no swap.
        ("CommitLimit", total / 2),
        ("Committed_AS", used),
        ("VmallocTotal", VMALLOC_TOTAL_KB),
        ("VmallocUsed", 0),
        ("VmallocChunk", 0),
        ("Percpu", 0),
        ("AnonHugePages", 0),
        ("ShmemHugePages", 0),
        ("ShmemPmdMapped", 0),
        ("FileHugePages", 0),
        ("FilePmdMapped", 0),
        ("CmaTotal", 0),
        ("CmaFree", 0),
        ("Unaccepted", 0),
    ] {
        line(label, value, " kB");
    }
    for label in [
        "HugePages_Total",
        "HugePages_Free",
        "HugePages_Rsvd",
        "HugePages_Surp",
    ] {
        line(label, 0, "");
    }
    line("Hugepagesize", 2048, " kB");
    line("Hugetlb", 0, " kB");
    text
}

/// A thread's name, up to its NUL.
fn until_nul(name: &[u8]) -> &[u8] {
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    &name[..len]
}

/// A thread's name as `status` shows it: up to its NUL, with newlines and
/// backslashes escaped, so that it stays on its line.
fn status_name(name: &[u8; 16]) -> String {
    String::from_utf8_lossy(until_nul(name))
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
}

/// A thread's name as its `comm` file has it.
fn comm(name: &[u8; 16]) -> Vec<u8> {
    [until_nul(name), b"\n"].concat()
}

/// What a process's call needs of other processes, and was told.
#[derive(Debug, Default)]
pub(crate) struct Others {
    /// The file the call could not go on without.
    pub(crate) asked: RefCell<Option<ProcessFile>>,
    /// The one it asked for, with its contents if it exists.
    pub(crate) answer: Option<(ProcessFile, Option<Vec<u8>>)>,
}

/// A `task/<tid>/<file>` path below `/proc/<pid>/`, as the tid and file.
fn task_file(rest: &[u8]) -> Option<(Tid, &[u8])> {
    let task = rest.strip_prefix(b"task/")?;
    let slash = task.iter().position(|&b| b == b'/')?;
    Some((id(&task[..slash])?, &task[slash + 1..]))
}

/// The process or thread ID that `name` is, only as the kernel writes it.
fn id(name: &[u8]) -> Option<u32> {
    let id: u32 = std::str::from_utf8(name).ok()?.parse().ok()?;
    (id.to_string().as_bytes() == name).then_some(id)
}

/// A file under `/proc/<pid>/` that every process may read of another.
///
/// A call runs with its own process locked, and locking another from there
/// would deadlock when two read each other. The runtime asks the kernel for
/// the contents ([`Kernel::process_file`]) with the caller unlocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessFile {
    pid: u32,
    /// Its path below `/proc/<pid>/`.
    name: Vec<u8>,
    /// Who asks, if it is only for whoever may trace the process.
    asks: Option<Credentials>,
}

impl ProcessFile {
    /// The file at canonical guest path `path`, if it is one, for `caller`.
    fn at(path: &[u8], caller: &Credentials) -> Option<Self> {
        let rest = path.strip_prefix(b"/proc/")?;
        let slash = rest.iter().position(|&b| b == b'/')?;
        let pid = id(&rest[..slash])?;
        let name = &rest[slash + 1..];
        let of_thread =
            |name: &[u8]| matches!(name, b"stat" | b"status" | b"comm" | b"attr/current");
        let known = matches!(name, b"cmdline" | b"maps")
            || of_thread(name)
            || task_file(name).is_some_and(|(_, name)| of_thread(name));
        known.then(|| Self {
            pid,
            name: name.to_vec(),
            asks: (name == b"maps").then(|| caller.clone()),
        })
    }
}

/// What is left of a process that ended, until its parent collects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Zombie {
    pub(crate) name: [u8; 16],
    pub(crate) ppid: u32,
    pub(crate) pgid: u32,
    pub(crate) sid: u32,
    pub(crate) uid: u32,
}

impl Zombie {
    /// Its file `file`, which has only what Linux still knows of one.
    fn file(&self, file: &ProcessFile) -> Option<Vec<u8>> {
        let (pid, uid) = (file.pid, self.uid);
        match file.name.as_slice() {
            b"stat" => {
                let mut fields = vec!["0".to_owned(); 50];
                for (number, value) in [
                    (3, "Z".to_owned()),
                    (4, self.ppid.to_string()),
                    (5, self.pgid.to_string()),
                    (6, self.sid.to_string()),
                    (8, "-1".into()),
                    (18, "20".into()),
                    (38, "17".into()),
                ] {
                    fields[number - 3] = value;
                }
                let name = String::from_utf8_lossy(until_nul(&self.name));
                Some(format!("{pid} ({name}) {}\n", fields.join(" ")).into_bytes())
            }
            b"status" => {
                let (name, ppid) = (status_name(&self.name), self.ppid);
                let text = format!(
                    "Name:\t{name}\nState:\tZ (zombie)\nTgid:\t{pid}\nPid:\t{pid}\n\
                     PPid:\t{ppid}\nTracerPid:\t0\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                     Threads:\t1\n"
                );
                Some(text.into_bytes())
            }
            b"cmdline" => Some(Vec::new()),
            b"comm" => Some(comm(&self.name)),
            _ => None,
        }
    }
}

impl Kernel {
    /// The contents of another process's `file`, or `None` if there is no
    /// such process or thread. Must not be called with any process lock held.
    pub fn process_file(&self, file: &ProcessFile) -> Option<Vec<u8>> {
        // Any of its threads names a process, though only the first is listed.
        let pid = self.process_of_thread(file.pid)?;
        if let Some(process) = self.process(pid) {
            let process = process.lock().unwrap_or_else(PoisonError::into_inner);
            // As if there were none, where Linux says `EACCES`.
            if let Some(caller) = &file.asks
                && !may_access(caller, process.credentials())
            {
                return None;
            }
            if pid != file.pid && !matches!(file.name.as_slice(), b"cmdline" | b"maps") {
                let of_thread = [format!("task/{}/", file.pid).as_bytes(), &file.name].concat();
                return process.process_file(&of_thread, false);
            }
            return process.process_file(&file.name, false);
        }
        self.zombie(file.pid)?.file(file)
    }
}

impl Process {
    /// Its main thread's name. An Android app's is the end of its package's.
    pub fn name(&self) -> String {
        String::from_utf8_lossy(until_nul(&self.leader().name)).into_owned()
    }

    /// Takes `contents`, which [`Kernel::process_file`] had for `file`, for
    /// the call that is then made again.
    pub fn answer(&mut self, file: ProcessFile, contents: Option<Vec<u8>>) {
        self.others.answer = Some((file, contents));
    }

    /// The contents of `file`, another process's, if they are known. If
    /// not, the call must ask for them.
    fn other_file(&self, file: ProcessFile) -> Option<Vec<u8>> {
        if let Some((known, contents)) = &self.others.answer
            && *known == file
        {
            return contents.clone();
        }
        self.others.asked.replace(Some(file));
        None
    }

    /// The file `name` below `/proc/<pid>/`, of those others may read, as
    /// the process itself sees it, or as others do.
    fn process_file(&self, name: &[u8], own: bool) -> Option<Vec<u8>> {
        let pid = self.ids().pid;
        Some(match name {
            b"stat" => self.stat_line(None, own).into_bytes(),
            b"status" => self.status(pid).into_bytes(),
            b"cmdline" => self.cmdline().to_vec(),
            b"comm" => comm(&self.leader().name),
            b"maps" => self.maps(),
            b"attr/current" => self.label(pid),
            _ => match task_file(name)? {
                (tid, b"stat") if self.has_thread(tid) => {
                    self.stat_line(Some(tid), own).into_bytes()
                }
                (tid, b"status") if self.has_thread(tid) => self.status(tid).into_bytes(),
                (tid, b"comm") if self.has_thread(tid) => comm(&self.thread_by_tid(tid).name),
                (tid, b"attr/current") if self.has_thread(tid) => self.label(tid),
                _ => return None,
            },
        })
    }

    /// The SELinux context of thread `tid`, as others read it.
    fn label(&self, tid: Tid) -> Vec<u8> {
        let path = format!("/proc/{}/task/{tid}/attr/current", self.ids().pid);
        self.attr_file(path.as_bytes())
            .map_or_else(Vec::new, |attr| attr.contents())
    }

    /// The SELinux attribute file at canonical guest path `path`, if it is
    /// one: `attr/<name>` below `/proc/thread-self/`, `/proc/self/`,
    /// `/proc/<pid>/` or one of its `task/<tid>/`. `/proc/self` is the
    /// main thread, as on Linux.
    pub(crate) fn attr_file(&self, path: &[u8]) -> Option<AttrFile> {
        let pid = format!("/proc/{}/", self.ids().pid);
        let (tid, file) = if let Some(file) = path.strip_prefix(b"/proc/thread-self/") {
            (self.current_tid(), file)
        } else {
            let rest = path
                .strip_prefix(b"/proc/self/")
                .or_else(|| path.strip_prefix(pid.as_bytes()))?;
            match task_file(rest) {
                Some((tid, file)) if self.has_thread(tid) => (tid, file),
                Some(_) => return None,
                None => (self.ids().pid, rest),
            }
        };
        let name = AttrName::from_name(file.strip_prefix(b"attr/")?)?;
        let thread = if self.has_thread(tid) {
            self.thread_by_tid(tid)
        } else {
            self.leader()
        };
        let own = tid == self.current_tid();
        Some(AttrFile::new(path, thread.security.clone(), name, own))
    }

    /// The generated or runtime-provided file at canonical guest path
    /// `path`, opened read-only, or `None` if it is not one.
    pub(crate) fn open_generated(&self, path: &[u8]) -> Option<Result<OpenFile, Errno>> {
        if let Some(host) = self.kernel().live_file(path) {
            return Some(OpenFile::from_host_path(path, &host));
        }
        if let Some(listing) = self.generated_listing(path) {
            // By number, as `self` is another process to whoever is given it.
            let path = match (listing, path.strip_prefix(b"/proc/self")) {
                (Listing::Fds, _) | (_, None) => path.to_vec(),
                (_, Some(rest)) => [format!("/proc/{}", self.ids().pid).as_bytes(), rest].concat(),
            };
            return Some(OpenFile::listing(&path, listing));
        }
        let contents = self.generated_file(path)?;
        Some(OpenFile::from_contents(path, &contents))
    }

    /// Whether canonical guest path `path` is a generated or
    /// runtime-provided file.
    pub(crate) fn is_generated(&self, path: &[u8]) -> bool {
        self.kernel().live_file(path).is_some()
            || self.generated_listing(path).is_some()
            || self.generated_file(path).is_some()
    }

    /// Whether process `pid` exists as far as this one can tell from `/proc`
    /// (see [`Kernel::hide_processes`]).
    fn sees(&self, pid: u32) -> bool {
        let Some(group) = self.kernel().sees_processes() else {
            return true;
        };
        let own = self.credentials();
        let may_trace = |other: Credentials| may_access(own, &other);
        pid == self.ids().pid
            || own.in_group(group)
            || self.kernel().credentials_of(pid).is_some_and(may_trace)
    }

    /// Whether canonical guest path `path` is below the directory of a
    /// process this one does not see.
    fn is_hidden(&self, path: &[u8]) -> bool {
        let below = path.strip_prefix(b"/proc/").unwrap_or_default();
        let first = below.split(|&b| b == b'/').next();
        let owner = first
            .and_then(id)
            .and_then(|tid| self.kernel().process_of_thread(tid));
        owner.is_some_and(|pid| !self.sees(pid))
    }

    /// The directory the runtime lists at canonical guest path `path`, or
    /// `None` if it is not one. Slashes may follow a directory's name.
    pub(crate) fn generated_listing(&self, mut path: &[u8]) -> Option<Listing> {
        while let Some(rest) = path.strip_suffix(b"/") {
            path = rest;
        }
        let path = path.strip_prefix(b"/proc/")?;
        let slash = path.iter().position(|&b| b == b'/');
        let (process, rest) = path.split_at(slash.unwrap_or(path.len()));
        let own = self.ids().pid;
        // Any of its threads names a process, though only the first is listed.
        // An ended one's ID is in use until its parent collects it.
        let owner = |tid| {
            let pid = self.kernel().process_of_thread(tid)?;
            self.sees(pid).then_some(pid)
        };
        let pid = if process == b"self" {
            own
        } else {
            owner(id(process)?)?
        };
        match rest {
            b"" => Some(Listing::Process(pid)),
            b"/fd" if pid == own => Some(Listing::Fds),
            b"/task" => Some(Listing::Threads(pid)),
            _ => (owner(id(rest.strip_prefix(b"/task/")?)?)? == pid).then_some(Listing::Thread),
        }
    }

    /// The entries of `listing` as this process sees it now: for
    /// `/proc/self/fd`, a link for each open descriptor, for
    /// `/proc/<pid>/task`, a directory for each thread, and for the others,
    /// what can be opened there.
    pub(crate) fn list(&self, listing: Listing) -> Vec<DirEntry> {
        // Linux's procfs makes up inode numbers too; these only differ.
        let entry = |ino: u64, kind: u8, name: String| DirEntry {
            ino,
            kind,
            name: name.into_bytes(),
        };
        let numbered = |number: u64, kind| entry(3 + number, kind, number.to_string());
        let mut entries = vec![
            entry(1, libc::DT_DIR, ".".into()),
            entry(2, libc::DT_DIR, "..".into()),
        ];
        match listing {
            Listing::Fds => {
                let fds = self.fds.open_fds();
                entries.extend(fds.map(|fd| numbered(fd as u64, libc::DT_LNK)));
            }
            Listing::Threads(pid) => {
                let tids = self.kernel().threads_of(pid).into_iter();
                entries.extend(tids.map(|tid| numbered(tid.into(), libc::DT_DIR)));
            }
            Listing::Process(pid) => {
                let shared = [
                    ("task", libc::DT_DIR),
                    ("cgroup", libc::DT_REG),
                    ("cmdline", libc::DT_REG),
                    ("comm", libc::DT_REG),
                    ("maps", libc::DT_REG),
                    ("stat", libc::DT_REG),
                    ("status", libc::DT_REG),
                ];
                let own = [
                    ("exe", libc::DT_LNK),
                    ("fd", libc::DT_DIR),
                    ("mounts", libc::DT_REG),
                ];
                let own = own.into_iter().filter(|_| pid == self.ids().pid);
                let names = (3..).zip(shared.into_iter().chain(own));
                entries.extend(names.map(|(ino, (name, kind))| entry(ino, kind, name.into())));
            }
            Listing::Thread => {
                let names = (3..).zip(["comm", "stat", "status"]);
                entries.extend(names.map(|(ino, name)| entry(ino, libc::DT_REG, name.into())));
            }
        }
        entries
    }

    /// The contents of a generated file at canonical guest path `path`, or
    /// `None` if it is not one.
    pub(crate) fn generated_file(&self, path: &[u8]) -> Option<Vec<u8>> {
        if let Some(contents) = self.kernel().provided_file(path) {
            return Some(contents.to_vec());
        }
        if let Some(attr) = self.attr_file(path) {
            return Some(attr.contents());
        }
        let pid = self.ids().pid.to_string();
        if let Some(rest) = path
            .strip_prefix(b"/proc/self/")
            .or_else(|| path.strip_prefix(format!("/proc/{pid}/").as_bytes()))
        {
            return match rest {
                b"cgroup" => self.kernel().cgroups().membership(self.ids().pid),
                b"mounts" => Some(self.root().list_mounts()),
                _ => self.process_file(rest, true),
            };
        }
        if self.is_hidden(path) {
            return None;
        }
        if let Some(file) = ProcessFile::at(path, self.credentials()) {
            return self.other_file(file);
        }
        if let Some(contents) = crate::selinux::selinuxfs_file(path) {
            return Some(contents);
        }
        // Any process's: the kernel knows it without asking the process.
        if let Some(pid) = path
            .strip_prefix(b"/proc/")
            .and_then(|rest| rest.strip_suffix(b"/cgroup"))
            .and_then(|pid| std::str::from_utf8(pid).ok()?.parse().ok())
        {
            // A thread is in its process's.
            let pid = if self.has_thread(pid) {
                self.ids().pid
            } else {
                pid
            };
            return self.kernel().cgroups().membership(pid);
        }
        if let Some(file) = path.strip_prefix(b"/sys/devices/system/cpu/") {
            return cpu_file(file).map(String::into_bytes);
        }
        match path {
            b"/proc/cpuinfo" => Some(cpuinfo(self.hwcap()).into_bytes()),
            b"/proc/version" => {
                let release = String::from_utf8_lossy(crate::syscall::KERNEL_RELEASE);
                Some(format!("Linux version {release} (budwood) #1 SMP\n").into_bytes())
            }
            b"/proc/stat" => {
                let mut text = String::from("cpu  0 0 0 0 0 0 0 0 0 0\n");
                for cpu in 0..cpu_count() {
                    text.push_str(&format!("cpu{cpu} 0 0 0 0 0 0 0 0 0 0\n"));
                }
                text.push_str(
                    "intr 0\nctxt 0\nbtime 0\nprocesses 1\nprocs_running 1\n\
                     procs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n",
                );
                Some(text.into_bytes())
            }
            b"/proc/mounts" => Some(self.root().list_mounts()),
            b"/proc/config.gz" => Some(crate::kconfig::config_gz()),
            // One line for each controller.
            b"/proc/cgroups" => Some(b"#subsys_name\thierarchy\tnum_cgroups\tenabled\n".to_vec()),
            b"/proc/meminfo" => {
                let available = crate::platform::available_memory();
                Some(meminfo(self.mm.ram(), available).into_bytes())
            }
            _ => None,
        }
    }

    /// The message Bionic's `android_set_abort_message` left before the
    /// program aborted, as a tombstone would show it. Bionic keeps it in an
    /// anonymous mapping named `abort message`: two magic words, the
    /// structure's total size, then the NUL-terminated text.
    pub fn abort_message(&mut self) -> Option<String> {
        const HEADER: u64 = 24;
        let vma = self
            .mm
            .vmas()
            .find(|v| v.name.as_deref() == Some("abort message"))?;
        let (start, mapped) = (vma.start, vma.end - vma.start);
        let mut size = [0u8; 8];
        self.mm.read_user(start + 16, &mut size).ok()?;
        // The program is crashing, and may have written anything there.
        let size = Some(u64::from_le_bytes(size)).filter(|&size| size <= mapped)?;
        let len = size.checked_sub(HEADER + 1)?;
        let mut text = vec![0u8; usize::try_from(len).ok()?];
        self.mm.read_user(start + HEADER, &mut text).ok()?;
        text.truncate(until_nul(&text).len());
        Some(String::from_utf8_lossy(&text).into_owned())
    }

    /// `/proc/self/stat`, or with `task`, `/proc/self/task/<task>/stat`:
    /// 52 fields after the name. What the runtime does not track (CPU
    /// times, fault counts, the code and data bounds) is 0, as Linux shows
    /// fields a reader may not see. A thread's line has its own ID, name,
    /// nice value, mask and pending signals, without the process's. Only the
    /// process's `own` has where its stack starts, as on Linux, which hides
    /// addresses from whoever may not trace it.
    fn stat_line(&self, task: Option<Tid>, own: bool) -> String {
        let ids = self.ids();
        let (id, thread) = match task {
            Some(tid) => (tid, self.thread_by_tid(tid)),
            None => (ids.pid, self.leader()),
        };
        let comm = String::from_utf8_lossy(until_nul(&thread.name));
        let vsize = self.mm.mapped_bytes();
        let rss = self.mm.resident_bytes() / PAGE_SIZE;
        let nice = thread.nice;
        let scheduling = thread.scheduling;
        let priority = match i64::from(scheduling.priority) {
            0 => i64::from(20 + nice),
            real_time => -1 - real_time,
        };
        let signals = &self.signals;
        let shared = if task.is_some() {
            0
        } else {
            signals.pending.set()
        };
        let pending = thread.signals.pending.set() | shared;
        let fields: [String; 50] = [
            self.state(id)[..1].into(), // 3 state
            ids.ppid.to_string(),       // 4 ppid
            self.pgid().to_string(),    // 5 pgrp
            self.sid().to_string(),     // 6 session
            "0".into(),                 // 7 tty_nr
            "-1".into(),                // 8 tpgid
            "0".into(),                 // 9 flags
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(), // 10-13 fault counts
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),                      // 14-17 CPU times
            priority.to_string(),            // 18 priority
            nice.to_string(),                // 19 nice
            self.thread_count().to_string(), // 20 num_threads
            "0".into(),                      // 21 itrealvalue
            "0".into(),                      // 22 starttime
            vsize.to_string(),               // 23 vsize
            rss.to_string(),                 // 24 rss
            u64::MAX.to_string(),            // 25 rsslim
            "0".into(),
            "0".into(), // 26-27 startcode, endcode
            if own { self.start_stack() } else { 0 }.to_string(), // 28 startstack
            "0".into(),
            "0".into(),                                // 29-30 kstkesp, kstkeip
            pending.to_string(),                       // 31 pending signals
            thread.signals.mask.to_string(),           // 32 blocked
            signals.with_handler(Some(1)).to_string(), // 33 sigignore
            signals.with_handler(None).to_string(),    // 34 sigcatch
            "0".into(),
            "0".into(),
            "0".into(),  // 35-37 wchan, nswap, cnswap
            "17".into(), // 38 exit_signal: SIGCHLD
            "0".into(),
            scheduling.priority.to_string(),
            scheduling.policy.to_string(), // 39-41 processor, rt_priority, policy
            "0".into(),
            "0".into(),
            "0".into(), // 42-44 I/O delay, guest times
            "0".into(),
            "0".into(),
            "0".into(), // 45-47 data and brk bounds
            "0".into(),
            "0".into(), // 48-49 argument bounds
            "0".into(), // 50 env_start
            "0".into(),
            "0".into(), // 51-52 env_end, exit_code
        ];
        format!("{id} ({comm}) {}\n", fields.join(" "))
    }

    /// What thread `tid` is doing, or that the main one ended.
    fn state(&self, tid: Tid) -> &'static str {
        if !self.has_thread(tid) {
            "Z (zombie)"
        } else if self.is_blocked(tid) {
            "S (sleeping)"
        } else {
            "R (running)"
        }
    }

    /// `/proc/self/task/<tid>/status`, or `/proc/self/status` for the main
    /// thread: Linux's lines, in its order, leaving out those for what lx
    /// does not track.
    fn status(&self, tid: Tid) -> String {
        let ids = self.ids();
        // The main thread's outlives it, as `/proc/self` does.
        let thread = if self.has_thread(tid) {
            self.thread_by_tid(tid)
        } else {
            self.leader()
        };
        let state = self.state(tid);
        let creds = self.credentials();
        let four = |ids: Ids| format!("{}\t{}\t{}\t{}", ids.real, ids.effective, ids.saved, ids.fs);
        let groups: String = creds.groups().iter().map(|g| format!("{g} ")).collect();
        let kb = |bytes: u64| format!("{:>8} kB", bytes / 1024);
        let mask = |bits: u64| format!("{bits:016x}");
        let resident = self.mm.resident_set();
        let caps = &creds.caps;
        let lines = [
            ("Name", status_name(&thread.name)),
            ("Umask", format!("{:04o}", self.umask)),
            ("State", state.into()),
            ("Tgid", ids.pid.to_string()),
            ("Pid", tid.to_string()),
            ("PPid", ids.ppid.to_string()),
            ("TracerPid", self.kernel().tracer_of(tid).to_string()),
            ("Uid", four(creds.uid)),
            ("Gid", four(creds.gid)),
            ("Groups", groups),
            ("VmSize", kb(self.mm.mapped_bytes())),
            ("VmLck", kb(self.mm.total_locked())),
            ("VmHWM", kb(self.mm.peak_resident_bytes())),
            ("VmRSS", kb(resident.total())),
            ("RssAnon", kb(resident.anonymous)),
            ("RssFile", kb(resident.file)),
            ("RssShmem", kb(resident.shared_memory)),
            // The guest has no swap; macOS's paging is its own.
            ("VmSwap", kb(0)),
            ("Threads", self.thread_count().to_string()),
            ("SigPnd", mask(thread.signals.pending.set())),
            ("ShdPnd", mask(self.signals.pending.set())),
            ("SigBlk", mask(thread.signals.mask)),
            ("SigIgn", mask(self.signals.with_handler(Some(1)))),
            ("SigCgt", mask(self.signals.with_handler(None))),
            ("CapInh", mask(caps.inheritable)),
            ("CapPrm", mask(caps.permitted)),
            ("CapEff", mask(caps.effective)),
            ("CapBnd", mask(caps.bounding)),
            ("CapAmb", mask(caps.ambient)),
            ("NoNewPrivs", u8::from(thread.no_new_privs).to_string()),
            ("Seccomp", thread.filters.mode().to_string()),
            ("Seccomp_filters", thread.filters.count().to_string()),
        ];
        lines
            .iter()
            .map(|(label, value)| format!("{label}:\t{value}\n"))
            .collect()
    }

    fn maps(&self) -> Vec<u8> {
        let mut out = String::new();
        for line in self.mm.vmas().filter_map(maps_line) {
            out.push_str(&line);
            out.push('\n');
        }
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::process::Scheduling;
    use crate::vma::{FileContents, Prot};

    #[derive(Debug)]
    struct Named;

    impl FileContents for Named {
        fn read_at(&self, _: u64, _: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }

        fn name(&self) -> &[u8] {
            b"/system/lib64/libc.so"
        }
    }

    fn vma(kind: VmaKind, prot: Prot, backing: Backing) -> Vma {
        use crate::userfaultfd::Registration;

        Vma {
            start: 0x7000_0000,
            end: 0x7000_0000 + 2 * PAGE_SIZE,
            prot,
            kind,
            backing,
            name: None,
            uffd: Registration::default(),
            fork: crate::vma::ForkAdvice::default(),
            locked: false,
        }
    }

    #[test]
    fn maps_lines_match_linux() {
        let anon = vma(VmaKind::Anonymous, Prot::RW, Backing::Anonymous);
        assert_eq!(
            maps_line(&anon).unwrap(),
            "70000000-70002000 rw-p 00000000 00:00 0 ",
            "anonymous lines end in a space"
        );
        let file = vma(
            VmaKind::File,
            Prot::RX,
            Backing::File {
                file: Arc::new(Named),
                offset: 0x3000,
            },
        );
        let line = maps_line(&file).unwrap();
        assert_eq!(
            line,
            format!(
                "{:<72} /system/lib64/libc.so",
                "70000000-70002000 r-xp 00003000 00:00 0 "
            )
        );
        assert_eq!(line.find('/'), Some(73), "names start in column 73");
        let named = Vma {
            name: Some(Arc::from("abort message")),
            ..anon.clone()
        };
        assert!(
            maps_line(&named)
                .unwrap()
                .ends_with(" [anon:abort message]")
        );
        let stack = vma(VmaKind::Stack, Prot::RW, Backing::Anonymous);
        assert!(maps_line(&stack).unwrap().ends_with(" [stack]"));
        let vdso = vma(VmaKind::Vdso, Prot::RX, Backing::Anonymous);
        assert!(maps_line(&vdso).unwrap().ends_with(" [vdso]"));
        let heap = vma(VmaKind::Heap, Prot::NONE, Backing::Anonymous);
        assert!(maps_line(&heap).unwrap().contains("---p"));
        assert!(maps_line(&vma(VmaKind::Reserved, Prot::RX, Backing::Anonymous)).is_none());
        // 48-bit addresses still leave room: names start in column 73.
        let high = Vma {
            start: 0xffff_efff_d000,
            end: 0xffff_f000_0000,
            ..file
        };
        let line = maps_line(&high).unwrap();
        assert!(line.starts_with("ffffefffd000-fffff0000000 r-xp"));
        assert_eq!(line.find('/'), Some(73));
    }

    #[test]
    fn abort_messages() {
        let (mut p, scratch) = crate::syscall::testing::process();
        assert_eq!(p.abort_message(), None);
        let text = b"Check failed: x == y";
        let size = 24 + text.len() as u64 + 1;
        let mut record = vec![0xab; 16];
        record.extend_from_slice(&size.to_le_bytes());
        record.extend_from_slice(text);
        record.push(0);
        p.mm.write_user(scratch, &record).unwrap();
        p.mm.name_anonymous(scratch, 4096, Some(&Arc::from("abort message")))
            .unwrap();
        assert_eq!(p.abort_message().as_deref(), Some("Check failed: x == y"));
        // The text ends at its NUL, whatever the size says.
        let mut claim = |size: u64| {
            p.mm.write_user(scratch + 16, &size.to_le_bytes()).unwrap();
            p.abort_message()
        };
        let mapped = 4096;
        assert_eq!(claim(mapped).as_deref(), Some("Check failed: x == y"));
        // An empty one is only its NUL.
        assert_eq!(claim(25).as_deref(), Some(""));
        assert_eq!(claim(24), None);
        // A corrupt size shows nothing, and is not allocated.
        for size in [3, mapped + 1, 1 << 40, u64::MAX] {
            assert_eq!(claim(size), None, "{size}");
        }
    }

    #[test]
    fn generated_files() {
        let (mut p, _) = crate::syscall::testing::process();
        let maps = String::from_utf8(p.generated_file(b"/proc/self/maps").unwrap()).unwrap();
        assert_eq!(
            maps.lines().count(),
            p.mm.vmas().filter(|v| v.kind != VmaKind::Reserved).count()
        );
        assert_eq!(
            p.generated_file(b"/proc/4242/maps").map(|m| m.len()),
            Some(maps.len())
        );
        assert_eq!(
            p.generated_file(b"/proc/4243/maps"),
            None,
            "another process"
        );
        let cpus = p
            .generated_file(b"/sys/devices/system/cpu/possible")
            .unwrap();
        assert_eq!(cpus, format!("0-{}\n", cpu_count() - 1).into_bytes());
        assert_eq!(p.generated_file(b"/proc/self/environ"), None);
        let version = String::from_utf8(p.generated_file(b"/proc/version").unwrap()).unwrap();
        assert!(version.starts_with("Linux version "));
        assert!(version.ends_with('\n'));
        let stat = String::from_utf8(p.generated_file(b"/proc/stat").unwrap()).unwrap();
        assert!(stat.starts_with("cpu  0 "));
        assert!(stat.contains("cpu0 0 "));
        assert!(stat.contains("procs_running 1\n"));

        // Bionic finds the main thread's stack from field 28, scanning from
        // the last ')' as it does.
        let stat = String::from_utf8(p.generated_file(b"/proc/self/stat").unwrap()).unwrap();
        assert!(stat.starts_with("4242 ("));
        assert!(stat.ends_with('\n'));
        let after_comm = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        assert_eq!(fields.len(), 50, "fields 3 to 52");
        assert_eq!(fields[28 - 3], p.start_stack().to_string());
        assert_eq!(fields[4 - 3], "1", "ppid");
        assert_eq!(
            (fields[18 - 3], fields[19 - 3]),
            ("20", "0"),
            "priority, nice"
        );
        let main = p.thread_by_tid_mut(4242);
        main.nice = 5;
        main.name = *b"main\0\0\0\0\0\0\0\0\0\0\0\0";
        let stat = String::from_utf8(p.generated_file(b"/proc/self/stat").unwrap()).unwrap();
        let after_comm = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        assert!(stat.starts_with("4242 (main) "), "{stat}");
        assert_eq!(
            (fields[18 - 3], fields[19 - 3]),
            ("25", "5"),
            "the main thread's"
        );
        assert_eq!((fields[40 - 3], fields[41 - 3]), ("0", "0"));
        p.thread_by_tid_mut(4242).scheduling = Scheduling {
            policy: 2,
            priority: 30,
            reset_on_fork: false,
        };
        let fields = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!((&*fields[18 - 3], &*fields[19 - 3]), ("-31", "5"));
        assert_eq!((&*fields[40 - 3], &*fields[41 - 3]), ("30", "2"));
        assert_eq!(p.generated_file(b"/etc/hosts"), None);
    }

    /// Fields 3 to 52 of a stat line, after the name.
    fn stat_fields(line: &[u8]) -> Vec<String> {
        let line = String::from_utf8(line.to_vec()).unwrap();
        let after_comm = &line[line.rfind(')').unwrap() + 2..];
        after_comm.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn each_thread_has_its_own_stat_line() {
        let (mut p, _) = crate::syscall::testing::process();
        let other = p.add_thread(0);
        let thread = p.thread_by_tid_mut(other);
        thread.name = *b"worker\0\0\0\0\0\0\0\0\0\0";
        thread.nice = -4;
        thread.signals.mask = 0x40;
        // SIGCHLD, blocked by both threads, waits for the process.
        p.thread_by_tid_mut(4242).signals.mask = 1 << 16;
        p.thread_by_tid_mut(other).signals.mask |= 1 << 16;
        let _ = p.receive_signal(crate::syscall::SigInfo::child(
            crate::signal::Signal::SIGCHLD,
            1,
            0,
            1,
            0,
        ));
        let path = format!("/proc/self/task/{other}/stat");
        let line = p.generated_file(path.as_bytes()).unwrap();
        assert!(line.starts_with(format!("{other} (worker) ").as_bytes()));
        let fields = stat_fields(&line);
        assert_eq!(fields.len(), 50);
        assert_eq!(
            (fields[18 - 3].as_str(), fields[19 - 3].as_str()),
            ("16", "-4")
        );
        assert_eq!(fields[20 - 3], "2", "the process's thread count");
        assert_eq!(fields[31 - 3], "0", "not the process's pending signals");
        assert_eq!(fields[32 - 3], (0x40 | 1 << 16).to_string(), "its own mask");
        assert_eq!(
            p.generated_file(format!("/proc/4242/task/{other}/stat").as_bytes()),
            Some(line)
        );
        // The main thread's, and the process's, which counts its signals.
        let main = p.generated_file(b"/proc/self/task/4242/stat").unwrap();
        assert!(
            main.starts_with(b"4242 () "),
            "{}",
            String::from_utf8_lossy(&main)
        );
        let whole = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!(whole[31 - 3], (1 << 16).to_string());
        // A signal pending for the main thread and for the process is one.
        let sent = p.syscall(crate::syscall::table::nr::TGKILL, [4242, 4242, 17, 0, 0, 0]);
        assert_eq!(sent, crate::syscall::testing::ret(0));
        let whole = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!(whole[31 - 3], (1 << 16).to_string());
        // No other thread, and no other file of one.
        for missing in [
            format!("/proc/self/task/{}/stat", other + 1),
            format!("/proc/self/task/{other}/statm"),
            format!("/proc/self/task/{other}"),
            "/proc/self/task/x/stat".into(),
            "/proc/self/task//stat".into(),
        ] {
            assert_eq!(p.generated_file(missing.as_bytes()), None, "{missing}");
        }
        // Each thread still has the one SELinux context.
        let attr = format!("/proc/self/task/{other}/attr/current");
        assert!(p.generated_file(attr.as_bytes()).is_some());
    }

    /// The value of `label` in a status file.
    fn status_value(p: &Process, path: &str, label: &str) -> String {
        let text = String::from_utf8(p.generated_file(path.as_bytes()).unwrap()).unwrap();
        let mut values = text
            .lines()
            .filter_map(|l| l.strip_prefix(label)?.strip_prefix(":\t"));
        let value = values
            .next()
            .unwrap_or_else(|| panic!("no {label}: {text}"));
        assert_eq!(values.next(), None, "{label} once");
        value.to_owned()
    }

    #[test]
    fn status_describes_the_process() {
        let (mut p, scratch) = crate::syscall::testing::process();
        p.set_credentials(Credentials::service(1000, 1001, &[3003, 1007], Some(0b101)));
        p.umask = 0o77;
        p.thread_by_tid_mut(4242).name = *b"a\\b\nc\0ignored\0\0\0";
        p.thread_by_tid_mut(4242).no_new_privs = true;
        p.mm.write_user(scratch, &[1]).unwrap();
        p.mm.set_locked(scratch, PAGE_SIZE, true).unwrap();
        let text = String::from_utf8(p.generated_file(b"/proc/self/status").unwrap()).unwrap();
        assert!(text.ends_with('\n'));
        assert_eq!(
            p.generated_file(b"/proc/4242/status"),
            Some(text.clone().into_bytes())
        );
        let kb = |bytes: u64| format!("{:>8} kB", bytes / 1024);
        let set = p.mm.resident_set();
        assert!(set.anonymous >= PAGE_SIZE);
        let size: u64 =
            p.mm.vmas()
                .filter(|v| v.kind != VmaKind::Reserved)
                .map(|v| v.end - v.start)
                .sum();
        for (label, value) in [
            ("Name", "a\\\\b\\nc".to_owned()),
            ("Umask", "0077".into()),
            ("State", "R (running)".into()),
            ("Tgid", "4242".into()),
            ("Pid", "4242".into()),
            ("PPid", "1".into()),
            ("TracerPid", "0".into()),
            ("Uid", "1000\t1000\t1000\t1000".into()),
            ("Gid", "1001\t1001\t1001\t1001".into()),
            ("Groups", "1007 3003 ".into()),
            ("VmSize", kb(size)),
            ("VmLck", "       4 kB".into()),
            ("VmHWM", kb(p.mm.peak_resident_bytes())),
            ("VmRSS", kb(p.mm.resident_bytes())),
            ("RssAnon", kb(set.anonymous)),
            ("RssFile", kb(set.file)),
            ("RssShmem", kb(set.shared_memory)),
            ("VmSwap", "       0 kB".into()),
            ("Threads", "1".into()),
            ("CapInh", "0000000000000005".into()),
            ("CapPrm", "0000000000000005".into()),
            ("CapEff", "0000000000000005".into()),
            ("CapBnd", "0000000000000005".into()),
            ("CapAmb", "0000000000000005".into()),
            ("NoNewPrivs", "1".into()),
        ] {
            assert_eq!(
                status_value(&p, "/proc/self/status", label),
                value,
                "{label}"
            );
        }
        // `stat` counts the same pages.
        let stat = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!(
            stat[24 - 3],
            (p.mm.resident_bytes() / PAGE_SIZE).to_string()
        );
        assert_eq!(stat[23 - 3], size.to_string());
        assert_eq!(p.generated_file(b"/proc/4243/status"), None);
    }

    #[test]
    fn each_thread_has_its_own_status() {
        let (mut p, _) = crate::syscall::testing::process();
        let other = p.add_thread(0);
        // SIGCHLD, blocked by both threads, waits for the process, and
        // SIGUSR1 for the main thread.
        let (chld, usr1) = (1 << 16, 1 << 9);
        p.thread_by_tid_mut(4242).signals.mask = chld | usr1;
        p.thread_by_tid_mut(other).signals.mask = chld | 0x40;
        let _ = p.receive_signal(crate::syscall::SigInfo::child(
            crate::signal::Signal::SIGCHLD,
            1,
            0,
            1,
            0,
        ));
        let sent = p.syscall(crate::syscall::table::nr::TGKILL, [4242, 4242, 10, 0, 0, 0]);
        assert_eq!(sent, crate::syscall::testing::ret(0));
        let whole = "/proc/self/status".to_owned();
        let task = format!("/proc/self/task/{other}/status");
        for (path, label, value) in [
            (&whole, "Pid", "4242".to_owned()),
            (&whole, "SigPnd", format!("{usr1:016x}")),
            (&whole, "ShdPnd", format!("{chld:016x}")),
            (&whole, "SigBlk", format!("{:016x}", chld | usr1)),
            (&whole, "Threads", "2".into()),
            (&task, "Pid", other.to_string()),
            (&task, "Tgid", "4242".into()),
            (&task, "SigPnd", format!("{:016x}", 0)),
            (&task, "ShdPnd", format!("{chld:016x}")),
            (&task, "SigBlk", format!("{:016x}", chld | 0x40)),
        ] {
            assert_eq!(status_value(&p, path, label), value, "{path} {label}");
        }
        // A thread in a blocking call sleeps.
        p.block_on(&Arc::default());
        assert_eq!(status_value(&p, &whole, "State"), "S (sleeping)");
        assert_eq!(status_value(&p, &task, "State"), "R (running)");
        p.unblock();
        let missing = format!("/proc/self/task/{}/status", other + 1);
        assert_eq!(p.generated_file(missing.as_bytes()), None);
    }

    /// The fields of `/proc/meminfo`, in order: label and value.
    fn meminfo_fields(text: &str) -> Vec<(String, u64)> {
        text.lines()
            .map(|line| {
                assert!(
                    line.find(|c: char| c.is_ascii_digit()).unwrap() > 15,
                    "{line}"
                );
                let (label, rest) = line.split_once(':').unwrap();
                let value = rest.trim().trim_end_matches(" kB").parse().unwrap();
                (label.to_owned(), value)
            })
            .collect()
    }

    #[test]
    fn programs_are_told_of_every_cpu() {
        let (mut p, _) = crate::syscall::testing::process();
        p.set_hwcap(0b10);
        let read = |path: &str| {
            let file = p.generated_file(path.as_bytes())?;
            Some(String::from_utf8(file).unwrap())
        };
        let text = read("/proc/cpuinfo").unwrap();
        let cpus: Vec<_> = (text.lines())
            .filter_map(|line| line.strip_prefix("processor\t: "))
            .map(|cpu| cpu.parse::<usize>().unwrap())
            .collect();
        assert_eq!(cpus, (0..cpu_count()).collect::<Vec<_>>());
        assert!(text.contains("\nFeatures\t: asimd\n"));
        assert!(cpuinfo(0b11).contains("\nFeatures\t: fp asimd\n"));
        let speed = |cpu: usize| {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq");
            read(&path).map(|speed| speed.trim_end().parse::<u32>().unwrap())
        };
        let slow = crate::platform::slow_cpus();
        if cfg!(target_os = "linux") {
            assert_eq!(slow, 0);
        }
        for cpu in 0..cpu_count() {
            assert_eq!(speed(cpu), Some(CPU_SPEEDS[usize::from(cpu >= slow)]));
        }
        assert_eq!(speed(cpu_count()), None);
        for none in [
            "cpu/cpufreq/cpuinfo_max_freq",
            "cpu+0/cpufreq/cpuinfo_max_freq",
            "cpu0/x",
        ] {
            assert_eq!(read(&format!("/sys/devices/system/cpu/{none}")), None);
        }
    }

    #[test]
    fn meminfo_counts_the_guests_ram() {
        let (p, _) = crate::syscall::testing::process();
        let text = String::from_utf8(p.generated_file(b"/proc/meminfo").unwrap()).unwrap();
        // Linux's layout: a 16-column label, an 8-column value, the unit.
        let first = text.lines().next().unwrap();
        assert_eq!(&first[..16], "MemTotal:       ");
        assert!(first.ends_with(" kB"));
        assert_eq!(first.len(), 16 + 8 + 3);
        let huge = text
            .lines()
            .find(|l| l.starts_with("HugePages_Total"))
            .unwrap();
        assert_eq!(huge, "HugePages_Total:       0");
        let fields = meminfo_fields(&text);
        assert_eq!(fields.len(), 54);
        let get = |fields: &[(String, u64)], label: &str| {
            fields.iter().find(|(l, _)| l == label).unwrap().1
        };
        let total = get(&fields, "MemTotal");
        assert_eq!(total, p.mm.ram().len() / 1024 * 63 / 64);
        let used = p.mm.ram().allocated_frames() * PAGE_SIZE / 1024;
        assert!(used > 0, "the test process has pages");
        assert_eq!(get(&fields, "MemFree"), total - used);
        assert_eq!(get(&fields, "MemAvailable"), total - used);
        for label in ["Active", "Active(anon)", "AnonPages", "Committed_AS"] {
            assert_eq!(get(&fields, label), used, "{label}");
        }
        assert_eq!(get(&fields, "CommitLimit"), total / 2);
        assert_eq!(get(&fields, "Hugepagesize"), 2048);
        assert_eq!(get(&fields, "VmallocTotal"), VMALLOC_TOTAL_KB);
        assert_eq!(get(&fields, "SwapTotal"), 0);
        // Frames handed out and given back.
        let frame = p.mm.ram().alloc_frame().unwrap();
        let after = meminfo_fields(&meminfo(p.mm.ram(), None));
        assert_eq!(get(&after, "MemFree"), total - used - 4);
        assert_eq!(get(&after, "AnonPages"), used + 4);
        p.mm.ram().free_frame(frame);
        assert_eq!(meminfo_fields(&meminfo(p.mm.ram(), None)), fields);
        if cfg!(target_os = "macos") {
            let spare = crate::platform::available_memory().expect("macOS says");
            assert!((64 << 20..1 << 40).contains(&spare), "{spare}");
        }
        // A host with less to spare is what limits them.
        let short = meminfo_fields(&meminfo(p.mm.ram(), Some(40 << 10)));
        assert_eq!(get(&short, "MemFree"), 40);
        assert_eq!(get(&short, "MemAvailable"), 40);
        assert_eq!(get(&short, "MemTotal"), total);
        assert_eq!(get(&short, "AnonPages"), used);
        let plenty = meminfo(p.mm.ram(), Some(1 << 40));
        assert_eq!(meminfo_fields(&plenty), fields);
    }

    /// Two processes of one kernel: the first, with scratch memory to call
    /// from, and the second. Their root is empty, without the host's own
    /// `/proc`.
    fn two() -> (Process, u64, Arc<std::sync::Mutex<Process>>) {
        use crate::syscall::testing::{IDS, process_of};

        let kernel = Kernel::new();
        let dir = crate::fs::testing::TempDir::new();
        let root = dir.path();
        let (reader, scratch) = process_of(&kernel, IDS, root);
        let ids = crate::process::Identity {
            pid: 77,
            ppid: 4242,
            uid: 10056,
            gid: 10056,
        };
        let (mut other, _) = process_of(&kernel, ids, root);
        other.name_thread(*b"acore\0\0\0\0\0\0\0\0\0\0\0");
        (reader, scratch, kernel.add(other).unwrap())
    }

    /// What `p` reads at `path`, as the runtime has it do.
    fn read(p: &mut Process, scratch: u64, path: &str) -> Result<Vec<u8>, i64> {
        use crate::syscall::table::nr;

        const CWD: u64 = (-100_i64).cast_unsigned();
        p.mm.write_user(scratch, path.as_bytes()).unwrap();
        p.mm.write_user(scratch + path.len() as u64, &[0]).unwrap();
        let args = [CWD, scratch, 0, 0, 0, 0];
        let mut result = p.syscall(nr::OPENAT, args);
        if let Ok(crate::syscall::SyscallResult::ProcessFile(file)) = result {
            let contents = p.kernel().process_file(&file);
            p.answer(file, contents);
            result = p.syscall(nr::OPENAT, args);
        }
        let value = |result| match result {
            Ok(crate::syscall::SyscallResult::Return(value)) => value.cast_signed(),
            other => panic!("{path}: {other:?}"),
        };
        let fd = value(result);
        if fd < 0 {
            return Err(fd);
        }
        let to = scratch + 4096;
        let len = value(p.syscall(nr::READ, [fd.cast_unsigned(), to, 4096, 0, 0, 0]));
        let mut buf = vec![0; usize::try_from(len).unwrap()];
        p.mm.read_user(to, &mut buf).unwrap();
        Ok(buf)
    }

    const NOT_FOUND: Result<Vec<u8>, i64> = Err(-2);

    #[test]
    fn a_process_whose_thread_just_exited_can_be_read() {
        use crate::syscall::SyscallResult;
        use crate::syscall::table::nr;

        let (mut p, scratch, other) = two();
        let exit = |tid| {
            let mut other = lock(&other);
            other.switch_to(tid);
            other.syscall(nr::EXIT, [0; 6]).unwrap()
        };
        let mut check = |state: &str, threads: &str| {
            let stat = read(&mut p, scratch, "/proc/77/stat").unwrap();
            let start = format!("77 (acore) {state} ");
            assert!(stat.starts_with(start.as_bytes()), "{threads} left");
            assert_eq!(stat_fields(&stat)[20 - 3], threads);
            let status = read(&mut p, scratch, "/proc/77/status").unwrap();
            let threads = format!("\nThreads:\t{threads}\n");
            assert!(String::from_utf8(status).unwrap().contains(&threads));
        };
        let tids = [0; 3].map(|_| lock(&other).add_thread(0));
        // Nothing has run in it since: one that is not the main one, the
        // main one, and all but the last.
        assert!(matches!(exit(tids[0]), SyscallResult::ThreadExit));
        check("R", "3");
        assert!(matches!(exit(77), SyscallResult::ThreadExit));
        check("Z", "2");
        assert!(matches!(exit(tids[1]), SyscallResult::ThreadExit));
        check("Z", "1");
        assert!(matches!(exit(tids[2]), SyscallResult::Exit(0)));
        check("Z", "1");
    }

    #[test]
    fn a_process_reads_anothers_files() {
        let (mut p, scratch, other) = two();
        assert_eq!(lock(&other).name(), "acore");
        let stat = read(&mut p, scratch, "/proc/77/stat").unwrap();
        assert!(stat.starts_with(b"77 (acore) R 4242 77 77 "));
        let own = lock(&other).generated_file(b"/proc/self/stat").unwrap();
        assert_eq!(stat_fields(&stat)[1..25], stat_fields(&own)[1..25]);
        assert_eq!(stat_fields(&stat)[28 - 3], "0", "an address");
        let status = read(&mut p, scratch, "/proc/77/status").unwrap();
        let own = lock(&other).generated_file(b"/proc/self/status").unwrap();
        assert_eq!(status, own);
        let status = String::from_utf8(status).unwrap();
        assert!(status.contains("\nUid:\t10056\t10056\t10056\t10056\n"));
        assert_eq!(read(&mut p, scratch, "/proc/77/cmdline"), Ok(vec![]));
        // A thread's; and one that waits.
        let tid = lock(&other).add_thread(0);
        let path = format!("/proc/77/task/{tid}/stat");
        let stat = read(&mut p, scratch, &path).unwrap();
        assert!(stat.starts_with(format!("{tid} (acore) R ").as_bytes()));
        let path = format!("/proc/77/task/{tid}/status");
        let status = read(&mut p, scratch, &path).unwrap();
        assert!(String::from_utf8(status).unwrap().contains("\nTgid:\t77\n"));
        for missing in [
            "/proc/77/maps",
            "/proc/77/task/78/statm",
            "/proc/77/task/9999/stat",
            "/proc/77/task/9999/status",
            "/proc/077/stat",
            "/proc/+77/stat",
            "/proc/78/stat",
            "/proc/78/status",
            "/proc/x/stat",
        ] {
            assert_eq!(read(&mut p, scratch, missing), NOT_FOUND, "{missing}");
        }
    }

    /// What `p`'s call `number` returns, asking for others' files as it needs.
    fn call(p: &mut Process, number: u64, args: [u64; 4]) -> i64 {
        let [a, b, c, d] = args;
        loop {
            match p.syscall(number, [a, b, c, d, 0, 0]) {
                Ok(crate::syscall::SyscallResult::Return(value)) => return value.cast_signed(),
                Ok(crate::syscall::SyscallResult::ProcessFile(file)) => {
                    let contents = p.kernel().process_file(&file);
                    p.answer(file, contents);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn another_process_has_a_directory() {
        use crate::syscall::table::nr;

        const CWD: u64 = (-100_i64).cast_unsigned();
        const DIRECTORY: u64 = crate::fs::OpenFlags::DIRECTORY as u64;
        let (mut p, scratch, other) = two();
        let tid = lock(&other).add_thread(0);
        lock(&other).thread_by_tid_mut(tid).name = *b"worker\0\0\0\0\0\0\0\0\0\0";
        let names = |p: &Process, path: &str| -> Option<Vec<String>> {
            let entries = p.list(p.generated_listing(path.as_bytes())?);
            let names = entries
                .into_iter()
                .map(|e| String::from_utf8(e.name).unwrap());
            Some(names.filter(|name| !name.starts_with('.')).collect())
        };

        let both = ["77".to_owned(), tid.to_string()];
        for path in ["/proc/77/task".to_owned(), format!("/proc/{tid}/task")] {
            assert_eq!(names(&p, &path).unwrap(), both, "as crash_dump asks");
        }
        let shared = [
            "task", "cgroup", "cmdline", "comm", "maps", "stat", "status",
        ];
        assert_eq!(names(&p, "/proc/77").unwrap(), shared);
        let own = names(&p, "/proc/self/").unwrap();
        assert_eq!(own[..7], shared);
        assert_eq!(own[7..], ["exe", "fd", "mounts"]);
        let of_thread = format!("/proc/77/task/{tid}");
        assert_eq!(names(&p, &of_thread).unwrap(), ["comm", "stat", "status"]);
        for missing in [
            "/proc/78",
            "/proc/077",
            "/proc/77/fd",
            "/proc/77/task/4242",
            "/proc/4242/task/77",
        ] {
            assert_eq!(names(&p, missing), None, "{missing}");
        }

        // By either of a thread's paths.
        for path in [format!("{of_thread}/comm"), format!("/proc/{tid}/comm")] {
            assert_eq!(read(&mut p, scratch, &path).unwrap(), b"worker\n");
        }
        assert_eq!(read(&mut p, scratch, "/proc/77/comm").unwrap(), b"acore\n");
        for file in ["comm", "attr/current"] {
            let missing = format!("/proc/77/task/4242/{file}");
            assert_eq!(read(&mut p, scratch, &missing), NOT_FOUND, "another's");
        }

        // Its label is anyone's to read, and its map whoever may trace it.
        for path in [
            "/proc/77/attr/current",
            &format!("{of_thread}/attr/current"),
        ] {
            assert_eq!(
                read(&mut p, scratch, path),
                read(&mut p, scratch, "/proc/self/attr/current"),
            );
        }
        let maps = lock(&other).maps();
        assert_ne!(maps, b"");
        for path in ["/proc/77/maps".to_owned(), format!("/proc/{tid}/maps")] {
            p.set_credentials(Credentials::new(0, 0));
            assert_eq!(
                read(&mut p, scratch, &path).unwrap(),
                maps[..maps.len().min(4096)]
            );
            p.set_credentials(Credentials::new(10001, 10001));
            assert_eq!(read(&mut p, scratch, &path), NOT_FOUND);
        }
        p.set_credentials(Credentials::new(0, 0));

        // Paths may start at the directory, as crash_dump's do.
        let mut at = |dirfd: u64, number: u64, path: &str, rest: [u64; 2]| {
            let path = [path.as_bytes(), b"\0"].concat();
            p.mm.write_user(scratch, &path).unwrap();
            call(&mut p, number, [dirfd, scratch, rest[0], rest[1]])
        };
        let dir = at(CWD, nr::OPENAT, "/proc/77", [DIRECTORY, 0]).cast_unsigned();
        assert!(at(dir, nr::OPENAT, "status", [0, 0]) > 0);
        assert!(at(dir, nr::OPENAT, "/proc/77/status", [0, 0]) > 0);
        assert!(at(dir, nr::OPENAT, &format!("task/{tid}"), [DIRECTORY, 0]) > 0);
        assert_eq!(at(dir, nr::OPENAT, "task/4242", [DIRECTORY, 0]), -2);
        assert_eq!(at(dir, nr::FACCESSAT, "task", [0, 0]), 0);
        let of_own = at(CWD, nr::OPENAT, "/proc/self", [DIRECTORY, 0]);
        let of_own = usize::try_from(of_own).unwrap();
        let file = p.fds.get(of_own).unwrap().host().unwrap();
        assert_eq!(file.path(), b"/proc/4242", "whoever has it");

        // Until its parent collects it.
        lock(&other).abandon_thread(tid);
        assert_eq!(names(&p, "/proc/77/task").unwrap(), ["77"]);
        assert_eq!(names(&p, &of_thread), None);
    }

    #[test]
    fn a_process_sees_those_it_may_trace_if_others_are_hidden() {
        use crate::kernel::ExitStatus;

        let (mut p, scratch, other) = two();
        let tid = lock(&other).add_thread(0);
        let kernel = Arc::clone(p.kernel());
        kernel.cgroups().enter(4242, 0);
        kernel.cgroups().enter(77, 4242);
        let paths = [
            "/proc/77/stat".to_owned(),
            "/proc/77/status".to_owned(),
            "/proc/77/cmdline".to_owned(),
            "/proc/77/comm".to_owned(),
            "/proc/77/attr/current".to_owned(),
            "/proc/77/cgroup".to_owned(),
            format!("/proc/77/task/{tid}/stat"),
            format!("/proc/{tid}/status"),
        ];
        let directories = [
            "/proc/77".to_owned(),
            "/proc/77/".to_owned(),
            "/proc/77/task".to_owned(),
            format!("/proc/77/task/{tid}"),
            format!("/proc/{tid}"),
        ];
        let mut check = |creds: Credentials, seen: bool, what: &str| {
            p.set_credentials(creds);
            for path in &paths {
                let file = read(&mut p, scratch, path);
                assert_eq!(file.is_ok(), seen, "{what}: {path}: {file:?}");
                assert!(seen || file == NOT_FOUND, "{what}: {path}");
            }
            for path in &directories {
                let listing = p.generated_listing(path.as_bytes());
                assert_eq!(listing.is_some(), seen, "{what}: {path}");
            }
            // Itself, always.
            for path in ["/proc/self/stat", "/proc/4242/stat", "/proc/4242/cgroup"] {
                assert!(read(&mut p, scratch, path).is_ok(), "{what}: {path}");
            }
            assert!(p.generated_listing(b"/proc/4242/task").is_some());
            assert!(read(&mut p, scratch, "/proc/meminfo").is_ok());
        };
        let app = || Credentials::new(10001, 10001);
        check(app(), true, "as Linux is by default");
        kernel.hide_processes(3009);
        check(app(), false, "another app");
        check(Credentials::new(10056, 10001), false, "another group");
        check(Credentials::new(10056, 10056), true, "the same app");
        check(Credentials::new(0, 0), true, "root");
        let service = |group| Credentials::service(1000, 1000, &[group], None);
        check(service(3009), true, "in the group");
        check(service(3008), false, "in another group");
        // As its user is now, and was when it ended.
        lock(&other).set_credentials(app());
        check(app(), true, "one that became the same user");
        lock(&other).abandon_thread(tid);
        // Its parent is there to collect it.
        let reader = kernel.add(p).unwrap();
        kernel.record_exit(77, ExitStatus::Exited(0));
        drop(other);
        let mut p = lock(&reader);
        assert!(read(&mut p, scratch, "/proc/77/stat").is_ok());
        p.set_credentials(Credentials::new(10002, 10002));
        assert_eq!(read(&mut p, scratch, "/proc/77/stat"), NOT_FOUND);
    }

    #[test]
    fn a_call_asks_for_what_another_process_has() {
        use crate::syscall::{SyscallResult, table::nr};

        let (mut p, scratch, _other) = two();
        p.mm.write_user(scratch, b"/proc/77/stat\0").unwrap();
        let open = [(-100_i64).cast_unsigned(), scratch, 0, 0, 0, 0];
        let file = ProcessFile::at(b"/proc/77/stat", p.credentials()).unwrap();
        let asks = Ok(SyscallResult::ProcessFile(file.clone()));
        assert_eq!(p.syscall(nr::OPENAT, open), asks);
        // The answer is to one call only, and to the question asked.
        p.answer(file.clone(), Some(b"it".to_vec()));
        assert!(matches!(
            p.syscall(nr::OPENAT, open),
            Ok(SyscallResult::Return(fd)) if fd.cast_signed() >= 0
        ));
        assert_eq!(p.syscall(nr::OPENAT, open), asks);
        let status = ProcessFile::at(b"/proc/77/status", p.credentials());
        p.answer(status.unwrap(), None);
        assert_eq!(p.syscall(nr::OPENAT, open), asks);
        // It can be looked at, and not written.
        for (mode, value) in [(4, 0), (2, -13)] {
            let access = [open[0], scratch, mode, 0, 0, 0];
            assert_eq!(p.syscall(nr::FACCESSAT, access), asks);
            p.answer(file.clone(), Some(Vec::new()));
            let value = Ok(SyscallResult::Return(i64::from(value).cast_unsigned()));
            assert_eq!(p.syscall(nr::FACCESSAT, access), value);
        }
        // No other call is held up.
        let pid = p.syscall(nr::GETPID, [0; 6]);
        assert_eq!(pid, Ok(SyscallResult::Return(4242)));
    }

    #[test]
    fn who_traces_a_thread_and_its_group_are_told() {
        let (mut p, scratch, other) = two();
        let kernel = Arc::clone(p.kernel());
        let mut line = |path: &str| {
            let text = String::from_utf8(read(&mut p, scratch, path).unwrap()).unwrap();
            let line = text.lines().find(|line| line.starts_with("TracerPid"));
            line.unwrap().to_owned()
        };
        let worker = lock(&other).add_thread(0);
        let of_worker = format!("/proc/77/task/{worker}/status");
        kernel.trace(worker, 4242);
        assert_eq!(line(&of_worker), "TracerPid:\t4242");
        assert_eq!(line("/proc/77/status"), "TracerPid:\t0", "each on its own");
        kernel.untrace(worker);
        assert_eq!(line(&of_worker), "TracerPid:\t0");
        // Its group and session, which it need not lead.
        let ids = crate::process::Identity {
            pid: 78,
            ..crate::syscall::testing::IDS
        };
        let (mut child, _) = crate::syscall::testing::process_of(&kernel, ids, "/".as_ref());
        child.set_session(77, 70);
        let _child = kernel.add(child).unwrap();
        let stat = stat_fields(&read(&mut p, scratch, "/proc/78/stat").unwrap());
        assert_eq!((stat[5 - 3].as_str(), stat[6 - 3].as_str()), ("77", "70"));
    }

    #[test]
    fn what_a_process_does_is_its_state() {
        let (mut p, scratch, other) = two();
        let waiter = Arc::new(crate::wait::Waiter::new());
        let mut state = |change: &dyn Fn(&mut Process)| {
            change(&mut lock(&other));
            let stat = stat_fields(&read(&mut p, scratch, "/proc/77/stat").unwrap());
            stat[0].clone()
        };
        assert_eq!(state(&|_| ()), "R");
        assert_eq!(state(&|other| other.block_on(&waiter)), "S");
        // The main thread ended, and another goes on.
        let ends = |other: &mut Process| {
            let tid = other.add_thread(0);
            let _ = other.syscall(crate::syscall::table::nr::EXIT, [0; 6]);
            other.switch_to(tid);
        };
        assert_eq!(state(&ends), "Z");
    }

    #[test]
    fn an_ended_process_is_a_zombie_until_collected() {
        use crate::kernel::{ExitStatus, WaitEvents, WaitTarget};

        let (reader, scratch, other) = two();
        let kernel = Arc::clone(reader.kernel());
        // Its parent, the reader, is there to collect it.
        let reader = kernel.add(reader).unwrap();
        lock(&other).set_credentials(Credentials::new(7, 8));
        // It has the last name its main thread took, and no other thread's.
        lock(&other).name_thread(*b"provider\0\0\0\0\0\0\0\0");
        let tid = lock(&other).add_thread(0);
        lock(&other).switch_to(tid);
        lock(&other).name_thread(*b"worker\0\0\0\0\0\0\0\0\0\0");
        kernel.record_exit(77, ExitStatus::Exited(3));
        drop(other);
        let mut p = lock(&reader);
        let stat = read(&mut p, scratch, "/proc/77/stat").unwrap();
        assert!(stat.starts_with(b"77 (provider) Z 4242 77 77 0 -1 0 "));
        let fields = stat_fields(&stat);
        assert_eq!(fields.len(), 50);
        assert_eq!(
            (fields[18 - 3].as_str(), fields[38 - 3].as_str()),
            ("20", "17")
        );
        let status = read(&mut p, scratch, "/proc/77/status").unwrap();
        assert_eq!(
            String::from_utf8(status).unwrap(),
            "Name:\tprovider\nState:\tZ (zombie)\nTgid:\t77\nPid:\t77\nPPid:\t4242\n\
             TracerPid:\t0\nUid:\t7\t7\t7\t7\nThreads:\t1\n"
        );
        assert_eq!(read(&mut p, scratch, "/proc/77/cmdline"), Ok(vec![]));
        let comm = read(&mut p, scratch, "/proc/77/comm");
        assert_eq!(comm.unwrap(), b"provider\n");
        assert_eq!(read(&mut p, scratch, "/proc/77/task/77/stat"), NOT_FOUND);
        let collected = kernel.reap_child(4242, WaitTarget::Any, WaitEvents::EXITED, true);
        assert_eq!(collected.unwrap().unwrap().pid, 77);
        assert_eq!(read(&mut p, scratch, "/proc/77/stat"), NOT_FOUND);
    }

    fn lock(process: &std::sync::Mutex<Process>) -> std::sync::MutexGuard<'_, Process> {
        process.lock().unwrap()
    }
}
