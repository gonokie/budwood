//! System call dispatch.
//!
//! Only calls that the test suite exercises are implemented. Anything else is
//! reported to the caller as [`SyscallError::Unimplemented`], and a feature of
//! an implemented call that this runtime lacks (such as writable shared
//! mappings) as [`SyscallError::Unsupported`], rather than failing quietly.
//! The runtime decides whether to stop (strict mode) or return `ENOSYS`.

mod binder;
mod bpf;
mod creds;
mod deliver;
mod dma_heap;
mod flush;
mod fs;
mod futex;
pub mod gralloc;
mod info;
mod inotify;
mod internet;
mod io;
mod kept;
mod limits;
mod memfd;
mod memory;
mod messages;
mod mount;
mod objects;
mod pending;
mod pi_futex;
mod pidfd;
mod poll;
mod process;
mod process_vm;
mod ptrace;
mod reading;
mod record_lock;
mod route;
mod seccomp;
mod signal;
mod socket;
mod splice;
mod storage;
pub mod table;
mod task;
mod thread;
mod time;
mod timers;
mod trace;
mod userfaultfd;
mod vfork;
mod xattr;

use core::fmt;

use crate::errno::Errno;
use crate::fs::Follow;
use crate::loader::Loaded;
use crate::process::Process;
use crate::procfs::ProcessFile;
use crate::signal::Signal;
use crate::vendor::{self, Answer, Rest};
pub(crate) use dma_heap::DMA_HEAP;
use pending::Sender;
use table::nr;

pub use deliver::{Delivery, Fault};
pub use flush::Flush;
pub use info::KERNEL_RELEASE;
pub(crate) use kept::Asking;
pub(crate) use limits::Limits;
pub(crate) use pending::SigInfo;
pub(crate) use pi_futex::PiQueue;
pub use process::NewProcess;
pub(crate) use process_vm::may_access;
pub(crate) use ptrace::Tracee;
pub use reading::Reading;
pub(crate) use signal::ThreadSignals;
pub use signal::{ExternalSignal, SigAction, SignalOutcome, SignalState};
pub(crate) use thread::RestartBlock;
pub use thread::{Block, NewThread};
pub(crate) use thread::{FutexQueue, wake_futex_queue};
pub(crate) use vfork::Borrower;

/// What a system call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallResult {
    /// Resume the guest with this value in `x0`.
    Return(u64),
    /// The process exited with this status.
    Exit(u8),
    /// The calling thread exited; the others go on.
    ThreadExit,
    /// The process sent itself a signal that ended it.
    Killed(Signal),
    /// The process sent itself a job-control signal that stopped it until `SIGCONT`.
    Stopped(Signal),
    /// The calling thread created this thread, whose ID it gets in `x0`;
    /// the runtime starts it.
    Spawn(NewThread),
    /// The calling thread sleeps: the runtime waits on this with the
    /// process unlocked, then passes it to [`Process::finish_block`].
    Block(Block),
    /// `rt_sigreturn`: the runtime passes the thread's registers to
    /// [`Process::sigreturn`], which restores them from the signal frame.
    SigReturn,
    /// `sched_yield`: the runtime has the threads that wait for a CPU go
    /// first, if there are any, and the thread gets 0 in `x0`.
    Yield,
    /// `membarrier`: the runtime must force every other running thread of
    /// this process through a host-side barrier and context-synchronizing
    /// exit/entry before returning 0 to the caller.
    Membarrier,
    /// `clone` without `CLONE_VM`, or `vfork`: a new child process was created
    /// (take it with [`Process::take_forked_child`]); the parent gets `pid` in
    /// `x0`, once [`Process::await_borrower`] says so if it has a
    /// [`Process::borrow`].
    Fork(NewProcess),
    /// `execve` / `execveat`: the process's image was replaced in place; the
    /// runtime must reset registers to this entry point and stack pointer.
    Exec(Loaded),
    /// `kill` targeting other processes: the runtime delivers the signal to
    /// each target after dropping the sender's lock.
    Signal(ExternalSignal),
    /// The call reads this file of another process. The runtime gets the
    /// contents from [`Kernel::process_file`](crate::kernel::Kernel::process_file)
    /// after dropping the caller's lock, passes them to [`Process::answer`],
    /// and makes the call again.
    ProcessFile(ProcessFile),
    /// The call waits for the disk: the runtime runs this with the process
    /// unlocked, and the guest gets what it gives in `x0`.
    Flush(Flush),
    /// The call reads much of a file: the runtime does this with the process
    /// unlocked, and passes what it gives to [`Process::finish_reading`],
    /// whose value the guest gets in `x0`.
    Read(Reading),
    /// A vendor's call waits: as for [`SyscallResult::Flush`].
    Wait(Rest),
}

/// A system call the runtime cannot perform faithfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallError {
    /// The call is not implemented at all.
    Unimplemented,
    /// The call is implemented, but not with these arguments.
    Unsupported(String),
}

impl fmt::Display for SyscallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented => write!(f, "not implemented"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

/// A handler's failure: an error for the guest, or a gap in the runtime.
#[derive(Debug)]
enum SysError {
    Errno(Errno),
    Unsupported(String),
}

impl From<Errno> for SysError {
    fn from(errno: Errno) -> Self {
        Self::Errno(errno)
    }
}

type SysResult = Result<u64, SysError>;

/// The display name of a system call number.
pub fn name(number: u64) -> Option<&'static str> {
    table::NAMES
        .binary_search_by_key(&number, |&(n, _)| n)
        .ok()
        .map(|i| table::NAMES[i].1)
        .or_else(|| gralloc::Call::of(number).map(gralloc::Call::name))
        .or_else(|| vendor::call(number).map(|_| "budwood_vendor"))
}

impl Process {
    /// Performs system call `number` with `args` (`x0`-`x5`) for the
    /// current thread, whose stack pointer is `sp`.
    pub fn syscall_at(
        &mut self,
        sp: u64,
        number: u64,
        args: [u64; 6],
    ) -> Result<SyscallResult, SyscallError> {
        let result = self.perform(sp, number, args);
        self.others.answer = None;
        if let Some(result) = self.go_on_with_keeper((sp, number, args)) {
            return result;
        }
        // Without the file it found nothing at that path, and did nothing.
        match self.others.asked.take() {
            Some(file) => Ok(SyscallResult::ProcessFile(file)),
            None => result,
        }
    }

    fn perform(
        &mut self,
        sp: u64,
        number: u64,
        args: [u64; 6],
    ) -> Result<SyscallResult, SyscallError> {
        let [a0, a1, a2, a3, a4, a5] = args;
        if let Some(call) = vendor::call(number) {
            return match self.vendor_call(call, args) {
                Some(Answer::Now(value)) => Ok(SyscallResult::Return(value)),
                Some(Answer::Later(rest)) => Ok(SyscallResult::Wait(Rest(rest))),
                None => Err(SyscallError::Unimplemented),
            };
        }
        if let Some(result) = self.credentials_call(number, [a0, a1, a2]) {
            return outcome(result.map(SyscallResult::Return));
        }
        let ids = self.ids();
        let result = match number {
            nr::READ => return outcome(self.sys_read(a0, a1, a2)),
            nr::PREAD64 => return outcome(self.sys_pread64(a0, a1, a2, a3)),
            nr::PWRITE64 => self.sys_pwrite64(a0, a1, a2, a3),
            nr::TRUNCATE => self.sys_truncate(a0, a1),
            nr::FTRUNCATE => self.sys_ftruncate(a0, a1),
            nr::FSYNC | nr::FDATASYNC => return outcome(self.sys_fsync(a0)),
            nr::SYNC => Ok(storage::sys_sync()),
            nr::SYNCFS => return outcome(self.sys_syncfs(a0)),
            nr::SYNC_FILE_RANGE => self.sys_sync_file_range(a0, a1, a2, a3),
            nr::FADVISE64 => self.sys_fadvise64(a0, a2, a3),
            nr::FALLOCATE => self.sys_fallocate(a0, a1, a2, a3),
            nr::FLOCK => return outcome(self.sys_flock(a0, a1)),
            nr::MSYNC => return outcome(self.sys_msync(a0, a1, a2)),
            nr::PREADV => return outcome(self.sys_preadv(a0, a1, a2, a3, storage::NOT_V2)),
            nr::PWRITEV => return outcome(self.sys_pwritev(a0, a1, a2, a3, storage::NOT_V2)),
            nr::PREADV2 => return outcome(self.sys_preadv(a0, a1, a2, a3, a5)),
            nr::PWRITEV2 => return outcome(self.sys_pwritev(a0, a1, a2, a3, a5)),
            nr::SENDFILE => return outcome(self.sys_sendfile(a0, a1, a2, a3)),
            nr::SPLICE => return outcome(self.sys_splice(args)),
            nr::COPY_FILE_RANGE => self.sys_copy_file_range(a0, a1, a2, a3, a4, a5),
            nr::MEMFD_CREATE => self.sys_memfd_create(a0, a1),
            nr::READV => return outcome(self.sys_readv(a0, a1, a2)),
            nr::WRITE => return outcome(self.sys_write(a0, a1, a2)),
            nr::WRITEV => return outcome(self.sys_writev(a0, a1, a2)),
            nr::OPENAT => return outcome(self.sys_openat(a0, a1, a2, a3)),
            nr::PIPE2 => self.sys_pipe2(a0, a1),
            nr::EVENTFD2 => self.sys_eventfd2(a0, a1),
            nr::INOTIFY_INIT1 => self.sys_inotify_init1(a0),
            nr::INOTIFY_ADD_WATCH => self.sys_inotify_add_watch(a0, a1, a2),
            nr::INOTIFY_RM_WATCH => self.sys_inotify_rm_watch(a0, a1),
            nr::PPOLL => return outcome(self.sys_ppoll(a0, a1, a2, a3)),
            nr::PSELECT6 => return outcome(self.sys_pselect6(args)),
            nr::EPOLL_CREATE1 => self.sys_epoll_create1(a0),
            nr::EPOLL_CTL => self.sys_epoll_ctl(a0, a1, a2, a3),
            nr::EPOLL_PWAIT => {
                return outcome(self.sys_epoll_pwait(a0, a1, a2, poll::Timeout::Millis(a3), a4));
            }
            nr::EPOLL_PWAIT2 => {
                return outcome(self.sys_epoll_pwait(a0, a1, a2, poll::Timeout::Timespec(a3), a4));
            }
            nr::SOCKET => self.sys_socket(a0, a1, a2),
            nr::SOCKETPAIR => self.sys_socketpair(a0, a1, a2, a3),
            nr::BIND => self.sys_bind(a0, a1, a2),
            nr::LISTEN => self.sys_listen(a0, a1),
            nr::ACCEPT => return outcome(self.sys_accept4(a0, a1, a2, 0)),
            nr::ACCEPT4 => return outcome(self.sys_accept4(a0, a1, a2, a3)),
            nr::CONNECT => return outcome(self.sys_connect(a0, a1, a2)),
            nr::GETSOCKNAME => self.sys_getname(a0, a1, a2, false),
            nr::GETPEERNAME => self.sys_getname(a0, a1, a2, true),
            nr::SENDTO => return outcome(self.sys_sendto(a0, a1, a2, a3, a4, a5)),
            nr::RECVFROM => return outcome(self.sys_recvfrom(a0, a1, a2, a3, a4, a5)),
            nr::SENDMSG => return outcome(self.sys_sendmsg(a0, a1, a2)),
            nr::RECVMSG => return outcome(self.sys_recvmsg(a0, a1, a2)),
            nr::SENDMMSG => return outcome(self.sys_sendmmsg(a0, a1, a2, a3)),
            nr::RECVMMSG => return outcome(self.sys_recvmmsg(a0, a1, a2, a3, a4)),
            nr::SHUTDOWN => self.sys_shutdown(a0, a1),
            nr::SETSOCKOPT => self.sys_setsockopt(a0, a1, a2, a3, a4),
            nr::GETSOCKOPT => self.sys_getsockopt(a0, a1, a2, a3, a4),
            nr::TIMERFD_CREATE => self.sys_timerfd_create(a0, a1),
            nr::TIMERFD_SETTIME => self.sys_timerfd_settime(a0, a1, a2, a3),
            nr::TIMERFD_GETTIME => self.sys_timerfd_gettime(a0, a1),
            nr::CLOSE => self.sys_close(a0),
            nr::LSEEK => self.sys_lseek(a0, a1, a2),
            nr::FSTAT => self.sys_fstat(a0, a1),
            nr::NEWFSTATAT => self.sys_newfstatat(a0, a1, a2, a3),
            nr::STATX => self.sys_statx(a0, a1, a2, a3, a4),
            nr::FACCESSAT => self.sys_faccessat(a0, a1, a2, 0),
            nr::FACCESSAT2 => self.sys_faccessat(a0, a1, a2, a3),
            nr::READLINKAT => self.sys_readlinkat(a0, a1, a2, a3),
            nr::GETDENTS64 => self.sys_getdents64(a0, a1, a2),
            nr::DUP => self.sys_dup(a0),
            nr::DUP3 => self.sys_dup3(a0, a1, a2),
            nr::FCNTL if record_lock::is_lock_command(a1) => {
                return outcome(self.sys_fcntl_lock(a0, a1, a2));
            }
            nr::FCNTL => self.sys_fcntl(a0, a1, a2),
            nr::IOCTL => return outcome(self.sys_ioctl(a0, a1, a2)),
            nr::GETCWD => self.sys_getcwd(a0, a1),
            nr::CHDIR => self.sys_chdir(a0),
            nr::FCHDIR => self.sys_fchdir(a0),
            nr::UMASK => self.sys_umask(a0),
            nr::MKNODAT => self.sys_mknodat(a0, a1, a2),
            nr::MKDIRAT => self.sys_mkdirat(a0, a1, a2),
            nr::UNLINKAT => self.sys_unlinkat(a0, a1, a2),
            nr::SYMLINKAT => self.sys_symlinkat(a0, a1, a2),
            nr::LINKAT => self.sys_linkat([a0, a1], [a2, a3], a4),
            nr::RENAMEAT => self.sys_renameat2(a0, a1, a2, a3, 0),
            nr::RENAMEAT2 => self.sys_renameat2(a0, a1, a2, a3, a4),
            nr::FCHMOD => self.sys_fchmod(a0, a1),
            nr::FCHOWN => self.sys_fchown(a0, a1, a2),
            nr::UTIMENSAT => self.sys_utimensat(a0, a1, a2, a3),
            nr::FCHOWNAT => self.sys_fchownat(a0, a1, a2, a3, a4),
            nr::SETXATTR => self.sys_setxattr(a0, a1, a2, a3, a4, Follow::Yes),
            nr::LSETXATTR => self.sys_setxattr(a0, a1, a2, a3, a4, Follow::No),
            nr::FSETXATTR => self.sys_fsetxattr(a0, a1, a2, a3, a4),
            nr::GETXATTR => self.sys_getxattr(a0, a1, a2, a3, Follow::Yes),
            nr::LGETXATTR => self.sys_getxattr(a0, a1, a2, a3, Follow::No),
            nr::FGETXATTR => self.sys_fgetxattr(a0, a1, a2, a3),
            nr::LISTXATTR => self.sys_listxattr(a0, a1, a2, Follow::Yes),
            nr::LLISTXATTR => self.sys_listxattr(a0, a1, a2, Follow::No),
            nr::FLISTXATTR => self.sys_flistxattr(a0, a1, a2),
            nr::REMOVEXATTR => self.sys_removexattr(a0, a1, Follow::Yes),
            nr::LREMOVEXATTR => self.sys_removexattr(a0, a1, Follow::No),
            nr::FREMOVEXATTR => self.sys_fremovexattr(a0, a1),
            nr::FCHMODAT => self.sys_fchmodat(a0, a1, a2, 0),
            nr::FCHMODAT2 => self.sys_fchmodat(a0, a1, a2, a3),
            nr::STATFS => self.sys_statfs(a0, a1),
            nr::FSTATFS => self.sys_fstatfs(a0, a1),
            nr::RT_SIGACTION => self.sys_rt_sigaction(a0, a1, a2, a3),
            nr::RT_SIGPROCMASK => self.sys_rt_sigprocmask(a0, a1, a2, a3),
            nr::RT_SIGTIMEDWAIT => return outcome(self.sys_rt_sigtimedwait(a0, a1, a2, a3)),
            nr::RT_SIGSUSPEND => return outcome(self.sys_rt_sigsuspend(a0, a1)),
            nr::SIGALTSTACK => self.sys_sigaltstack(a0, a1, sp),
            nr::RT_SIGRETURN => return Ok(SyscallResult::SigReturn),
            nr::SECCOMP => self.sys_seccomp(a0, a1, a2),
            nr::PRCTL => self.sys_prctl(a0, a1, a2, a3, a4),
            nr::SCHED_GETSCHEDULER => return outcome(self.sys_sched_getscheduler(a0)),
            nr::SCHED_GET_PRIORITY_MIN => Self::sys_sched_get_priority(a0, false),
            nr::SCHED_GET_PRIORITY_MAX => Self::sys_sched_get_priority(a0, true),
            nr::GETCPU => self.sys_getcpu(a0, a1),
            nr::SCHED_SETSCHEDULER => {
                return outcome(self.sys_sched_setscheduler(a0, Some(a1), a2));
            }
            nr::SCHED_SETPARAM => return outcome(self.sys_sched_setscheduler(a0, None, a1)),
            nr::SCHED_GETPARAM => self.sys_sched_getparam(a0, a1),
            nr::SCHED_SETAFFINITY => return outcome(self.sys_sched_setaffinity(a0, a1, a2)),
            nr::SCHED_GETAFFINITY => self.sys_sched_getaffinity(a0, a1, a2),
            nr::SCHED_YIELD => return Ok(SyscallResult::Yield),
            nr::GETPRIORITY => return outcome(self.sys_getpriority(a0, a1)),
            nr::SETPRIORITY => return outcome(self.sys_setpriority(a0, a1, a2)),
            nr::PRLIMIT64 => self.sys_prlimit64(a0, a1, a2, a3),
            nr::GETRUSAGE => self.sys_getrusage(a0, a1),
            nr::GETRLIMIT => self.sys_prlimit64(0, a0, 0, a1),
            nr::SETRLIMIT => self.sys_prlimit64(0, a0, a1, 0),
            nr::SETITIMER => self.sys_setitimer(a0, a1, a2),
            nr::TIMER_CREATE => self.sys_timer_create(a0, a1, a2),
            nr::TIMER_SETTIME => self.sys_timer_settime(a0, a1, a2, a3),
            nr::TIMER_GETTIME => self.sys_timer_gettime(a0, a1),
            nr::TIMER_GETOVERRUN => self.sys_timer_getoverrun(a0),
            nr::TIMER_DELETE => self.sys_timer_delete(a0),
            nr::GETITIMER => self.sys_getitimer(a0, a1),
            nr::GETTIMEOFDAY => self.sys_gettimeofday(a0, a1),
            nr::PIDFD_OPEN => self.sys_pidfd_open(a0, a1),
            nr::PIDFD_SEND_SIGNAL => {
                return outcome(self.sys_pidfd_send_signal(a0, a1, a2, a3));
            }
            nr::PROCESS_VM_READV => return outcome(self.sys_process_vm(args, false)),
            nr::PROCESS_VM_WRITEV => return outcome(self.sys_process_vm(args, true)),
            nr::KILL => return outcome(self.sys_kill(a0, a1)),
            nr::TKILL => {
                let target = self.tkill_target(a0);
                return outcome(
                    target
                        .map_err(SysError::from)
                        .and_then(|t| self.send_self(a1, t, Sender::Tkill)),
                );
            }
            nr::TGKILL => {
                let target = self.tgkill_target(a0, a1);
                return outcome(
                    target
                        .map_err(SysError::from)
                        .and_then(|t| self.send_self(a2, t, Sender::Tkill)),
                );
            }
            nr::RT_TGSIGQUEUEINFO => return outcome(self.sys_rt_tgsigqueueinfo(a0, a1, a2, a3)),
            nr::EXIT => return Ok(self.sys_exit(a0)),
            nr::EXIT_GROUP => return Ok(SyscallResult::Exit(a0.to_le_bytes()[0])),
            nr::CLONE => return outcome(self.sys_clone(a0, a1, a2, a3, a4)),
            nr::EXECVE => return outcome(self.sys_execve(a0, a1, a2)),
            nr::EXECVEAT => return outcome(self.sys_execveat(a0, a1, a2, a3, a4)),
            nr::PTRACE => return outcome(self.sys_ptrace([a0, a1, a2, a3])),
            nr::WAIT4 => return outcome(self.sys_wait4(a0, a1, a2, a3)),
            nr::WAITID => return outcome(self.sys_waitid(a0, a1, a2, a3, a4)),
            nr::SETPGID => self.sys_setpgid(a0, a1),
            nr::GETPGID => self.sys_getpgid(a0),
            nr::GETSID => self.sys_getsid(a0),
            nr::SETSID => self.sys_setsid(),
            nr::GETPID => Ok(ids.pid.into()),
            nr::GETTID => Ok(self.current_tid().into()),
            nr::SET_TID_ADDRESS => Ok(self.sys_set_tid_address(a0)),
            nr::UNSHARE => self.sys_unshare(a0),
            nr::MOUNT => self.sys_mount(a0, a1, a2, a3, a4),
            nr::BPF => self.sys_bpf(a0, a1, a2),
            nr::UMOUNT2 => self.sys_umount2(a0, a1),
            nr::GETPPID => Ok(ids.ppid.into()),
            nr::UNAME => self.sys_uname(a0),
            nr::SYSINFO => self.sys_sysinfo(a0),
            nr::CLOCK_GETTIME => self.sys_clock_gettime(a0, a1),
            nr::NANOSLEEP => return outcome(self.sys_nanosleep(a0, a1)),
            nr::RESTART_SYSCALL => return outcome(self.sys_restart_syscall()),
            nr::CLOCK_NANOSLEEP => return outcome(self.sys_clock_nanosleep(a0, a1, a2, a3)),
            nr::GETRANDOM => self.sys_getrandom(a0, a1, a2),
            nr::BRK => Ok(self.mm.brk(a0)),
            nr::MMAP => self.sys_mmap(a0, a1, a2, a3, a4, a5),
            nr::MUNMAP => self.mm.unmap(a0, a1).map(|()| 0).map_err(SysError::from),
            nr::MPROTECT => self.sys_mprotect(a0, a1, a2),
            nr::MREMAP => self.sys_mremap(a0, a1, a2, a3, a4),
            nr::FUTEX => return outcome(self.sys_futex(a0, a1, a2, a3, a4, a5)),
            nr::MLOCK => self.sys_mlock(a0, a1),
            nr::MINCORE => self.sys_mincore(a0, a1, a2),
            nr::MUNLOCK => self.sys_munlock(a0, a1),
            nr::MADVISE => self.sys_madvise(a0, a1, a2),
            nr::MEMBARRIER => return outcome(self.sys_membarrier(a0, a1)),
            nr::USERFAULTFD => self.sys_userfaultfd(a0),
            number if gralloc::Call::of(number).is_some() => Ok(self.mapper_call(number, args)),
            _ => return Err(SyscallError::Unimplemented),
        };
        outcome(result.map(SyscallResult::Return))
    }
}

#[cfg(test)]
impl Process {
    /// [`Process::syscall_at`] from a thread whose stack pointer is on no
    /// alternate stack, which is all most tests need.
    pub(crate) fn syscall(
        &mut self,
        number: u64,
        args: [u64; 6],
    ) -> Result<SyscallResult, SyscallError> {
        self.syscall_at(0, number, args)
    }
}

/// Turns a handler's result into what the runtime sees.
fn outcome(result: Result<SyscallResult, SysError>) -> Result<SyscallResult, SyscallError> {
    match result {
        Ok(result) => Ok(result),
        Err(SysError::Errno(errno)) => Ok(SyscallResult::Return(errno.as_syscall_return())),
        Err(SysError::Unsupported(what)) => Err(SyscallError::Unsupported(what)),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::Arc;

    use super::{SyscallError, SyscallResult};
    use crate::errno::Errno;
    use crate::fs::testing::TempDir;
    use crate::fs::{OpenFile, OpenFlags, Resolved, Root};
    use crate::kernel::Kernel;
    use crate::layout::{PAGE_SIZE, RAM_IPA_BASE};
    use crate::mem::GuestRam;
    use crate::mm::{AddressSpace, Placement};
    use crate::process::{Identity, Process};
    use crate::vma::{Prot, VmaKind};

    /// Makes a call, waiting out any sleep it starts, as the runtime does.
    pub(crate) fn run_blocking(
        p: &mut Process,
        number: u64,
        args: [u64; 6],
    ) -> Result<SyscallResult, SyscallError> {
        let mut result = p.syscall(number, args);
        // A wait that looks again may sleep again.
        while let Ok(SyscallResult::Block(block)) = result {
            let end = block.waiter().wait(block.deadline());
            result = Ok(p.finish_block(&block, end));
        }
        result
    }

    pub(crate) const IDS: Identity = Identity {
        pid: 4242,
        ppid: 1,
        uid: 501,
        gid: 20,
    };

    /// A process of `kernel` with identity `ids`, 4 MiB of RAM and a
    /// 16-page read-write scratch mapping, whose address is returned,
    /// rooted at `root`.
    pub(crate) fn process_of(
        kernel: &Arc<Kernel>,
        ids: Identity,
        root: &std::path::Path,
    ) -> (Process, u64) {
        process_rooted(kernel, ids, Root::new(root))
    }

    /// [`process_of`], with `root` as it is (its ID map, say).
    pub(crate) fn process_rooted(
        kernel: &Arc<Kernel>,
        ids: Identity,
        root: Root,
    ) -> (Process, u64) {
        let ram = GuestRam::new(RAM_IPA_BASE, 1024 * PAGE_SIZE).unwrap();
        let mut mm = AddressSpace::new(Arc::new(ram)).unwrap();
        mm.set_window_space(crate::shared::WindowSpace::new(Box::new(
            crate::shared::testing::Recorder::default(),
        )));
        let scratch = mm
            .map_anonymous(
                Placement::Hint(0),
                16 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        (Process::new(kernel, mm, ids, root, b"/").unwrap(), scratch)
    }

    /// A process with a kernel of its own (see [`process_of`]), rooted at
    /// `root`.
    pub(crate) fn process_in(root: &std::path::Path) -> (Process, u64) {
        process_of(&Kernel::new(), IDS, root)
    }

    /// [`process_in`] the host's `/`.
    pub(crate) fn process() -> (Process, u64) {
        process_in(std::path::Path::new("/"))
    }

    /// A process with `contents` open read-only as the returned descriptor.
    /// The directory must outlive the test.
    pub(crate) fn process_with_file(contents: &[u8]) -> (Process, u64, u64, TempDir) {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("data"), contents).unwrap();
        let (mut p, scratch) = process_in(dir.path());
        let resolved = Resolved {
            guest: b"/data".to_vec(),
            host: dir.path().join("data"),
            kept: None,
        };
        let file = OpenFile::open(&resolved, OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        let fd = p.fds.insert(Arc::new(file.into()), false).unwrap();
        (p, scratch, fd as u64, dir)
    }

    pub(crate) fn ret(value: u64) -> Result<SyscallResult, SyscallError> {
        Ok(SyscallResult::Return(value))
    }

    pub(crate) fn err(errno: Errno) -> Result<SyscallResult, SyscallError> {
        ret(errno.as_syscall_return())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_table_is_sorted_unique_and_complete() {
        assert!(
            table::NAMES.windows(2).all(|w| w[0].0 < w[1].0),
            "sorted and unique"
        );
        assert_eq!(name(64), Some("write"));
        assert_eq!(name(222), Some("mmap"));
        assert_eq!(name(435), Some("clone3"));
        assert_eq!(name(244), None, "arch-specific hole on arm64");
        assert_eq!(name(100_000), None);
        assert_eq!(nr::MMAP, 222);
    }

    #[test]
    fn unknown_calls_are_reported_not_failed() {
        let (mut p, _) = testing::process();
        assert_eq!(
            p.syscall(nr::CLONE3, [0; 6]),
            Err(SyscallError::Unimplemented)
        );
        assert_eq!(p.syscall(9999, [0; 6]), Err(SyscallError::Unimplemented));
    }

    #[test]
    fn exit_keeps_the_low_byte() {
        let (mut p, _) = testing::process();
        assert_eq!(
            p.syscall(nr::EXIT_GROUP, [42, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Exit(42))
        );
        assert_eq!(
            p.syscall(nr::EXIT, [0x1ff, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Exit(0xff))
        );
    }

    #[test]
    fn identity_calls() {
        use testing::ret;
        let (mut p, _) = testing::process();
        assert_eq!(p.syscall(nr::GETPID, [0; 6]), ret(4242));
        assert_eq!(p.syscall(nr::GETTID, [0; 6]), ret(4242));
        assert_eq!(
            p.syscall(nr::SET_TID_ADDRESS, [0x1000, 0, 0, 0, 0, 0]),
            ret(4242)
        );
        assert_eq!(p.syscall(nr::GETPPID, [0; 6]), ret(1));
        assert_eq!(p.syscall(nr::GETUID, [0; 6]), ret(501));
        assert_eq!(p.syscall(nr::GETEUID, [0; 6]), ret(501));
        assert_eq!(p.syscall(nr::GETGID, [0; 6]), ret(20));
        assert_eq!(p.syscall(nr::GETEGID, [0; 6]), ret(20));
        assert_eq!(p.syscall(nr::SCHED_YIELD, [0; 6]), Ok(SyscallResult::Yield));
    }
}
