//! `process_vm_readv` and `process_vm_writev`: copying between the memory of
//! two processes. Programs also read their own with it, to learn whether an
//! address can be read without a fault if not.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{SysError, SyscallResult};
use crate::creds::{Credentials, cap};
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::layout::{PAGE_SIZE, to_usize};
use crate::mm::AddressSpace;
use crate::process::Process;
use crate::vendor::{Later, Rest};

/// The most copied at once, with the process it is read from locked.
const CHUNK: u64 = 0x4_0000;

fn lock(process: &Mutex<Process>) -> MutexGuard<'_, Process> {
    process.lock().unwrap_or_else(PoisonError::into_inner)
}

type Ranges = Vec<(u64, u64)>;

/// Whether `caller` may use the memory of a process with `other`'s
/// credentials, as `ptrace` allows it.
pub(crate) fn may_access(caller: &Credentials, other: &Credentials) -> bool {
    let same = |own: u32, ids: crate::creds::Ids| [ids.real, ids.effective, ids.saved] == [own; 3];
    caller.capable(cap::SYS_PTRACE)
        || same(caller.uid.fs, other.uid) && same(caller.gid.fs, other.gid)
}

/// One side's part of a copy.
enum Part<'a> {
    Read(u64, &'a mut [u8]),
    Write(u64, &'a [u8]),
}

impl Part<'_> {
    /// Does it in `mm`. Gives how many bytes could be, up to the first page
    /// that cannot be used so.
    fn run(self, mm: &mut AddressSpace) -> usize {
        match self {
            Self::Read(at, out) => mm.read_user_prefix(at, out).0,
            Self::Write(at, data) => {
                let mut done = 0;
                while done < data.len() {
                    let Some(at) = at.checked_add(done as u64) else {
                        break;
                    };
                    let left_in_page = to_usize(PAGE_SIZE - (at & (PAGE_SIZE - 1)));
                    let end = data.len().min(done + left_in_page);
                    if mm.write_user(at, &data[done..end]).is_err() {
                        break;
                    }
                    done = end;
                }
                done
            }
        }
    }
}

/// What is left of some ranges.
struct Left<'a> {
    ranges: std::slice::Iter<'a, (u64, u64)>,
    now: (u64, u64),
}

impl<'a> Left<'a> {
    fn of(ranges: &'a [(u64, u64)]) -> Self {
        Self {
            ranges: ranges.iter(),
            now: (0, 0),
        }
    }

    /// The next range, or what is left of it.
    fn next(&mut self) -> Option<(u64, u64)> {
        while self.now.1 == 0 {
            self.now = *self.ranges.next()?;
        }
        Some(self.now)
    }

    /// `count` bytes of the range are done.
    fn done(&mut self, count: u64) {
        self.now = (self.now.0.wrapping_add(count), self.now.1 - count);
    }
}

/// Copies `from` to `to` until either ends, with `part` doing each part.
/// Gives how many bytes, or `EFAULT` if the first already failed.
fn copy(
    from: &[(u64, u64)],
    to: &[(u64, u64)],
    mut part: impl FnMut(Part<'_>) -> usize,
) -> Result<u64, Errno> {
    let (mut from, mut to) = (Left::of(from), Left::of(to));
    let mut buffer = Vec::new();
    let mut total = 0;
    while let (Some((source, a)), Some((target, b))) = (from.next(), to.next()) {
        let wanted = to_usize(a.min(b).min(CHUNK));
        buffer.resize(wanted.max(buffer.len()), 0);
        let read = part(Part::Read(source, &mut buffer[..wanted]));
        let written = part(Part::Write(target, &buffer[..read]));
        total += written as u64;
        if written < wanted {
            return if total == 0 {
                Err(Errno::EFAULT)
            } else {
                Ok(total)
            };
        }
        from.done(written as u64);
        to.done(written as u64);
    }
    Ok(total)
}

/// A copy between two processes, each locked only for its own part.
#[derive(Debug)]
struct Between {
    kernel: Arc<Kernel>,
    /// What the caller may do.
    caller: Credentials,
    /// The process that is not the caller.
    other: u32,
    /// The process read from, and the ranges.
    from: (u32, Ranges),
    /// The process written to, and the ranges.
    to: (u32, Ranges),
}

impl Later for Between {
    fn run(&self) -> u64 {
        let Some(other) = self.kernel.process(self.other) else {
            return Errno::ESRCH.as_syscall_return();
        };
        let allowed = may_access(&self.caller, lock(&other).credentials());
        if !allowed {
            return Errno::EPERM.as_syscall_return();
        }
        let result = copy(&self.from.1, &self.to.1, |part| {
            let pid = match part {
                Part::Read(..) => self.from.0,
                Part::Write(..) => self.to.0,
            };
            let Some(process) = self.kernel.process(pid) else {
                return 0;
            };
            part.run(&mut lock(&process).mm)
        });
        result.unwrap_or_else(Errno::as_syscall_return)
    }

    fn disturbs(&self) -> Option<u32> {
        (self.to.0 == self.other).then_some(self.other)
    }
}

impl Process {
    /// `process_vm_readv(pid, local, locals, remote, remotes, flags)`, or
    /// `process_vm_writev` if `write`.
    pub(super) fn sys_process_vm(
        &mut self,
        [pid, local, locals, remote, remotes, flags]: [u64; 6],
        write: bool,
    ) -> Result<SyscallResult, SysError> {
        if flags != 0 {
            return Err(Errno::EINVAL.into());
        }
        let local = self.read_iovecs(local, locals)?;
        let remote = self.read_iovecs(remote, remotes)?;
        let empty = |ranges: &Ranges| ranges.iter().all(|&(_, len)| len == 0);
        if empty(&local) || empty(&remote) {
            return Ok(SyscallResult::Return(0));
        }
        let own = self.ids().pid;
        let pid = (pid & 0xffff_ffff) as u32;
        let (from, to) = if write {
            (&local, &remote)
        } else {
            (&remote, &local)
        };
        // Any of its threads names a process.
        if pid == own || self.has_thread(pid) {
            let count = copy(from, to, |part| part.run(&mut self.mm))?;
            return Ok(SyscallResult::Return(count));
        }
        let pid = self.kernel().process_of_thread(pid).unwrap_or(pid);
        // The other's lock is not to be waited for with this one's held.
        let caller = self.credentials().clone();
        let kernel = Arc::clone(self.kernel());
        let (from, to) = if write {
            ((own, local), (pid, remote))
        } else {
            ((pid, remote), (own, local))
        };
        Ok(SyscallResult::Wait(Rest(Arc::new(Between {
            kernel,
            caller,
            other: pid,
            from,
            to,
        }))))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::process::Identity;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_of, ret};

    const OTHER: u32 = IDS.pid + 1;
    /// A test process's scratch memory, which nothing follows.
    const SCRATCH: u64 = 16 * PAGE_SIZE;

    struct Pair {
        own: Arc<Mutex<Process>>,
        /// Each one's scratch memory.
        at: u64,
        there: u64,
        other: Arc<Mutex<Process>>,
    }

    fn pair() -> Pair {
        let kernel = Kernel::new();
        let (own, at) = process_of(&kernel, IDS, Path::new("/"));
        let ids = Identity { pid: OTHER, ..IDS };
        let (other, there) = process_of(&kernel, ids, Path::new("/"));
        Pair {
            own: kernel.add(own).unwrap(),
            at,
            there,
            other: kernel.add(other).unwrap(),
        }
    }

    /// Makes the call as the runtime does, with both sides' ranges.
    fn call(
        pair: &Pair,
        number: u64,
        pid: u32,
        local: &[(u64, u64)],
        remote: &[(u64, u64)],
    ) -> Result<SyscallResult, SyscallError> {
        let mut p = lock(&pair.own);
        let mut lists = [pair.at + 8 * PAGE_SIZE, pair.at + 9 * PAGE_SIZE];
        for (list, ranges) in lists.iter_mut().zip([local, remote]) {
            let words = ranges.iter().flat_map(|&(at, len)| [at, len]);
            let bytes: Vec<u8> = words.flat_map(u64::to_le_bytes).collect();
            p.mm.write_user(*list, &bytes).unwrap();
        }
        let (locals, remotes) = (local.len() as u64, remote.len() as u64);
        let args = [pid.into(), lists[0], locals, lists[1], remotes, 0];
        match p.syscall(number, args)? {
            SyscallResult::Wait(rest) => {
                drop(p);
                let of = lock(&pair.own).kernel().process_of_thread(pid);
                assert_eq!(
                    rest.disturbs(),
                    (number == nr::PROCESS_VM_WRITEV).then_some(of.unwrap_or(pid))
                );
                Ok(SyscallResult::Return(rest.run()))
            }
            done => Ok(done),
        }
    }

    fn read(process: &Mutex<Process>, at: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        lock(process).mm.read_user(at, &mut out).unwrap();
        out
    }

    fn write(process: &Mutex<Process>, at: u64, data: &[u8]) {
        lock(process).mm.write_user(at, data).unwrap();
    }

    fn failed(errno: Errno) -> Result<SyscallResult, SyscallError> {
        ret(errno.as_syscall_return())
    }

    #[test]
    fn ranges_are_copied_between_processes() {
        let pair = pair();
        let (at, there) = (pair.at, pair.there);
        write(&pair.other, there + 4090, b"across the page");
        let local = [(at, 6), (at + 100, 0), (at + 200, 9)];
        let result = call(
            &pair,
            nr::PROCESS_VM_READV,
            OTHER,
            &local,
            &[(there + 4090, 15)],
        );
        assert_eq!(result, ret(15));
        assert_eq!(read(&pair.own, at, 6), b"across");
        assert_eq!(read(&pair.own, at + 200, 9), b" the page");
        // The shorter side decides how much.
        let remote = [(there, 4), (there + 10, 4)];
        let result = call(&pair, nr::PROCESS_VM_WRITEV, OTHER, &[(at, 6)], &remote);
        assert_eq!(result, ret(6));
        assert_eq!(read(&pair.other, there, 4), b"acro");
        assert_eq!(read(&pair.other, there + 10, 4), b"ss\0\0");
    }

    #[test]
    fn any_thread_names_its_process() {
        let pair = pair();
        let (at, there) = (pair.at, pair.there);
        let worker = lock(&pair.other).add_thread(0);
        assert_ne!(worker, OTHER);
        write(&pair.other, there, b"theirs");
        let (local, remote) = ([(at, 6)], [(there, 6)]);
        assert_eq!(
            call(&pair, nr::PROCESS_VM_READV, worker, &local, &remote),
            ret(6)
        );
        assert_eq!(read(&pair.own, at, 6), b"theirs");
        write(&pair.own, at, b"for it");
        assert_eq!(
            call(&pair, nr::PROCESS_VM_WRITEV, worker, &local, &remote),
            ret(6)
        );
        assert_eq!(read(&pair.other, there, 6), b"for it");
    }

    #[test]
    fn a_copy_ends_at_memory_there_is_not() {
        let pair = pair();
        let (at, there) = (pair.at, pair.there);
        let last = there + SCRATCH - PAGE_SIZE - 3;
        write(&pair.other, last, &[7; 3]);
        let readv = |local, remote| call(&pair, nr::PROCESS_VM_READV, OTHER, &[local], &[remote]);
        let whole = (at, 3 * PAGE_SIZE);
        assert_eq!(readv(whole, (last, 3 * PAGE_SIZE)), ret(PAGE_SIZE + 3));
        assert_eq!(read(&pair.own, at, 4), [7, 7, 7, 0]);
        assert_eq!(readv(whole, (0x10, 8)), failed(Errno::EFAULT));
        assert_eq!(readv(whole, (u64::MAX - 3, 8)), failed(Errno::EFAULT));
        assert_eq!(readv((0x10, 8), (there, 8)), failed(Errno::EFAULT));
        assert_eq!(readv((u64::MAX - 3, 8), (there, 8)), failed(Errno::EFAULT));
        assert_eq!(
            readv((u64::MAX - PAGE_SIZE + 1, 8), (there, 8)),
            failed(Errno::EFAULT)
        );
        // Where it is written counts as much.
        let own_last = at + SCRATCH - PAGE_SIZE - 5;
        let long = (own_last, 2 * PAGE_SIZE);
        assert_eq!(readv(long, (there, 2 * PAGE_SIZE)), ret(PAGE_SIZE + 5));
    }

    #[test]
    fn a_process_reads_its_own_memory() {
        let pair = pair();
        let at = pair.at;
        write(&pair.own, at, b"mine");
        let own = |remote| {
            call(
                &pair,
                nr::PROCESS_VM_READV,
                IDS.pid,
                &[(at + 50, 4)],
                &[remote],
            )
        };
        assert_eq!(own((at, 4)), ret(4));
        assert_eq!(read(&pair.own, at + 50, 4), b"mine");
        assert_eq!(own((0x10, 4)), err(Errno::EFAULT));
        assert_eq!(own((0x10, 0)), ret(0));
        let mut p = lock(&pair.own);
        let flags = [IDS.pid.into(), at, 0, at, 0, 1];
        let refused = p.syscall(nr::PROCESS_VM_READV, flags);
        assert_eq!(refused, err(Errno::EINVAL));
        let Ok(SyscallResult::Spawn(thread)) =
            p.syscall(nr::CLONE, [0x3d_0f00, at + 64, at + 64, 0, at + 64, 0])
        else {
            panic!("clone");
        };
        drop(p);
        let by_thread = call(
            &pair,
            nr::PROCESS_VM_READV,
            thread.tid,
            &[(at + 90, 4)],
            &[(at, 4)],
        );
        assert_eq!(by_thread, ret(4));
    }

    #[test]
    fn only_those_allowed_may() {
        let pair = pair();
        let ranges = ([(pair.at, 4)], [(pair.there, 4)]);
        let readv = |pid| call(&pair, nr::PROCESS_VM_READV, pid, &ranges.0, &ranges.1);
        assert_eq!(readv(999), failed(Errno::ESRCH));
        // With nothing to copy, nobody is looked for.
        let nothing = call(&pair, nr::PROCESS_VM_READV, 999, &[], &ranges.1);
        assert_eq!(nothing, ret(0));
        assert_eq!(readv(OTHER), ret(4));
        lock(&pair.other).set_credentials(Credentials::new(10_123, IDS.gid));
        assert_eq!(readv(OTHER), failed(Errno::EPERM));
        lock(&pair.other).set_credentials(Credentials::new(IDS.uid, 10_123));
        assert_eq!(readv(OTHER), failed(Errno::EPERM));
        lock(&pair.own).set_credentials(Credentials::new(0, 0));
        assert_eq!(readv(OTHER), ret(4));
    }

    #[test]
    fn more_than_fits_at_once_is_copied() {
        let from: Ranges = vec![(0, 2 * CHUNK + 5)];
        let to: Ranges = vec![(0, CHUNK + 1), (0, CHUNK + 4)];
        let mut most = 0;
        let count = copy(&from, &to, |part| match part {
            Part::Read(_, out) => {
                most = most.max(out.len());
                out.len()
            }
            Part::Write(_, data) => data.len(),
        });
        assert_eq!((count, most as u64), (Ok(2 * CHUNK + 5), CHUNK));
    }
}
