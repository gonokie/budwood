//! Process lifecycle system calls: `execve`, `execveat`, `wait4`, `waitid`,
//! and process group / session calls (`getpgid`, `setpgid`, `getsid`, `setsid`).

use std::sync::Arc;

use super::fs::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use super::pending::SigInfo;
use super::thread::Block;
use super::{SysError, SysResult, SyscallResult};
use crate::errno::Errno;
use crate::fs::{Description, Follow, fd_arg};
use crate::kernel::{ReapedChild, WaitEvents, WaitTarget};
use crate::process::Process;
use crate::sigframe::SIGINFO_SIZE;
use crate::signal::Signal;
use crate::wait::{WaitEnd, Waiter};

/// `wait4` / `waitid` flags.
const WNOHANG: u64 = 0x0000_0001;
const WUNTRACED: u64 = 0x0000_0002;
const WSTOPPED: u64 = 0x0000_0002;
const WEXITED: u64 = 0x0000_0004;
const WCONTINUED: u64 = 0x0000_0008;
const WNOWAIT: u64 = 0x0100_0000;
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;

const WAIT4_VALID_OPTIONS: u64 = WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE;
const WAITID_EVENTS: u64 = WEXITED | WSTOPPED | WCONTINUED;
const WAITID_VALID_OPTIONS: u64 = WAITID_EVENTS | WNOHANG | WNOWAIT;

/// `waitid` `idtype` values.
const P_ALL: u64 = 0;
const P_PID: u64 = 1;
const P_PGID: u64 = 2;
const P_PIDFD: u64 = 3;

/// Size of arm64 `struct rusage` (2 `timeval` + 14 `long`).
const RUSAGE_SIZE: usize = 144;

/// Maximum length of a single `argv` or `envp` string (Linux `MAX_ARG_STRLEN`, 128 KiB).
const MAX_ARG_STRLEN: usize = 131_072;
/// Maximum number of `argv` or `envp` pointers read from guest memory.
const MAX_ARG_COUNT: usize = 4096;

/// A newly forked child process returned by `clone` without `CLONE_VM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewProcess {
    /// The child's process ID (also its main thread's ID).
    pub pid: u32,
    /// Its stack pointer, or `None` to inherit the caller's.
    pub stack: Option<u64>,
    /// Its `TPIDR_EL0`, or `None` to inherit the caller's.
    pub tls: Option<u64>,
}

/// Decodes a C `pid_t` syscall argument.
fn c_pid(arg: u64) -> i32 {
    ((arg & 0xffff_ffff) as u32).cast_signed()
}

/// Writes a zeroed `struct rusage` if `addr` is non-null.
fn write_empty_rusage(p: &mut Process, addr: u64) -> Result<(), Errno> {
    if addr != 0 {
        p.mm.write_user(addr, &[0u8; RUSAGE_SIZE])?;
    }
    Ok(())
}

/// Reports a reaped child to `wait4` (`is_waitid = false`) or `waitid` (`is_waitid = true`).
fn report_wait(
    p: &mut Process,
    child: ReapedChild,
    is_waitid: bool,
    out_addr: u64,
    rusage: u64,
) -> Result<SyscallResult, SysError> {
    if is_waitid {
        if out_addr != 0 {
            let (code, status) = child.status.siginfo_code_and_status();
            let info = SigInfo::child(Signal::SIGCHLD, child.pid, child.uid, code, status);
            p.mm.write_user(out_addr, info.bytes())?;
        }
        write_empty_rusage(p, rusage)?;
        Ok(SyscallResult::Return(0))
    } else {
        if out_addr != 0 {
            p.mm.write_user(out_addr, &child.status.wait_status().to_le_bytes())?;
        }
        write_empty_rusage(p, rusage)?;
        Ok(SyscallResult::Return(child.pid.into()))
    }
}

impl Process {
    /// Reads a NULL-terminated array of C-string pointers (`argv` or `envp`).
    fn read_str_array(&mut self, ptr: u64) -> Result<Vec<Vec<u8>>, Errno> {
        if ptr == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut cursor = ptr;
        loop {
            let mut raw = [0u8; 8];
            self.mm.read_user(cursor, &mut raw)?;
            let entry = u64::from_le_bytes(raw);
            if entry == 0 {
                return Ok(out);
            }
            if out.len() >= MAX_ARG_COUNT {
                return Err(Errno::E2BIG);
            }
            out.push(self.read_cstr(entry, MAX_ARG_STRLEN, Errno::E2BIG)?);
            cursor = cursor.checked_add(8).ok_or(Errno::EFAULT)?;
        }
    }

    /// `execve(pathname, argv, envp)`.
    pub(super) fn sys_execve(
        &mut self,
        pathname: u64,
        argv: u64,
        envp: u64,
    ) -> Result<SyscallResult, SysError> {
        let path = self.read_path(pathname)?;
        let args = self.read_str_array(argv)?;
        let env = self.read_str_array(envp)?;
        let loaded = self.exec_in_place(&path, &path, &args, &env)?;
        Ok(SyscallResult::Exec(loaded))
    }

    /// `execveat(dirfd, pathname, argv, envp, flags)`.
    pub(super) fn sys_execveat(
        &mut self,
        dirfd: u64,
        pathname: u64,
        argv: u64,
        envp: u64,
        flags: u64,
    ) -> Result<SyscallResult, SysError> {
        if flags & !(AT_EMPTY_PATH + AT_SYMLINK_NOFOLLOW) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let path = self.read_path(pathname)?;
        let args = self.read_str_array(argv)?;
        let env = self.read_str_array(envp)?;
        let target_path = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            let fd = fd_arg(dirfd)?;
            match self.fds.get(fd)?.as_ref() {
                Description::Host(file) => file.path().to_vec(),
                _ => return Err(Errno::EACCES.into()),
            }
        } else {
            let follow = if flags & AT_SYMLINK_NOFOLLOW != 0 {
                Follow::No
            } else {
                Follow::Yes
            };
            let resolved = self.resolve_at(dirfd, &path, follow)?;
            if follow == Follow::No
                && std::fs::symlink_metadata(&resolved.host)
                    .map_err(|e| Errno::from_io(&e))?
                    .file_type()
                    .is_symlink()
            {
                return Err(Errno::ELOOP.into());
            }
            resolved.guest
        };
        // An open file run by its descriptor alone goes by its own name.
        let named = if path.is_empty() { &target_path } else { &path };
        let loaded = self.exec_in_place(&target_path, named, &args, &env)?;
        Ok(SyscallResult::Exec(loaded))
    }

    /// `wait4(pid, wstatus, options, rusage)`.
    pub(super) fn sys_wait4(
        &mut self,
        pid: u64,
        wstatus: u64,
        options: u64,
        rusage: u64,
    ) -> Result<SyscallResult, SysError> {
        if options & !WAIT4_VALID_OPTIONS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let target = match c_pid(pid) {
            -1 => WaitTarget::Any,
            0 => WaitTarget::Pgid(self.pgid()),
            raw @ 1.. => WaitTarget::Pid(raw.cast_unsigned()),
            raw => WaitTarget::Pgid(raw.unsigned_abs()),
        };
        let events = WaitEvents {
            exited: true,
            stopped: options & WUNTRACED != 0,
            continued: options & WCONTINUED != 0,
            traced: true,
        };
        self.wait_for_child(
            target,
            events,
            options & WNOHANG != 0,
            true,
            false,
            wstatus,
            rusage,
        )
    }

    /// `waitid(idtype, id, infop, options, rusage)`.
    pub(super) fn sys_waitid(
        &mut self,
        idtype: u64,
        id: u64,
        infop: u64,
        options: u64,
        rusage: u64,
    ) -> Result<SyscallResult, SysError> {
        if options & !WAITID_VALID_OPTIONS != 0 || options & WAITID_EVENTS == 0 {
            return Err(Errno::EINVAL.into());
        }
        let mut never_waits = false;
        let target = match idtype {
            P_ALL => WaitTarget::Any,
            P_PID => {
                let raw = c_pid(id);
                if raw <= 0 {
                    return Err(Errno::EINVAL.into());
                }
                WaitTarget::Pid(raw.cast_unsigned())
            }
            P_PGID => {
                let raw = c_pid(id);
                if raw <= 0 {
                    return Err(Errno::EINVAL.into());
                }
                WaitTarget::Pgid(raw.cast_unsigned())
            }
            P_PIDFD => {
                let file = Arc::clone(self.fds.get(fd_arg(id)?)?);
                never_waits = file.is_nonblocking();
                WaitTarget::Pid(super::pidfd::pid_of(&file)?)
            }
            _ => return Err(Errno::EINVAL.into()),
        };
        let stopped = options & WSTOPPED != 0;
        let events = WaitEvents {
            exited: options & WEXITED != 0,
            stopped,
            continued: options & WCONTINUED != 0,
            traced: stopped,
        };
        let nohang = options & WNOHANG != 0;
        if never_waits && !nohang {
            let pid = self.ids().pid;
            if self
                .kernel()
                .reap_child(pid, target, events, false)?
                .is_none()
            {
                return Err(Errno::EAGAIN.into());
            }
        }
        self.wait_for_child(
            target,
            events,
            nohang,
            options & WNOWAIT == 0,
            true,
            infop,
            rusage,
        )
    }

    /// Shared blocking/non-blocking wait loop for `wait4` (`is_waitid = false`)
    /// and `waitid` (`is_waitid = true`).
    #[allow(clippy::too_many_arguments)]
    fn wait_for_child(
        &mut self,
        target: WaitTarget,
        events: WaitEvents,
        nohang: bool,
        consume: bool,
        is_waitid: bool,
        out_addr: u64,
        rusage: u64,
    ) -> Result<SyscallResult, SysError> {
        let my_pid = self.ids().pid;
        if let Some(child) = self.kernel().reap_child(my_pid, target, events, consume)? {
            return report_wait(self, child, is_waitid, out_addr, rusage);
        }
        if nohang {
            if is_waitid && out_addr != 0 {
                self.mm.write_user(out_addr, &[0u8; SIGINFO_SIZE])?;
            }
            return Ok(SyscallResult::Return(0));
        }
        if self.has_deliverable_signal() {
            return Err(Errno::ERESTARTSYS.into());
        }
        let waiter = Arc::new(Waiter::new());
        self.kernel().add_wait_waiter(my_pid, Arc::clone(&waiter));
        // Re-check after registering so an exit between the first check and
        // `add_wait_waiter` cannot be missed.
        match self.kernel().reap_child(my_pid, target, events, consume) {
            Ok(Some(child)) => {
                self.kernel().remove_wait_waiter(my_pid, &waiter);
                return report_wait(self, child, is_waitid, out_addr, rusage);
            }
            Err(errno) => {
                self.kernel().remove_wait_waiter(my_pid, &waiter);
                return Err(errno.into());
            }
            Ok(None) => {}
        }
        self.block_on(&waiter);
        let registered = Arc::clone(&waiter);
        Ok(SyscallResult::Block(Block::for_retry(
            waiter,
            None,
            Box::new(move |p, end| {
                p.kernel().remove_wait_waiter(my_pid, &registered);
                if end == WaitEnd::Interrupted {
                    // A child may have changed state at the same time a signal arrived.
                    if let Ok(Some(child)) = p.kernel().reap_child(my_pid, target, events, consume)
                    {
                        return report_wait(p, child, is_waitid, out_addr, rusage);
                    }
                    return Err(Errno::ERESTARTSYS.into());
                }
                p.wait_for_child(target, events, false, consume, is_waitid, out_addr, rusage)
            }),
        )))
    }

    fn lookup_process_id(
        &self,
        pid: u64,
        own: u32,
        fetch: fn(&crate::kernel::Kernel, u32) -> Option<u32>,
    ) -> SysResult {
        let raw = c_pid(pid);
        if raw < 0 {
            return Err(Errno::ESRCH.into());
        }
        let target = if raw == 0 {
            self.ids().pid
        } else {
            raw.cast_unsigned()
        };
        if target == self.ids().pid {
            return Ok(own.into());
        }
        fetch(self.kernel(), target)
            .map(u64::from)
            .ok_or_else(|| Errno::ESRCH.into())
    }

    /// `getpgid(pid)`.
    pub(super) fn sys_getpgid(&self, pid: u64) -> SysResult {
        self.lookup_process_id(pid, self.pgid(), crate::kernel::Kernel::pgid)
    }

    /// `getsid(pid)`.
    pub(super) fn sys_getsid(&self, pid: u64) -> SysResult {
        self.lookup_process_id(pid, self.sid(), crate::kernel::Kernel::sid)
    }

    /// `setpgid(pid, pgid)`.
    pub(super) fn sys_setpgid(&self, pid: u64, pgid: u64) -> SysResult {
        let raw_pid = c_pid(pid);
        let raw_pgid = c_pid(pgid);
        if raw_pid < 0 || raw_pgid < 0 {
            return Err(Errno::EINVAL.into());
        }
        let caller = self.ids().pid;
        let target = if raw_pid == 0 {
            caller
        } else {
            raw_pid.cast_unsigned()
        };
        let new_pgid = if raw_pgid == 0 {
            target
        } else {
            raw_pgid.cast_unsigned()
        };
        self.kernel().setpgid(caller, target, new_pgid)?;
        Ok(0)
    }

    /// `setsid()`.
    pub(super) fn sys_setsid(&self) -> SysResult {
        Ok(self.kernel().setsid(self.ids().pid)?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{PF_R, PF_X, PT_LOAD};
    use crate::fs::testing::TempDir;
    use crate::kernel::{CLD_EXITED, CLD_KILLED, ExitStatus, Kernel};
    use crate::layout::PAGE_SIZE;
    use crate::syscall::signal::{SA_NOCLDWAIT, SIG_DFL, SIG_IGN, SigAction};
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_of, ret};
    use crate::syscall::{SignalOutcome, SyscallResult};
    use crate::vma::VmaKind;

    /// Builds a minimal static aarch64 ELF executable (`ET_EXEC`) with one RX
    /// `PT_LOAD` segment at `0x40_0000`.
    fn minimal_elf(entry: u64) -> Vec<u8> {
        let mut img = vec![0u8; 0x2000];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // 64-bit
        img[5] = 1; // little-endian
        img[6] = 1; // EV_CURRENT
        img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        img[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        img[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        img[24..32].copy_from_slice(&entry.to_le_bytes()); // e_entry
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let ph = 64;
        img[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        img[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
        img[ph + 16..ph + 24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_vaddr
        img[ph + 24..ph + 32].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_paddr
        img[ph + 32..ph + 40].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
        img[ph + 40..ph + 48].copy_from_slice(&64u64.to_le_bytes()); // p_memsz
        img[ph + 48..ph + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes()); // p_align
        img
    }

    fn write_cstr(p: &mut Process, addr: u64, bytes: &[u8]) {
        let mut with_nul = bytes.to_vec();
        with_nul.push(0);
        p.mm.write_user(addr, &with_nul).unwrap();
    }

    fn install_action(p: &mut Process, scratch: u64, sig: u64, handler: u64, flags: u64) {
        let act = SigAction {
            handler,
            flags,
            restorer: 0,
            mask: 0,
        };
        p.mm.write_user(scratch, &act.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [sig, scratch, 0, 8, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn fork_copies_memory_cow_and_inherits_state() {
        let dir = TempDir::new();
        let kernel = Kernel::new();
        let (mut parent, scratch) = process_of(&kernel, IDS, dir.path());
        parent.mm.set_asid(kernel.alloc_asid().unwrap().0);
        parent.mm.write_user(scratch, b"before").unwrap();
        install_action(&mut parent, scratch + 0x80, 10, 0x40_1000, 0);

        // Invalid exit signal (>64) fails with EINVAL.
        assert_eq!(
            parent.syscall(nr::CLONE, [65, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );

        let ptid = scratch + 0x100;
        let ctid = scratch + 0x108;
        let flags = 17 | 0x0008_0000 | 0x0010_0000 | 0x0020_0000 | 0x0100_0000;
        let info = match parent.syscall(nr::CLONE, [flags, scratch + 0x800, ptid, 0x7000, ctid, 0])
        {
            Ok(SyscallResult::Fork(info)) => info,
            other => panic!("expected Fork, got {other:?}"),
        };
        assert_eq!(info.stack, Some(scratch + 0x800));
        assert_eq!(info.tls, Some(0x7000));

        let mut child = parent.take_forked_child().expect("forked child");
        assert!(parent.take_forked_child().is_none());
        assert_eq!(child.ids().pid, info.pid);
        assert_eq!(child.ids().ppid, IDS.pid);
        assert_ne!(child.mm.asid(), 0);
        assert_ne!(child.mm.asid(), parent.mm.asid());

        // Parent and child TID pointers were written.
        let mut word = [0u8; 4];
        parent.mm.read_user(ptid, &mut word).unwrap();
        assert_eq!(u32::from_le_bytes(word), info.pid);
        child.mm.read_user(ctid, &mut word).unwrap();
        assert_eq!(u32::from_le_bytes(word), info.pid);

        // CoW isolation: writing in child does not mutate parent.
        child.mm.write_user(scratch, b"child!").unwrap();
        let mut parent_buf = [0u8; 6];
        parent.mm.read_user(scratch, &mut parent_buf).unwrap();
        assert_eq!(&parent_buf, b"before");
        let mut child_buf = [0u8; 6];
        child.mm.read_user(scratch, &mut child_buf).unwrap();
        assert_eq!(&child_buf, b"child!");

        // Inherited signal action.
        assert_eq!(
            child
                .signals
                .action(Signal::from_number(10).unwrap())
                .handler,
            0x40_1000
        );

        // Fork with exit signal 0 succeeds and clears exit_signal.
        let no_sig = match parent.syscall(nr::CLONE, [0, 0, 0, 0, 0, 0]) {
            Ok(SyscallResult::Fork(info)) => info,
            other => panic!("expected Fork, got {other:?}"),
        };
        let child2 = parent.take_forked_child().unwrap();
        assert_eq!(child2.ids().pid, no_sig.pid);
        assert_eq!(child2.exit_signal(), None);

        // Plain fork (only SIGCHLD, no optional flags) ignores non-zero ptid/tls/ctid args.
        let untouched_ptid = scratch + 0x180;
        let untouched_ctid = scratch + 0x188;
        parent
            .mm
            .write_user(untouched_ptid, &0xdead_beefu32.to_le_bytes())
            .unwrap();
        parent
            .mm
            .write_user(untouched_ctid, &0xfeed_faceu32.to_le_bytes())
            .unwrap();
        let plain = match parent.syscall(
            nr::CLONE,
            [17, 0, untouched_ptid, 0x9999, untouched_ctid, 0],
        ) {
            Ok(SyscallResult::Fork(info)) => info,
            other => panic!("expected plain Fork, got {other:?}"),
        };
        assert_eq!(plain.stack, None);
        assert_eq!(plain.tls, None);
        let mut plain_child = parent.take_forked_child().unwrap();
        parent.mm.read_user(untouched_ptid, &mut word).unwrap();
        assert_eq!(
            u32::from_le_bytes(word),
            0xdead_beef,
            "ptid not written without CLONE_PARENT_SETTID"
        );
        plain_child.mm.read_user(untouched_ctid, &mut word).unwrap();
        assert_eq!(
            u32::from_le_bytes(word),
            0xfeed_face,
            "ctid not written without CLONE_CHILD_SETTID"
        );
        assert_eq!(
            plain_child.thread().clear_child_tid,
            0,
            "clear_child_tid unset"
        );
        assert_eq!(
            child.thread().clear_child_tid,
            ctid,
            "clear_child_tid set with CLONE_CHILD_CLEARTID"
        );

        // Inherited SIG_IGN on SIGCHLD carries auto_reap into forked child.
        install_action(&mut parent, scratch + 0x80, 17, SIG_IGN, 0);
        let _ = parent.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
        let ign_child = parent.take_forked_child().unwrap();
        assert!(ign_child.auto_reap());
        let ign_pid = ign_child.ids().pid;
        let _ign_arc = kernel.add(ign_child).unwrap();
        let g_pid = kernel.alloc_id();
        let (grand, _) = process_of(
            &kernel,
            crate::process::Identity {
                pid: g_pid,
                ppid: ign_pid,
                ..IDS
            },
            dir.path(),
        );
        let _grand_arc = kernel.add(grand).unwrap();
        let _ = kernel.record_exit(g_pid, ExitStatus::Exited(0));
        assert_eq!(
            kernel.reap_child(ign_pid, WaitTarget::Any, WaitEvents::EXITED, true),
            Err(Errno::ECHILD),
            "auto_reap inherited on kernel.add"
        );

        // Process::drop frees its ASID and worker TIDs; abandon_thread and worker exit free TIDs.
        let worker_tid = parent.add_thread(0);
        parent.abandon_thread(worker_tid);
        assert_eq!(parent.thread_count(), 1);
        kernel.set_next_id_for_test(worker_tid);
        assert_eq!(parent.add_thread(0), worker_tid, "abandoned TID freed");
        parent.switch_to(worker_tid);
        assert_eq!(
            parent.syscall(nr::EXIT, [0; 6]),
            Ok(SyscallResult::ThreadExit)
        );
        parent.switch_to(IDS.pid);
        kernel.set_next_id_for_test(worker_tid);
        assert_eq!(parent.add_thread(0), worker_tid, "exited worker TID freed");
        let extra_asid = child2.mm.asid();
        drop(child2);
        drop(plain_child);
        let mut saw_recycled = false;
        while let Some((asid, reused)) = kernel.alloc_asid() {
            if reused {
                assert!(asid == extra_asid || asid != 0);
                saw_recycled = true;
                break;
            }
        }
        assert!(saw_recycled);
    }

    #[test]
    fn wait4_waitid_sigchld_and_auto_reap() {
        let dir = TempDir::new();
        let kernel = Kernel::new();
        let (parent_raw, scratch) = process_of(&kernel, IDS, dir.path());
        let parent = kernel.add(parent_raw).unwrap();

        // No children -> ECHILD.
        {
            let mut p = parent.lock().unwrap();
            assert_eq!(
                p.syscall(nr::WAIT4, [u64::MAX, 0, 0, 0, 0, 0]),
                err(Errno::ECHILD)
            );
            assert_eq!(
                p.syscall(nr::WAIT4, [u64::MAX, 0, 0x100, 0, 0, 0]),
                err(Errno::EINVAL)
            );
            assert_eq!(
                p.syscall(nr::WAITID, [P_ALL, 0, 0, 0, 0, 0]),
                err(Errno::EINVAL),
                "missing event flag"
            );
            assert_eq!(
                p.syscall(nr::WAITID, [99, 0, 0, WEXITED, 0, 0]),
                err(Errno::EINVAL)
            );
            assert_eq!(
                p.syscall(nr::WAITID, [P_PID, 0, 0, WEXITED, 0, 0]),
                err(Errno::EINVAL)
            );
            assert_eq!(
                p.syscall(nr::WAITID, [P_PGID, 0, 0, WEXITED, 0, 0]),
                err(Errno::EINVAL)
            );
        }

        // Fork a child and register it.
        let child_pid = {
            let mut p = parent.lock().unwrap();
            let info = match p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]) {
                Ok(SyscallResult::Fork(info)) => info,
                other => panic!("{other:?}"),
            };
            let child = p.take_forked_child().unwrap();
            let _child_arc = kernel.add(child).unwrap();
            // WNOHANG while alive returns 0 and zeroes infop for waitid,
            // leaves wait4's wstatus untouched, and works when infop is null.
            let infop = scratch + 0x200;
            p.mm.write_user(infop, &[0xaa; SIGINFO_SIZE]).unwrap();
            assert_eq!(
                p.syscall(
                    nr::WAITID,
                    [P_PID, info.pid.into(), infop, WEXITED | WNOHANG, 0, 0]
                ),
                ret(0)
            );
            let mut raw = [0u8; SIGINFO_SIZE];
            p.mm.read_user(infop, &mut raw).unwrap();
            assert_eq!(raw, [0u8; SIGINFO_SIZE]);
            assert_eq!(
                p.syscall(
                    nr::WAITID,
                    [P_PID, info.pid.into(), 0, WEXITED | WNOHANG, 0, 0]
                ),
                ret(0)
            );
            assert_eq!(
                p.syscall(
                    nr::WAITID,
                    [P_ALL, 0, 0, WSTOPPED | WCONTINUED | WNOHANG, 0, 0]
                ),
                ret(0)
            );
            let wstatus_addr = scratch + 0x100;
            p.mm.write_user(wstatus_addr, &0x1234_5678u32.to_le_bytes())
                .unwrap();
            assert_eq!(
                p.syscall(
                    nr::WAIT4,
                    [
                        info.pid.into(),
                        wstatus_addr,
                        WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE,
                        0,
                        0,
                        0,
                    ]
                ),
                ret(0)
            );
            let mut untouched = [0u8; 4];
            p.mm.read_user(wstatus_addr, &mut untouched).unwrap();
            assert_eq!(u32::from_le_bytes(untouched), 0x1234_5678);

            // Blocking waitid (without WNOHANG) on a live child blocks instead of returning 0.
            let waitid_block =
                match p.syscall(nr::WAITID, [P_PID, info.pid.into(), 0, WEXITED, 0, 0]) {
                    Ok(SyscallResult::Block(b)) => b,
                    other => panic!("expected blocking waitid, got {other:?}"),
                };
            assert_eq!(
                p.finish_block(&waitid_block, WaitEnd::Interrupted),
                SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
            );

            // Blocking wait4 interrupted by a signal returns ERESTARTSYS.
            let interrupted = match p.syscall(nr::WAIT4, [info.pid.into(), 0, 0, 0, 0, 0]) {
                Ok(SyscallResult::Block(b)) => b,
                other => panic!("{other:?}"),
            };
            assert_eq!(
                p.finish_block(&interrupted, WaitEnd::Interrupted),
                SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
            );

            // Blocking wait4 returns Block.
            let block = match p.syscall(
                nr::WAIT4,
                [info.pid.into(), wstatus_addr, 0, scratch + 0x300, 0, 0],
            ) {
                Ok(SyscallResult::Block(block)) => block,
                other => panic!("expected Block, got {other:?}"),
            };
            // Child exits with status 37; wakes waiter and produces SIGCHLD notice.
            let notice = kernel
                .record_exit(info.pid, ExitStatus::Exited(37))
                .expect("SIGCHLD notice");
            assert_eq!(notice.parent_pid, IDS.pid);
            assert_eq!(notice.signal, Signal::SIGCHLD);
            // Default SIGCHLD action is Ignore -> Delivered.
            assert_eq!(notice.deliver(&mut p), SignalOutcome::Delivered);

            // Waiter was woken; waitid with WNOWAIT peeks without consuming.
            assert_eq!(
                block.waiter().wait(Some(std::time::Instant::now())),
                WaitEnd::Woken
            );
            assert_eq!(
                p.syscall(nr::WAITID, [P_ALL, 0, infop, WEXITED | WNOWAIT, 0, 0]),
                ret(0)
            );
            p.mm.read_user(infop, &mut raw).unwrap();
            assert_eq!(i32::from_le_bytes(raw[0..4].try_into().unwrap()), 17);
            assert_eq!(
                i32::from_le_bytes(raw[8..12].try_into().unwrap()),
                CLD_EXITED
            );
            assert_eq!(
                u32::from_le_bytes(raw[16..20].try_into().unwrap()),
                info.pid
            );
            assert_eq!(i32::from_le_bytes(raw[24..28].try_into().unwrap()), 37);

            // Finishing the blocked wait4 reaps the zombie and writes wstatus + zero rusage.
            p.mm.write_user(scratch + 0x300, &[0x55; RUSAGE_SIZE])
                .unwrap();
            assert_eq!(
                p.finish_block(&block, WaitEnd::Woken),
                SyscallResult::Return(info.pid.into())
            );
            let mut wstatus = [0u8; 4];
            p.mm.read_user(scratch + 0x100, &mut wstatus).unwrap();
            assert_eq!(i32::from_le_bytes(wstatus), 37 << 8);
            let mut rusage = [0u8; RUSAGE_SIZE];
            p.mm.read_user(scratch + 0x300, &mut rusage).unwrap();
            assert_eq!(rusage, [0u8; RUSAGE_SIZE]);
            assert_eq!(
                p.syscall(nr::WAIT4, [u64::MAX, 0, 0, 0, 0, 0]),
                err(Errno::ECHILD)
            );
            info.pid
        };
        assert!(child_pid > 0);

        // Setting SA_NOCLDWAIT auto-reaps subsequent exited children.
        {
            let mut p = parent.lock().unwrap();
            install_action(&mut p, scratch, 17, SIG_DFL, SA_NOCLDWAIT);
            let info = match p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]) {
                Ok(SyscallResult::Fork(info)) => info,
                other => panic!("{other:?}"),
            };
            let child = p.take_forked_child().unwrap();
            let _child_arc = kernel.add(child).unwrap();
            let notice = kernel
                .record_exit(info.pid, ExitStatus::Signaled(Signal::SIGKILL))
                .expect("SIGCHLD notice");
            let mut raw = [0u8; SIGINFO_SIZE];
            raw.copy_from_slice(notice.info.bytes());
            assert_eq!(
                i32::from_le_bytes(raw[8..12].try_into().unwrap()),
                CLD_KILLED
            );
            assert_eq!(i32::from_le_bytes(raw[24..28].try_into().unwrap()), 9);
            assert_eq!(
                p.syscall(nr::WAIT4, [u64::MAX, 0, 0, 0, 0, 0]),
                err(Errno::ECHILD),
                "auto-reaped child leaves no zombie"
            );
        }
    }

    #[test]
    fn memory_is_peeked_across_pages_up_to_what_was_never_written() {
        let (mut p, scratch) = crate::syscall::testing::process();
        p.mm.write_user(scratch + 4090, b"0123456789").unwrap();
        assert_eq!(p.mm.peek(scratch + 4090, 10), b"0123456789");
        let rest = p.mm.peek(scratch + 4090, 3 * 4096);
        assert_eq!(rest.len(), 6 + 4096, "the third page was never written");
        assert_eq!(rest[..10], *b"0123456789");
    }

    /// Names `p` as programs do, over the arguments, which are at `args`.
    fn names_written_over_the_arguments(p: &mut Process, args: (u64, u64)) {
        let (start, end) = args;
        let size = usize::try_from(end - start).unwrap();
        // As Android's Zygote does: zeroes, then the name.
        let mut child = p.fork_process(None, 0).unwrap();
        let mut name = b"com.app".to_vec();
        name.resize(size, 0);
        child.mm.write_user(start, &name).unwrap();
        assert_eq!(child.cmdline(), name);
        assert_eq!(p.cmdline(), b"/prog\0-v\0/script\0arg1\0", "its own");

        // A name longer than the arguments, up to its end.
        let mut long = vec![b'n'; size + 3];
        long.push(0);
        child.mm.write_user(start, &long).unwrap();
        assert_eq!(child.cmdline(), long);

        // Memory that is gone shows nothing.
        let page = start & !4095;
        let unmap = [page, 4096, 0, 0, 0, 0];
        assert_eq!(child.syscall(nr::MUNMAP, unmap), ret(0));
        assert_eq!(child.cmdline(), b"");
    }

    #[test]
    fn execve_and_execveat_replace_image_and_preserve_on_error() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("prog"), minimal_elf(0x40_0000)).unwrap();
        std::fs::write(dir.path().join("bad"), b"not an elf").unwrap();
        std::fs::write(dir.path().join("script"), b"#!\t/prog\t-v\t\r\n").unwrap();
        std::fs::write(dir.path().join("loop"), b"#!/loop\n").unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        std::os::unix::fs::symlink("prog", dir.path().join("link")).unwrap();

        let kernel = Kernel::new();
        let (mut p, scratch) = process_of(&kernel, IDS, dir.path());
        p.mm.set_asid(kernel.alloc_asid().unwrap().0);
        p.mm.map_reserved(0x2000_0000, PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        p.mm.write_user(scratch, b"original").unwrap();

        // Open one regular fd and one O_CLOEXEC fd.
        write_cstr(&mut p, scratch + 0x100, b"/prog");
        let kept_fd = match p.syscall(
            nr::OPENAT,
            [(-100i64).cast_unsigned(), scratch + 0x100, 0, 0, 0, 0],
        ) {
            Ok(SyscallResult::Return(fd)) => usize::try_from(fd).unwrap(),
            other => panic!("{other:?}"),
        };
        let cloexec_fd = match p.syscall(
            nr::OPENAT,
            [
                (-100i64).cast_unsigned(),
                scratch + 0x100,
                0o200_0000,
                0,
                0,
                0,
            ],
        ) {
            Ok(SyscallResult::Return(fd)) => usize::try_from(fd).unwrap(),
            other => panic!("{other:?}"),
        };

        // Install one caught handler (must reset to SIG_DFL) and one SIG_IGN (must stay).
        install_action(&mut p, scratch + 0x200, 10, 0x40_1000, 0);
        install_action(&mut p, scratch + 0x200, 12, SIG_IGN, 0);

        // Failing execve (ENOENT, ENOEXEC, EACCES on dir, ELOOP on #! loop) leaves caller intact.
        for (path, expected) in [
            (&b"/missing"[..], Errno::ENOENT),
            (&b"/bad"[..], Errno::ENOEXEC),
            (&b"/subdir"[..], Errno::EACCES),
            (&b"/loop"[..], Errno::ELOOP),
        ] {
            write_cstr(&mut p, scratch + 0x300, path);
            assert_eq!(
                p.syscall(nr::EXECVE, [scratch + 0x300, 0, 0, 0, 0, 0]),
                err(expected),
                "{}",
                String::from_utf8_lossy(path)
            );
        }
        // execveat rejects bad flags and AT_SYMLINK_NOFOLLOW on a symlink.
        write_cstr(&mut p, scratch + 0x300, b"/link");
        assert_eq!(
            p.syscall(
                nr::EXECVEAT,
                [(-100i64).cast_unsigned(), scratch + 0x300, 0, 0, 0x4000, 0]
            ),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(
                nr::EXECVEAT,
                [
                    (-100i64).cast_unsigned(),
                    scratch + 0x300,
                    0,
                    0,
                    AT_SYMLINK_NOFOLLOW,
                    0
                ]
            ),
            err(Errno::ELOOP)
        );
        let mut check = [0u8; 8];
        p.mm.read_user(scratch, &mut check).unwrap();
        assert_eq!(
            &check, b"original",
            "failed execve left address space intact"
        );

        // Exact PATH_MAX-length string before NUL (unaligned so NUL falls inside
        // the second page's chunk) fails with ENAMETOOLONG / E2BIG directly in read_cstr.
        let long_path = vec![b'a'; 4096];
        let long_addr = scratch + 0x1001;
        p.mm.write_user(long_addr, &long_path).unwrap();
        p.mm.write_user(long_addr + 4096, &[0]).unwrap();
        assert_eq!(
            p.read_cstr(long_addr, 4096, Errno::E2BIG),
            Err(Errno::E2BIG)
        );
        assert_eq!(
            p.syscall(nr::EXECVE, [long_addr, 0, 0, 0, 0, 0]),
            err(Errno::ENAMETOOLONG)
        );
        // Empty path without AT_EMPTY_PATH fails with ENOENT even on a valid file fd.
        p.mm.write_user(scratch + 0x380, &[0]).unwrap();
        assert_eq!(
            p.syscall(nr::EXECVEAT, [kept_fd as u64, scratch + 0x380, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );

        // Add an extra thread to verify execve collapses threads to main thread
        // and frees the worker TID.
        let worker = p.add_thread(0);
        assert_eq!(p.thread_count(), 2);
        assert_eq!(p.exec_gen(), 0);
        // Trace the non-leader and exec from it: its trace record must move to
        // the surviving leader PID, and `exec_gen` must advance.
        let tracer_pid = 999;
        kernel.trace(worker, tracer_pid);
        p.switch_to(worker);
        p.thread_mut().tracee = Some(Box::new(crate::syscall::Tracee::new(tracer_pid, 0)));

        // Successful execve through a #! script.
        write_cstr(&mut p, scratch + 0x400, b"/script");
        write_cstr(&mut p, scratch + 0x420, b"arg1");
        let argv = scratch + 0x500;
        p.mm.write_user(argv, &(scratch + 0x400).to_le_bytes())
            .unwrap();
        p.mm.write_user(argv + 8, &(scratch + 0x420).to_le_bytes())
            .unwrap();
        p.mm.write_user(argv + 16, &0u64.to_le_bytes()).unwrap();
        let loaded = match p.syscall(nr::EXECVE, [scratch + 0x400, argv, 0, 0, 0, 0]) {
            Ok(SyscallResult::Exec(loaded)) => loaded,
            other => panic!("expected Exec, got {other:?}"),
        };
        assert_eq!(p.exec_gen(), 1);
        assert_eq!(kernel.traced_by(tracer_pid), vec![IDS.pid]);
        assert!(p.thread().tracee.is_some());
        // If an untraced non-leader later execs, the leader's trace record is cleared.
        let untraced = p.add_thread(0);
        p.switch_to(untraced);
        assert_eq!(loaded.entry, 0x40_0000);
        assert_eq!(p.exe(), b"/prog");
        assert_eq!(&p.leader().name[..7], b"script\0", "not its interpreter");
        assert_eq!(p.cmdline(), b"/prog\0-v\0/script\0arg1\0");
        names_written_over_the_arguments(&mut p, loaded.args);
        assert_eq!(p.thread_count(), 2);
        assert_eq!(p.current_tid(), untraced);
        kernel.set_next_id_for_test(worker);
        assert_eq!(kernel.alloc_id(), worker, "execve freed worker TID");
        kernel.release_id(worker);
        assert!(p.fds.get(kept_fd).is_ok());
        assert_eq!(p.fds.get(cloexec_fd).unwrap_err(), Errno::EBADF);
        assert_eq!(
            p.signals.action(Signal::from_number(10).unwrap()).handler,
            SIG_DFL
        );
        assert_eq!(
            p.signals.action(Signal::from_number(12).unwrap()).handler,
            SIG_IGN
        );
        assert!(p.mm.vmas().any(|v| v.kind == VmaKind::Reserved));
        assert!(p.take_retired_mm().is_some());

        // execveat with AT_EMPTY_PATH executes an open file descriptor, with
        // AT_EMPTY_PATH + non-empty path ignores AT_EMPTY_PATH, with flags=0
        // follows symlink `/link`, and with AT_SYMLINK_NOFOLLOW runs regular `/prog`.
        let sp_scratch = loaded.stack_pointer - 0x200;
        p.mm.write_user(sp_scratch, &[0]).unwrap();
        let loaded2 = match p.syscall(
            nr::EXECVEAT,
            [kept_fd as u64, sp_scratch, 0, 0, AT_EMPTY_PATH, 0],
        ) {
            Ok(SyscallResult::Exec(loaded)) => loaded,
            other => panic!("expected Exec via AT_EMPTY_PATH, got {other:?}"),
        };
        assert_eq!(p.exec_gen(), 2);
        assert_eq!(p.thread_count(), 1);
        assert_eq!(p.current_tid(), IDS.pid);
        assert!(kernel.traced_by(tracer_pid).is_empty());
        assert_eq!(&p.leader().name[..5], b"prog\0");
        assert_eq!(loaded2.entry, 0x40_0000);

        let sp2 = loaded2.stack_pointer - 0x200;
        write_cstr(&mut p, sp2, b"/link");
        let loaded3 = match p.syscall(nr::EXECVEAT, [(-100i64).cast_unsigned(), sp2, 0, 0, 0, 0]) {
            Ok(SyscallResult::Exec(loaded)) => loaded,
            other => panic!("expected Exec following symlink, got {other:?}"),
        };
        assert_eq!(p.exe(), b"/prog");
        assert_eq!(&p.leader().name[..5], b"link\0", "not its target");
        let sp3 = loaded3.stack_pointer - 0x200;
        write_cstr(&mut p, sp3, b"/prog");
        let loaded4 = match p.syscall(
            nr::EXECVEAT,
            [(-100i64).cast_unsigned(), sp3, 0, 0, AT_SYMLINK_NOFOLLOW, 0],
        ) {
            Ok(SyscallResult::Exec(loaded)) => loaded,
            other => panic!("expected Exec regular file with NOFOLLOW, got {other:?}"),
        };
        let sp4 = loaded4.stack_pointer - 0x200;
        write_cstr(&mut p, sp4, b"/prog");
        assert!(matches!(
            p.syscall(
                nr::EXECVEAT,
                [(-100i64).cast_unsigned(), sp4, 0, 0, AT_EMPTY_PATH, 0]
            ),
            Ok(SyscallResult::Exec(_))
        ));
    }

    #[test]
    fn process_groups_sessions_and_cross_process_kill() {
        let dir = TempDir::new();
        let kernel = Kernel::new();
        let (parent_raw, _) = process_of(&kernel, IDS, dir.path());
        let parent = kernel.add(parent_raw).unwrap();

        let child = {
            let mut p = parent.lock().unwrap();
            assert_eq!(p.syscall(nr::GETPGID, [0; 6]), ret(IDS.pid.into()));
            assert_eq!(p.syscall(nr::GETSID, [0; 6]), ret(IDS.pid.into()));
            assert_eq!(
                p.syscall(nr::SETSID, [0; 6]),
                err(Errno::EPERM),
                "already a group leader"
            );
            assert_eq!(
                p.syscall(nr::SETPGID, [u64::MAX, 0, 0, 0, 0, 0]),
                err(Errno::EINVAL)
            );
            let _ = p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
            kernel.add(p.take_forked_child().unwrap()).unwrap()
        };

        let child_pid = child.lock().unwrap().ids().pid;
        {
            let mut p = parent.lock().unwrap();
            assert_eq!(
                p.syscall(nr::GETPGID, [u64::MAX, 0, 0, 0, 0, 0]),
                err(Errno::ESRCH)
            );
            assert_eq!(
                p.syscall(nr::GETSID, [u64::MAX, 0, 0, 0, 0, 0]),
                err(Errno::ESRCH)
            );
            assert_eq!(
                p.syscall(nr::GETPGID, [999_999, 0, 0, 0, 0, 0]),
                err(Errno::ESRCH)
            );
            assert_eq!(
                p.syscall(nr::GETSID, [999_999, 0, 0, 0, 0, 0]),
                err(Errno::ESRCH)
            );
            assert_eq!(
                p.syscall(nr::GETPGID, [child_pid.into(), 0, 0, 0, 0, 0]),
                ret(IDS.pid.into())
            );
            assert_eq!(
                p.syscall(nr::GETSID, [child_pid.into(), 0, 0, 0, 0, 0]),
                ret(IDS.pid.into())
            );
        }
        {
            let mut c = child.lock().unwrap();
            assert_eq!(c.syscall(nr::GETPGID, [0; 6]), ret(IDS.pid.into()));
            // Move child to its own process group.
            assert_eq!(c.syscall(nr::SETPGID, [0, 0, 0, 0, 0, 0]), ret(0));
            assert_eq!(c.syscall(nr::GETPGID, [0; 6]), ret(child_pid.into()));
            // Move back to parent's pgid so setsid can succeed.
            assert_eq!(
                c.syscall(nr::SETPGID, [0, IDS.pid.into(), 0, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(c.syscall(nr::SETSID, [0; 6]), ret(child_pid.into()));
            assert_eq!(c.syscall(nr::GETSID, [0; 6]), ret(child_pid.into()));
            assert_eq!(c.syscall(nr::GETPGID, [0; 6]), ret(child_pid.into()));
        }

        // Cross-process kill from parent to child, including SIG_IGN delivery and -pgid / -1.
        let ext = {
            let mut p = parent.lock().unwrap();
            assert_eq!(
                p.syscall(nr::KILL, [child_pid.into(), 0, 0, 0, 0, 0]),
                ret(0)
            );
            let neg_child = u64::from((-i32::try_from(child_pid).unwrap()).cast_unsigned());
            let pg_kill = match p.syscall(nr::KILL, [neg_child, 15, 0, 0, 0, 0]) {
                Ok(SyscallResult::Signal(ext)) => ext,
                other => panic!("expected Signal for -pgid, got {other:?}"),
            };
            assert_eq!(pg_kill.targets, vec![child_pid]);
            assert_eq!(pg_kill.self_outcome, SignalOutcome::Delivered);

            let all_kill = match p.syscall(nr::KILL, [u64::from(u32::MAX), 15, 0, 0, 0, 0]) {
                Ok(SyscallResult::Signal(ext)) => ext,
                other => panic!("expected Signal for -1, got {other:?}"),
            };
            assert_eq!(all_kill.targets, vec![child_pid]);
            assert_eq!(
                all_kill.self_outcome,
                SignalOutcome::Killed(Signal::from_number(15).unwrap())
            );

            match p.syscall(nr::KILL, [child_pid.into(), 15, 0, 0, 0, 0]) {
                Ok(SyscallResult::Signal(ext)) => ext,
                other => panic!("expected Signal, got {other:?}"),
            }
        };
        assert_eq!(ext.targets, vec![child_pid]);
        assert_eq!(ext.self_outcome, SignalOutcome::Delivered);
        {
            let mut c = child.lock().unwrap();
            let scratch = c.mm.vmas().next().unwrap().start;
            install_action(&mut c, scratch, 15, SIG_IGN, 0);
            assert_eq!(ext.deliver(&mut c), SignalOutcome::Delivered);
            assert!(
                !c.has_deliverable_signal(),
                "SIG_IGN must not queue a signal for handler delivery"
            );
            install_action(&mut c, scratch, 15, SIG_DFL, 0);
            assert_eq!(
                ext.deliver(&mut c),
                SignalOutcome::Killed(Signal::from_number(15).unwrap())
            );
        }

        // PID 1 is excluded by kill(-1, sig).
        {
            let pid1_kernel = Kernel::new();
            let (mut pid1, _) = process_of(
                &pid1_kernel,
                crate::process::Identity {
                    pid: 1,
                    ppid: 0,
                    ..IDS
                },
                dir.path(),
            );
            assert_eq!(
                pid1.syscall(nr::KILL, [u64::from(u32::MAX), 15, 0, 0, 0, 0]),
                err(Errno::ESRCH)
            );
        }

        // Kill process group (0) when both parent and a second child share pgid.
        let child2 = {
            let mut p = parent.lock().unwrap();
            let _ = p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
            kernel.add(p.take_forked_child().unwrap()).unwrap()
        };
        let child2_pid = child2.lock().unwrap().ids().pid;
        let grp_ext = {
            let mut p = parent.lock().unwrap();
            match p.syscall(nr::KILL, [0, 15, 0, 0, 0, 0]) {
                Ok(SyscallResult::Signal(ext)) => ext,
                other => panic!("expected Signal, got {other:?}"),
            }
        };
        assert_eq!(grp_ext.targets, vec![child2_pid]);
        assert_eq!(
            grp_ext.self_outcome,
            SignalOutcome::Killed(Signal::from_number(15).unwrap())
        );

        // Wait by PGID (wait4 and waitid P_PGID) and wait4(-1) across different PGIDs.
        let _ = kernel.record_exit(child2_pid, ExitStatus::Exited(3));
        {
            let mut p = parent.lock().unwrap();
            assert_eq!(
                p.syscall(nr::WAITID, [P_PGID, IDS.pid.into(), 0, WEXITED, 0, 0]),
                ret(0)
            );
            assert_eq!(
                p.syscall(nr::WAIT4, [0, 0, 0, 0, 0, 0]),
                err(Errno::ECHILD),
                "child2 consumed by waitid(P_PGID) and child1 is in another PGID"
            );
            // Child 1 is in its own PGID -> wait4(-child_pid) matches it, and wait4(-1) reaps it.
            let neg_child = (-i32::try_from(child_pid).unwrap()).cast_unsigned();
            assert_eq!(
                p.syscall(nr::WAIT4, [u64::from(neg_child), 0, WNOHANG, 0, 0, 0]),
                ret(0)
            );
            let _ = kernel.record_exit(child_pid, ExitStatus::Exited(9));
            assert_eq!(
                p.syscall(nr::WAIT4, [u64::from(u32::MAX), 0, 0, 0, 0, 0]),
                ret(child_pid.into()),
                "wait4(-1) reaps child in another PGID"
            );
        }
    }

    #[test]
    fn job_control_stop_continue_wait_and_signal_rules() {
        use crate::kernel::{CLD_CONTINUED, CLD_STOPPED};
        use crate::sigframe::UserRegs;
        use crate::syscall::Delivery;
        use crate::syscall::signal::{SA_NOCLDSTOP, SIG_DFL, SIG_IGN};

        const SIG_BLOCK: u64 = 0;
        const SIG_SETMASK: u64 = 2;

        let read_waitid = |p: &mut Process, pid: u32, info_addr: u64, opts: u64| -> (i32, i32) {
            assert_eq!(
                p.syscall(nr::WAITID, [P_PID, pid.into(), info_addr, opts, 0, 0]),
                ret(0)
            );
            let mut info = [0u8; SIGINFO_SIZE];
            p.mm.read_user(info_addr, &mut info).unwrap();
            (
                i32::from_le_bytes(info[8..12].try_into().unwrap()),
                i32::from_le_bytes(info[24..28].try_into().unwrap()),
            )
        };
        let wait4_status = |p: &mut Process, pid: u32, st_addr: u64, opts: u64| -> i32 {
            assert_eq!(
                p.syscall(nr::WAIT4, [pid.into(), st_addr, opts, 0, 0, 0]),
                ret(pid.into())
            );
            let mut raw = [0u8; 4];
            p.mm.read_user(st_addr, &mut raw).unwrap();
            i32::from_le_bytes(raw)
        };
        let set_sigmask = |p: &mut Process, addr: u64, how: u64, mask: u64| {
            p.mm.write_user(addr, &mask.to_le_bytes()).unwrap();
            assert_eq!(
                p.syscall(nr::RT_SIGPROCMASK, [how, addr, 0, 8, 0, 0]),
                ret(0)
            );
        };

        let dir = TempDir::new();
        let kernel = Kernel::new();
        let (parent, scratch) = process_of(&kernel, IDS, dir.path());
        let parent_arc = kernel.add(parent).unwrap();
        let child_arc = {
            let mut p = parent_arc.lock().unwrap();
            let _ = p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
            kernel.add(p.take_forked_child().unwrap()).unwrap()
        };
        let child_pid = child_arc.lock().unwrap().ids().pid;
        let st_addr = scratch + 0x100;
        let info_addr = scratch + 0x200;

        // Continuing a non-stopped child produces no event or notice.
        assert!(kernel.record_continue(child_pid).is_none());

        // Stopping a child wakes wait waiters and returns a CLD_STOPPED notice.
        let waiter = Arc::new(Waiter::new());
        kernel.add_wait_waiter(IDS.pid, Arc::clone(&waiter));
        let stop_notice = kernel
            .record_stop(child_pid, Signal::SIGSTOP)
            .expect("stop notice");
        assert_eq!(stop_notice.parent_pid, IDS.pid);
        assert_eq!(stop_notice.signal, Signal::SIGCHLD);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        kernel.remove_wait_waiter(IDS.pid, &waiter);
        // Stopping an already-stopped child is a no-op.
        assert!(kernel.record_stop(child_pid, Signal::SIGTSTP).is_none());

        // wait4 without WUNTRACED and waitid without WSTOPPED ignore the stop.
        {
            let mut p = parent_arc.lock().unwrap();
            assert_eq!(
                p.syscall(nr::WAIT4, [child_pid.into(), 0, WNOHANG, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WEXITED | WNOHANG),
                (0, 0)
            );
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WCONTINUED | WNOHANG),
                (0, 0)
            );
            // waitid with WSTOPPED | WNOWAIT peeks CLD_STOPPED without consuming.
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WSTOPPED | WNOWAIT),
                (CLD_STOPPED, 19)
            );
            // wait4 with WUNTRACED consumes the stop event and reports (SIGSTOP << 8) + 0x7f.
            assert_eq!(
                wait4_status(&mut p, child_pid, st_addr, WUNTRACED),
                (19 << 8) | 0x7f
            );
            // Event was consumed, but the child is still alive (not ECHILD).
            assert_eq!(
                p.syscall(
                    nr::WAIT4,
                    [child_pid.into(), 0, WUNTRACED | WNOHANG, 0, 0, 0]
                ),
                ret(0)
            );
        }

        // Continuing a stopped child returns CLD_CONTINUED and wait4(WCONTINUED) sees 0xffff.
        let cont_notice = kernel.record_continue(child_pid).expect("continue notice");
        assert_eq!(cont_notice.signal, Signal::SIGCHLD);
        {
            let mut p = parent_arc.lock().unwrap();
            assert_eq!(
                p.syscall(nr::WAIT4, [child_pid.into(), 0, WNOHANG, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WEXITED | WNOHANG),
                (0, 0)
            );
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WSTOPPED | WNOHANG),
                (0, 0)
            );
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WCONTINUED | WNOWAIT),
                (CLD_CONTINUED, 18)
            );
            assert_eq!(wait4_status(&mut p, child_pid, st_addr, WCONTINUED), 0xffff);
            assert_eq!(
                p.syscall(
                    nr::WAIT4,
                    [child_pid.into(), 0, WCONTINUED | WNOHANG, 0, 0, 0]
                ),
                ret(0)
            );

            // SA_NOCLDSTOP suppresses SIGCHLD on stop/continue and is inherited on fork.
            install_action(&mut p, scratch, 17, SIG_DFL, SA_NOCLDSTOP);
            let _ = p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
            let mid_arc = kernel.add(p.take_forked_child().unwrap()).unwrap();
            let grand_arc = {
                let mut mid = mid_arc.lock().unwrap();
                let _ = mid.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
                kernel.add(mid.take_forked_child().unwrap()).unwrap()
            };
            let grand_pid = grand_arc.lock().unwrap().ids().pid;
            assert!(
                kernel.record_stop(grand_pid, Signal::SIGSTOP).is_none(),
                "SA_NOCLDSTOP inherited across fork"
            );
            let _ = kernel.record_exit(grand_pid, ExitStatus::Exited(0));
            drop(grand_arc);
            let mid_pid = mid_arc.lock().unwrap().ids().pid;
            let _ = kernel.record_exit(mid_pid, ExitStatus::Exited(0));
            let _ = p.syscall(nr::WAIT4, [mid_pid.into(), 0, 0, 0, 0, 0]);
        }
        assert!(kernel.record_stop(child_pid, Signal::SIGTSTP).is_none());
        assert!(kernel.record_continue(child_pid).is_none());

        // Signal generation & discard rules on the child (including a worker thread).
        {
            let mut c = child_arc.lock().unwrap();
            let c_scratch = c.mm.vmas().next().unwrap().start;
            let worker = c.add_thread(0);
            let usr1 = Signal::from_number(10).unwrap();
            let mask = Signal::SIGTSTP.mask_bit() | Signal::SIGCONT.mask_bit() | usr1.mask_bit();
            set_sigmask(&mut c, c_scratch, SIG_BLOCK, mask);
            c.switch_to(worker);
            set_sigmask(&mut c, c_scratch, SIG_BLOCK, mask);
            // Queue SIGTSTP and unrelated SIGUSR1 on worker and process; SIGCONT discards only STOP_MASK.
            assert_eq!(
                c.syscall(nr::TGKILL, [child_pid.into(), worker.into(), 20, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(
                c.syscall(nr::KILL, [child_pid.into(), 20, 0, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(
                c.syscall(nr::KILL, [child_pid.into(), 10, 0, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(
                c.receive_signal(SigInfo::child(Signal::SIGCONT, IDS.pid, 0, 0, 0)),
                SignalOutcome::Continued
            );
            // Unblock stop/cont while keeping SIGUSR1 blocked: worker has nothing; SIGUSR1 survived!
            set_sigmask(&mut c, c_scratch, SIG_SETMASK, usr1.mask_bit());
            assert_eq!(
                c.deliver_signal(&mut UserRegs::default(), None),
                Delivery::Nothing
            );
            c.switch_to(child_pid);
            set_sigmask(&mut c, c_scratch, SIG_SETMASK, 0);
            assert_eq!(
                c.deliver_signal(&mut UserRegs::default(), None),
                Delivery::Killed(usr1),
                "unrelated SIGUSR1 survives Pending::discard(STOP_MASK)"
            );

            // Unblocked SIGCONT with SIG_DFL or SIG_IGN must not queue a deliverable signal.
            install_action(&mut c, c_scratch, 18, SIG_IGN, 0);
            assert_eq!(
                c.receive_signal(SigInfo::child(Signal::SIGCONT, IDS.pid, 0, 0, 0)),
                SignalOutcome::Continued
            );
            assert!(!c.has_deliverable_signal());
            install_action(&mut c, c_scratch, 18, SIG_DFL, 0);
            assert_eq!(
                c.receive_signal(SigInfo::child(Signal::SIGCONT, IDS.pid, 0, 0, 0)),
                SignalOutcome::Continued
            );
            assert!(!c.has_deliverable_signal());

            // SIGCONT with a handler queues the handler AND returns Continued.
            install_action(&mut c, c_scratch, 18, 0x2000, 0);
            assert_eq!(
                c.receive_signal(SigInfo::child(Signal::SIGCONT, IDS.pid, 0, 0, 0)),
                SignalOutcome::Continued
            );
            assert!(c.has_deliverable_signal());
            // A stop signal discards pending SIGCONT.
            install_action(&mut c, c_scratch, 20, SIG_IGN, 0);
            assert_eq!(
                c.syscall(nr::KILL, [child_pid.into(), 20, 0, 0, 0, 0]),
                ret(0)
            );
            assert!(!c.has_deliverable_signal());

            // Unblocking a pending default SIGTSTP delivers Delivery::Stopped(SIGTSTP)
            // and rewrites ERESTART_RESTARTBLOCK to RESTART_SYSCALL.
            install_action(&mut c, c_scratch, 20, SIG_DFL, 0);
            set_sigmask(&mut c, c_scratch, SIG_BLOCK, Signal::SIGTSTP.mask_bit());
            assert_eq!(
                c.syscall(
                    nr::TGKILL,
                    [child_pid.into(), child_pid.into(), 20, 0, 0, 0]
                ),
                ret(0)
            );
            set_sigmask(&mut c, c_scratch, SIG_SETMASK, 0);
            let mut regs = UserRegs {
                pc: 0x1004,
                ..UserRegs::default()
            };
            regs.x[0] = Errno::ERESTART_RESTARTBLOCK.as_syscall_return();
            assert_eq!(
                c.deliver_signal(&mut regs, Some(77)),
                Delivery::Stopped(Signal::SIGTSTP)
            );
            assert_eq!(regs.x[8], nr::RESTART_SYSCALL);
            assert_eq!(regs.x[0], 77);
            assert_eq!(regs.pc, 0x1000);
        }

        // Exiting a stopped child supersedes stop events and leaves job transitions returning None.
        let _ = kernel.record_stop(child_pid, Signal::SIGSTOP);
        let _ = kernel.record_exit(child_pid, ExitStatus::Signaled(Signal::SIGKILL));
        assert!(kernel.record_stop(child_pid, Signal::SIGSTOP).is_none());
        assert!(kernel.record_continue(child_pid).is_none());
        {
            let mut p = parent_arc.lock().unwrap();
            // waitid(WSTOPPED | WNOHANG) must not reap an exited child.
            assert_eq!(
                read_waitid(&mut p, child_pid, info_addr, WSTOPPED | WNOHANG),
                (0, 0)
            );
            assert_eq!(wait4_status(&mut p, child_pid, st_addr, WUNTRACED), 9);
        }
    }
}
