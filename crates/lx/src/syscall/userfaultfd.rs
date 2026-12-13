//! `userfaultfd` and its ioctls. The context lives in
//! [`crate::userfaultfd`]; the registrations and the pages, in the address
//! space.

use std::sync::Arc;

use super::SysResult;
use super::objects::creation_flags;
use crate::errno::Errno;
use crate::fs::{Description, OpenFlags};
use crate::mm::{Fill, userfault_range};
use crate::process::Process;
use crate::userfaultfd::{USER_MODE_ONLY, Userfaultfd};
use crate::vma::Access;
use crate::wait::Waiter;

/// `_IOWR(0xAA, 0x3F, struct uffdio_api)`.
const UFFDIO_API: u64 = 0xc018_aa3f;
/// `_IOWR(0xAA, 0x00, struct uffdio_register)`.
const UFFDIO_REGISTER: u64 = 0xc020_aa00;
/// `_IOR(0xAA, 0x01, struct uffdio_range)`.
const UFFDIO_UNREGISTER: u64 = 0x8010_aa01;
/// `_IOR(0xAA, 0x02, struct uffdio_range)`.
const UFFDIO_WAKE: u64 = 0x8010_aa02;
/// `_IOWR(0xAA, 0x03, struct uffdio_copy)`.
const UFFDIO_COPY: u64 = 0xc028_aa03;
/// `_IOWR(0xAA, 0x04, struct uffdio_zeropage)`.
const UFFDIO_ZEROPAGE: u64 = 0xc020_aa04;

/// The ioctls of a context, as bits numbered by their `_UFFDIO_*` codes:
/// `UFFDIO_REGISTER`, `UFFDIO_UNREGISTER` and `UFFDIO_API`.
const CONTEXT_IOCTLS: u64 = 1 << 0x00 | 1 << 0x01 | 1 << 0x3f;
/// The ioctls of a registered range: `UFFDIO_WAKE`, `UFFDIO_COPY` and
/// `UFFDIO_ZEROPAGE`.
const RANGE_IOCTLS: u64 = 1 << 0x02 | 1 << 0x03 | 1 << 0x04;

/// `UFFDIO_REGISTER_MODE_MISSING`, the one mode there is here: Linux has
/// no write-protect mode on arm64 and no minor-fault mode for anonymous
/// memory.
const REGISTER_MODE_MISSING: u64 = 1;
/// `UFFDIO_COPY_MODE_DONTWAKE` and `UFFDIO_ZEROPAGE_MODE_DONTWAKE`.
const MODE_DONTWAKE: u64 = 1;
/// `UFFDIO_COPY_MODE_WP`: a write-protected copy, for write-protect mode.
const COPY_MODE_WP: u64 = 2;

impl Process {
    /// Makes the current thread wait for the page at `addr`, missing from
    /// a range `uffd` handles, and queues the fault for the handler to
    /// read. Returns what to sleep on, unless a signal is due: the thread
    /// takes that first, as on Linux, and the access runs again after.
    pub fn wait_for_page(
        &mut self,
        uffd: &Userfaultfd,
        addr: u64,
        access: Access,
    ) -> Option<Arc<Waiter>> {
        if self.has_deliverable_signal() {
            return None;
        }
        let waiter = Arc::new(Waiter::new());
        uffd.add_fault(&waiter, addr, access == Access::Write, self.current_tid());
        self.block_on(&waiter);
        Some(waiter)
    }

    /// Records that the current thread's wait for a page is over.
    pub fn end_page_wait(&mut self) {
        self.unblock();
    }

    /// `userfaultfd(flags)`.
    pub(super) fn sys_userfaultfd(&mut self, flags: u64) -> SysResult {
        let allowed = OpenFlags::CLOEXEC | OpenFlags::NONBLOCK | USER_MODE_ONLY;
        let (cloexec, status) = creation_flags(flags, allowed.into())?;
        let file = Description::userfaultfd(Userfaultfd::new(), status);
        Ok(self.fds.insert(Arc::new(file), cloexec)? as u64)
    }

    /// An ioctl on a userfaultfd: only `UFFDIO_API` before the handshake.
    pub(super) fn userfaultfd_ioctl(
        &mut self,
        uffd: &Arc<Userfaultfd>,
        request: u64,
        arg: u64,
    ) -> SysResult {
        if request != UFFDIO_API && !uffd.is_ready() {
            return Err(Errno::EINVAL.into());
        }
        match request {
            UFFDIO_API => {
                let [api, features, _] = self.read_words(arg)?;
                match uffd.handshake(api, features) {
                    Ok(all) => {
                        self.write_words(arg, &[api, all, CONTEXT_IOCTLS])?;
                        Ok(0)
                    }
                    Err(error) => {
                        self.write_words(arg, &[0; 3])?;
                        Err(error.into())
                    }
                }
            }
            UFFDIO_REGISTER => {
                let [start, len, mode] = self.read_words(arg)?;
                if mode & !REGISTER_MODE_MISSING != 0 || mode == 0 {
                    return Err(Errno::EINVAL.into());
                }
                let end = userfault_range(start, len, true)?;
                self.mm.register_userfaultfd(uffd, start, end)?;
                self.write_words(arg + 24, &[RANGE_IOCTLS])?;
                Ok(0)
            }
            UFFDIO_UNREGISTER => {
                let [start, len] = self.read_words(arg)?;
                let end = userfault_range(start, len, true)?;
                self.mm.unregister_userfaultfd(uffd, start, end)?;
                Ok(0)
            }
            UFFDIO_WAKE => {
                let [start, len] = self.read_words(arg)?;
                let end = userfault_range(start, len, true)?;
                uffd.wake(start, end);
                Ok(0)
            }
            UFFDIO_COPY => {
                let [dst, src, len, mode] = self.read_words(arg)?;
                userfault_range(src, len, false)?;
                userfault_range(dst, len, true)?;
                if mode & !(MODE_DONTWAKE | COPY_MODE_WP) != 0 {
                    return Err(Errno::EINVAL.into());
                }
                // No range is registered for write protection.
                let filled = if mode & COPY_MODE_WP == 0 {
                    self.mm.fill_missing(dst, len, Fill::Copy(src))
                } else {
                    Err(Errno::EINVAL)
                };
                self.finish_fill(uffd, arg + 32, (dst, len, mode), filled)
            }
            UFFDIO_ZEROPAGE => {
                let [start, len, mode] = self.read_words(arg)?;
                userfault_range(start, len, true)?;
                if mode & !MODE_DONTWAKE != 0 {
                    return Err(Errno::EINVAL.into());
                }
                let filled = self.mm.fill_missing(start, len, Fill::Zeros);
                self.finish_fill(uffd, arg + 24, (start, len, mode), filled)
            }
            _ => Err(Errno::EINVAL.into()),
        }
    }

    /// Reports how much of `dst..dst + len` a copy or zeroing filled at
    /// `out` (or its error, negated), and wakes the threads waiting there
    /// unless `mode` says not to. A partial fill fails with `EAGAIN`.
    fn finish_fill(
        &mut self,
        uffd: &Userfaultfd,
        out: u64,
        (dst, len, mode): (u64, u64, u64),
        filled: Result<u64, Errno>,
    ) -> SysResult {
        let reported = filled.unwrap_or_else(Errno::as_syscall_return);
        self.write_words(out, &[reported])?;
        let filled = filled?;
        if mode & MODE_DONTWAKE == 0 {
            uffd.wake(dst, dst + filled);
        }
        if filled == len {
            Ok(0)
        } else {
            Err(Errno::EAGAIN.into())
        }
    }

    /// Reads `N` 64-bit fields of a structure at `addr`.
    fn read_words<const N: usize>(&mut self, addr: u64) -> Result<[u64; N], Errno> {
        let mut words = [0; N];
        let mut bytes = vec![0; N * 8];
        self.mm.read_user(addr, &mut bytes)?;
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*chunk);
        }
        Ok(words)
    }

    /// Writes 64-bit fields of a structure at `addr`.
    fn write_words(&mut self, addr: u64, words: &[u64]) -> Result<(), Errno> {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.mm.write_user(addr, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::Object;
    use crate::layout::{PAGE_SIZE, to_usize};
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};
    use crate::userfaultfd::{API, FEATURES, MESSAGE_SIZE, feature};

    const NONBLOCK: u64 = OpenFlags::NONBLOCK as u64;
    const CLOEXEC: u64 = OpenFlags::CLOEXEC as u64;
    const FIONCLEX: u64 = 0x5450;
    const TCGETS: u64 = 0x5401;

    fn words<const N: usize>(p: &mut Process, at: u64) -> [u64; N] {
        p.read_words(at).unwrap()
    }

    fn ioctl(p: &mut Process, fd: u64, request: u64, arg: u64) -> Result<u64, Errno> {
        match p.syscall(nr::IOCTL, [fd, request, arg, 0, 0, 0]) {
            Ok(super::super::SyscallResult::Return(value)) => {
                match Errno::from_syscall_return(value) {
                    Some(errno) => Err(errno),
                    None => Ok(value),
                }
            }
            other => panic!("ioctl: {other:?}"),
        }
    }

    /// A userfaultfd after the handshake for `features`.
    fn ready(p: &mut Process, at: u64, features: u64) -> (u64, Arc<Userfaultfd>) {
        let Ok(super::super::SyscallResult::Return(fd)) =
            p.syscall(nr::USERFAULTFD, [NONBLOCK, 0, 0, 0, 0, 0])
        else {
            panic!("userfaultfd failed");
        };
        p.write_words(at, &[API, features, 0]).unwrap();
        assert_eq!(ioctl(p, fd, UFFDIO_API, at), Ok(0));
        let Some(Object::Userfaultfd(uffd)) = p.fds.get(to_usize(fd)).unwrap().object_ref() else {
            panic!("not a userfaultfd");
        };
        (fd, Arc::clone(uffd))
    }

    #[test]
    fn the_api_handshake_comes_first() {
        let (mut p, scratch) = process();
        let flags = CLOEXEC | NONBLOCK | u64::from(USER_MODE_ONLY);
        assert_eq!(
            p.syscall(nr::USERFAULTFD, [2, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let Ok(super::super::SyscallResult::Return(fd)) =
            p.syscall(nr::USERFAULTFD, [flags, 0, 0, 0, 0, 0])
        else {
            panic!("userfaultfd failed");
        };
        assert_eq!(p.fds.cloexec(to_usize(fd)), Ok(true));
        let file = Arc::clone(p.fds.get(to_usize(fd)).unwrap());
        assert_eq!(file.path(), b"anon_inode:[userfaultfd]");
        assert_eq!(
            p.syscall(nr::WRITE, [fd, scratch, 8, 0, 0, 0]),
            err(Errno::EBADF)
        );
        // Nothing works before the handshake but setting close-on-exec,
        // however good the request.
        let range = scratch + 8 * PAGE_SIZE;
        p.write_words(scratch, &[range, PAGE_SIZE, REGISTER_MODE_MISSING, 0])
            .unwrap();
        assert_eq!(
            ioctl(&mut p, fd, UFFDIO_REGISTER, scratch),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::READ, [fd, scratch, 64, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(ioctl(&mut p, fd, FIONCLEX, 0), Ok(0));
        assert_eq!(p.fds.cloexec(to_usize(fd)), Ok(false));
        // A refused handshake zeroes the structure.
        p.write_words(scratch, &[API + 1, 0, 0]).unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_API, scratch), Err(Errno::EINVAL));
        assert_eq!(words(&mut p, scratch), [0; 3]);
        p.write_words(scratch, &[API, feature::SIGBUS, 0]).unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_API, scratch), Ok(0));
        assert_eq!(words(&mut p, scratch), [API, FEATURES, CONTEXT_IOCTLS]);
        assert!(file.as_ref().object_ref().is_some());
        assert_eq!(
            ioctl(&mut p, fd, UFFDIO_API, scratch),
            Err(Errno::EINVAL),
            "twice"
        );
        assert_eq!(
            p.syscall(nr::READ, [fd, scratch, 64, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        assert_eq!(ioctl(&mut p, fd, TCGETS, scratch), Err(Errno::EINVAL));
        assert_eq!(ioctl(&mut p, fd, 0xc018_aa3e, scratch), Err(Errno::EINVAL));
        let bad = scratch + 64 * PAGE_SIZE;
        assert_eq!(ioctl(&mut p, fd, UFFDIO_WAKE, bad), Err(Errno::EFAULT));
    }

    #[test]
    fn registered_ranges_are_filled_by_copy_and_zeropage() {
        let (mut p, scratch) = process();
        let (fd, uffd) = ready(&mut p, scratch, 0);
        let (arg, src, range) = (scratch, scratch + PAGE_SIZE, scratch + 8 * PAGE_SIZE);
        p.mm.write_user(src, &[3; 8]).unwrap();
        for (mode, start) in [(0, range), (2, range), (4, range), (1, range + 8)] {
            p.write_words(arg, &[start, 4 * PAGE_SIZE, mode, 0])
                .unwrap();
            let refused = ioctl(&mut p, fd, UFFDIO_REGISTER, arg);
            assert_eq!(refused, Err(Errno::EINVAL), "mode {mode}, start {start:#x}");
        }
        p.write_words(arg, &[range, 4 * PAGE_SIZE, 1, 0]).unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_REGISTER, arg), Ok(0));
        assert_eq!(words::<4>(&mut p, arg)[3], RANGE_IOCTLS);

        let copy = |p: &mut Process, dst: u64, len: u64, mode: u64| {
            p.write_words(arg, &[dst, src, len, mode, 0]).unwrap();
            let result = ioctl(p, fd, UFFDIO_COPY, arg);
            (result, words::<5>(p, arg)[4])
        };
        assert_eq!(copy(&mut p, range, PAGE_SIZE, 0), (Ok(0), PAGE_SIZE));
        let mut byte = [0];
        p.mm.read_user(range + 7, &mut byte).unwrap();
        assert_eq!(byte, [3]);
        let exists = Errno::EEXIST;
        assert_eq!(
            copy(&mut p, range, PAGE_SIZE, 0),
            (Err(exists), exists.as_syscall_return())
        );
        p.write_words(arg, &[range + 2 * PAGE_SIZE, PAGE_SIZE, 0, 0])
            .unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_ZEROPAGE, arg), Ok(0));
        assert_eq!(words::<4>(&mut p, arg)[3], PAGE_SIZE);
        // Page 1 fills; page 2 was there, so the copy stops short.
        let len = 2 * PAGE_SIZE;
        let again = Errno::EAGAIN;
        assert_eq!(
            copy(&mut p, range + PAGE_SIZE, len, 0),
            (Err(again), PAGE_SIZE)
        );
        let invalid = Errno::EINVAL;
        assert_eq!(
            copy(&mut p, range + 3 * PAGE_SIZE, PAGE_SIZE, 4).0,
            Err(invalid)
        );
        let wp = copy(&mut p, range + 3 * PAGE_SIZE, PAGE_SIZE, COPY_MODE_WP);
        assert_eq!(
            wp,
            (Err(invalid), invalid.as_syscall_return()),
            "nothing is WP"
        );
        p.write_words(arg, &[range + 3 * PAGE_SIZE, PAGE_SIZE, 2, 0])
            .unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_ZEROPAGE, arg), Err(invalid));
        // The source need not start on a page.
        p.write_words(arg, &[range + 3 * PAGE_SIZE, src + 4, PAGE_SIZE, 0, 0])
            .unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_COPY, arg), Ok(0));
        p.mm.read_user(range + 3 * PAGE_SIZE + 3, &mut byte)
            .unwrap();
        assert_eq!(byte, [3]);

        // A thread waits for a discarded page: the message is read, and a
        // copy that does not wake leaves it to UFFDIO_WAKE.
        p.mm.discard(range + PAGE_SIZE, PAGE_SIZE).unwrap();
        let waiter = p
            .wait_for_page(&uffd, range + PAGE_SIZE + 9, Access::Write)
            .unwrap();
        assert_eq!(
            p.syscall(nr::READ, [fd, arg, 64, 0, 0, 0]),
            ret(MESSAGE_SIZE as u64)
        );
        assert_eq!(words::<3>(&mut p, arg)[1..], [1, range + PAGE_SIZE]);
        assert_eq!(
            copy(&mut p, range + PAGE_SIZE, PAGE_SIZE, MODE_DONTWAKE).0,
            Ok(0)
        );
        assert_eq!(waiter.ended(), None);
        p.write_words(arg, &[range, 4 * PAGE_SIZE]).unwrap();
        assert_eq!(ioctl(&mut p, fd, UFFDIO_WAKE, arg), Ok(0));
        assert!(waiter.ended().is_some());
        p.end_page_wait();

        assert_eq!(ioctl(&mut p, fd, UFFDIO_UNREGISTER, arg), Ok(0));
        p.mm.discard(range, PAGE_SIZE).unwrap();
        let gone = Errno::ENOENT;
        assert_eq!(
            copy(&mut p, range, PAGE_SIZE, 0),
            (Err(gone), gone.as_syscall_return())
        );
    }

    #[test]
    fn mremap_dontunmap_keeps_the_sizes() {
        const MAYMOVE: u64 = 1;
        const DONTUNMAP: u64 = 4;
        let (mut p, scratch) = process();
        let page = PAGE_SIZE;
        let both = MAYMOVE | DONTUNMAP;
        assert_eq!(
            p.syscall(nr::MREMAP, [scratch, page, 2 * page, both, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MREMAP, [scratch, page, page, DONTUNMAP, 0, 0]),
            err(Errno::EINVAL)
        );
        p.mm.write_user(scratch, &[4]).unwrap();
        let Ok(super::super::SyscallResult::Return(new)) =
            p.syscall(nr::MREMAP, [scratch, page, page, both, 0, 0])
        else {
            panic!("mremap failed");
        };
        let mut byte = [0];
        p.mm.read_user(new, &mut byte).unwrap();
        assert_eq!(byte, [4]);
        p.mm.read_user(scratch, &mut byte).unwrap();
        assert_eq!(byte, [0], "still mapped, and empty");
    }
}
