//! `memfd_create`, the seals on memfds, `ftruncate`, and the ashmem
//! ioctls Android's kernels answer on memfds.

use std::sync::Arc;

use super::SysResult;
use crate::errno::Errno;
use crate::fs::{OpenFile, access, fd_arg, seal};
use crate::process::Process;
use crate::shared::SharedFile as _;

/// `MFD_CLOEXEC`.
const MFD_CLOEXEC: u64 = 0x1;
/// `MFD_ALLOW_SEALING`: the memfd starts without `F_SEAL_SEAL`.
const MFD_ALLOW_SEALING: u64 = 0x2;
/// `MFD_HUGETLB`, with the page size bits above it.
const MFD_HUGETLB: u64 = 0x4;
/// `MFD_NOEXEC_SEAL`: not executable, ever.
const MFD_NOEXEC_SEAL: u64 = 0x8;
/// `MFD_EXEC`: executable.
const MFD_EXEC: u64 = 0x10;

/// The longest name, without the NUL: `NAME_MAX` less `memfd:`.
const MFD_NAME_MAX: usize = 249;

/// `F_ADD_SEALS`.
pub(super) const F_ADD_SEALS: u64 = 1033;
/// `F_GET_SEALS`.
pub(super) const F_GET_SEALS: u64 = 1034;

/// The ioctl type of ashmem's requests, `__ASHMEMIOC`.
const ASHMEMIOC: u64 = 0x77;
/// `ASHMEM_GET_NAME`: `_IOR(__ASHMEMIOC, 2, char[ASHMEM_NAME_LEN])`.
const ASHMEM_GET_NAME: u64 = 0x8100_7702;
/// `ASHMEM_GET_SIZE`: `_IO(__ASHMEMIOC, 4)`.
const ASHMEM_GET_SIZE: u64 = 0x7704;
/// `ASHMEM_GET_PROT_MASK`: `_IO(__ASHMEMIOC, 6)`.
const ASHMEM_GET_PROT_MASK: u64 = 0x7706;
/// `PROT_READ | PROT_EXEC`: what a memfd's mappings may always do.
const PROT_READ_EXEC: u64 = 0x5;
/// `PROT_READ | PROT_WRITE | PROT_EXEC`: what an unsealed memfd's may.
const PROT_ALL: u64 = 0x7;
/// The seals against writes.
const WRITE_SEALS: u32 = seal::WRITE | seal::FUTURE_WRITE;

/// Whether ioctl `request` is one of ashmem's.
pub(super) fn is_ashmem_request(request: u64) -> bool {
    (request >> 8) & 0xff == ASHMEMIOC
}

impl Process {
    /// `memfd_create(name, flags)`: an anonymous file, open for reading
    /// and writing.
    pub(super) fn sys_memfd_create(&mut self, name: u64, flags: u64) -> SysResult {
        if flags & MFD_HUGETLB != 0 {
            return Err(super::SysError::Unsupported("huge-page memfds".into()));
        }
        let allowed = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;
        if flags & !allowed != 0
            || flags & (MFD_NOEXEC_SEAL | MFD_EXEC) == MFD_NOEXEC_SEAL | MFD_EXEC
        {
            return Err(Errno::EINVAL.into());
        }
        let cloexec = flags & MFD_CLOEXEC != 0;
        let name = self.read_path(name).map_err(|errno| match errno {
            Errno::ENAMETOOLONG => Errno::EINVAL,
            errno => errno,
        })?;
        if name.len() > MFD_NAME_MAX {
            return Err(Errno::EINVAL.into());
        }
        let (mode, seals) = if flags & MFD_NOEXEC_SEAL != 0 {
            // Sealing against execution implies allowing seals.
            (0o666, seal::EXEC)
        } else if flags & MFD_ALLOW_SEALING != 0 {
            (0o777, 0)
        } else {
            (0o777, seal::SEAL)
        };
        let file = OpenFile::memfd(&name, mode, seals)?;
        access::own_unnamed(self.root().ids(), self.credentials(), file.host_fd())?;
        Ok(self.fds.insert(Arc::new(file.into()), cloexec)? as u64)
    }

    /// `fcntl(fd, F_ADD_SEALS | F_GET_SEALS, seals)`.
    pub(super) fn seals_fcntl(&mut self, file: &OpenFile, cmd: u64, seals: u64) -> SysResult {
        if cmd == F_GET_SEALS {
            return Ok(file.seals().ok_or(Errno::EINVAL)?.into());
        }
        let seals = u32::try_from(seals).map_err(|_| Errno::EINVAL)?;
        file.add_seals(seals)?;
        Ok(0)
    }

    /// Ashmem ioctl `request` on memfd `file`, as Android's kernels answer
    /// them so that a memfd can stand in for an ashmem region: its size,
    /// its name, and how it may be mapped. libcutils uses memfds for ashmem
    /// only if `ASHMEM_GET_SIZE` works. Other ashmem requests are not
    /// answered, as Linux answers unknown ones.
    pub(super) fn memfd_ashmem_ioctl(
        &mut self,
        file: &OpenFile,
        request: u64,
        arg: u64,
    ) -> SysResult {
        match request {
            ASHMEM_GET_SIZE => Ok(file.size()?),
            ASHMEM_GET_PROT_MASK => Ok(if file.sealed(WRITE_SEALS) {
                PROT_READ_EXEC
            } else {
                PROT_ALL
            }),
            ASHMEM_GET_NAME => {
                let path = file.path();
                let name = path
                    .strip_prefix(b"/memfd:")
                    .and_then(|name| name.strip_suffix(b" (deleted)"))
                    .unwrap_or_default();
                self.mm.write_user(arg, &[name, b"\0"].concat())?;
                Ok(0)
            }
            _ => Err(Errno::ENOTTY.into()),
        }
    }

    /// `truncate(path, length)`.
    pub(super) fn sys_truncate(&mut self, path: u64, length: u64) -> SysResult {
        if length.cast_signed() < 0 {
            return Err(Errno::EINVAL.into());
        }
        let path = self.read_path(path)?;
        let file = self.open_to_truncate(&path)?;
        file.truncate(length)?;
        self.mm.truncate_shared(file.identity(), length);
        Ok(0)
    }

    /// `ftruncate(fd, length)`. Pages of shared mappings that end up past
    /// the end of the file go, as on Linux.
    pub(super) fn sys_ftruncate(&mut self, fd: u64, length: u64) -> SysResult {
        if length.cast_signed() < 0 {
            return Err(Errno::EINVAL.into());
        }
        let file = self.fds.get(fd_arg(fd)?)?;
        let file = Arc::clone(file.host_or(Errno::EINVAL)?);
        file.truncate(length)?;
        self.mm.truncate_shared(file.identity(), length);
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::OpenFlags;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};
    use crate::syscall::{SyscallError, SyscallResult};

    const F_GETFD: u64 = 1;
    const F_SETFL: u64 = 4;

    /// Creates a memfd named `name` with `flags`.
    fn memfd(
        p: &mut Process,
        scratch: u64,
        name: &[u8],
        flags: u64,
    ) -> Result<SyscallResult, SyscallError> {
        let mut cstr = name.to_vec();
        cstr.push(0);
        p.mm.write_user(scratch, &cstr).unwrap();
        p.syscall(nr::MEMFD_CREATE, [scratch, flags, 0, 0, 0, 0])
    }

    /// The descriptor a call returned.
    fn created(result: Result<SyscallResult, SyscallError>) -> u64 {
        match result {
            Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
            other => panic!("not a descriptor: {other:?}"),
        }
    }

    fn call(p: &mut Process, number: u64, args: [u64; 3]) -> Result<SyscallResult, SyscallError> {
        p.syscall(number, [args[0], args[1], args[2], 0, 0, 0])
    }

    #[test]
    fn memfds_are_named_empty_read_write_files() {
        let (mut p, scratch) = process();
        let fd = created(memfd(&mut p, scratch, b"jit-cache", MFD_CLOEXEC));
        let file = p.fds.get(usize::try_from(fd).unwrap()).unwrap();
        assert_eq!(file.path(), b"/memfd:jit-cache (deleted)");
        assert!(file.host().is_some(), "a file");
        assert_eq!(file.status_flags() & OpenFlags::ACCMODE, OpenFlags::RDWR);
        assert_eq!(call(&mut p, nr::FCNTL, [fd, F_GETFD, 0]), ret(1), "cloexec");
        let plain = created(memfd(&mut p, scratch, b"", 0));
        assert_eq!(call(&mut p, nr::FCNTL, [plain, F_GETFD, 0]), ret(0));

        // Written, it grows, and reads back.
        p.mm.write_user(scratch, b"hello").unwrap();
        assert_eq!(call(&mut p, nr::WRITE, [fd, scratch, 5]), ret(5));
        p.mm.write_user(scratch, b"\0\0\0\0\0").unwrap();
        assert_eq!(p.syscall(nr::PREAD64, [fd, scratch, 5, 0, 0, 0]), ret(5));
        let mut got = [0u8; 5];
        p.mm.read_user(scratch, &mut got).unwrap();
        assert_eq!(&got, b"hello");
    }

    #[test]
    fn memfd_create_checks_its_arguments() {
        let (mut p, scratch) = process();
        let einval = err(Errno::EINVAL);
        assert_eq!(memfd(&mut p, scratch, b"x", 0x100), einval, "unknown flag");
        assert_eq!(
            memfd(&mut p, scratch, b"x", MFD_EXEC | MFD_NOEXEC_SEAL),
            einval,
            "exec and noexec"
        );
        assert!(matches!(
            memfd(&mut p, scratch, b"x", MFD_HUGETLB),
            Err(SyscallError::Unsupported(_))
        ));
        created(memfd(&mut p, scratch, &[b'n'; MFD_NAME_MAX], 0));
        assert_eq!(memfd(&mut p, scratch, &[b'n'; MFD_NAME_MAX + 1], 0), einval);
        assert_eq!(
            p.syscall(nr::MEMFD_CREATE, [8, 0, 0, 0, 0, 0]),
            err(Errno::EFAULT),
            "bad name"
        );
    }

    #[test]
    fn seals() {
        let (mut p, scratch) = process();
        let get = |p: &mut Process, fd| call(p, nr::FCNTL, [fd, F_GET_SEALS, 0]);
        let add = |p: &mut Process, fd, seals| call(p, nr::FCNTL, [fd, F_ADD_SEALS, seals]);

        // Without MFD_ALLOW_SEALING, sealed against sealing.
        let fixed = created(memfd(&mut p, scratch, b"fixed", 0));
        assert_eq!(get(&mut p, fixed), ret(seal::SEAL.into()));
        assert_eq!(add(&mut p, fixed, seal::GROW.into()), err(Errno::EPERM));

        let noexec = created(memfd(&mut p, scratch, b"noexec", MFD_NOEXEC_SEAL));
        assert_eq!(get(&mut p, noexec), ret(seal::EXEC.into()));
        assert_eq!(
            call(&mut p, nr::FCHMOD, [noexec, 0o755, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            call(&mut p, nr::FCHMOD, [noexec, 0o600, 0]),
            ret(0),
            "x bits kept"
        );

        let fd = created(memfd(&mut p, scratch, b"sealed", MFD_ALLOW_SEALING));
        assert_eq!(get(&mut p, fd), ret(0));
        assert_eq!(call(&mut p, nr::FTRUNCATE, [fd, 8192, 0]), ret(0));
        assert_eq!(add(&mut p, fd, 0x40), err(Errno::EINVAL), "unknown seal");
        let size_seals = u64::from(seal::SHRINK | seal::GROW);
        assert_eq!(add(&mut p, fd, size_seals), ret(0));
        assert_eq!(get(&mut p, fd), ret(size_seals));
        assert_eq!(
            call(&mut p, nr::FTRUNCATE, [fd, 4096, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            call(&mut p, nr::FTRUNCATE, [fd, 3 * 4096, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            call(&mut p, nr::FTRUNCATE, [fd, 8192, 0]),
            ret(0),
            "same size"
        );
        // Writes inside the file are fine; past its end, they would grow it.
        assert_eq!(
            p.syscall(nr::PWRITE64, [fd, scratch, 16, 8000, 0, 0]),
            ret(16)
        );
        assert_eq!(
            p.syscall(nr::PWRITE64, [fd, scratch, 16, 8190, 0, 0]),
            err(Errno::EPERM)
        );

        assert_eq!(add(&mut p, fd, seal::WRITE.into()), ret(0));
        assert_eq!(call(&mut p, nr::WRITE, [fd, scratch, 1]), err(Errno::EPERM));
        assert_eq!(
            p.syscall(nr::PWRITE64, [fd, scratch, 1, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(add(&mut p, fd, seal::SEAL.into()), ret(0));
        assert_eq!(add(&mut p, fd, seal::GROW.into()), err(Errno::EPERM));

        // FUTURE_WRITE stops writes as WRITE does.
        let future = created(memfd(&mut p, scratch, b"future", MFD_ALLOW_SEALING));
        assert_eq!(add(&mut p, future, seal::FUTURE_WRITE.into()), ret(0));
        assert_eq!(
            call(&mut p, nr::WRITE, [future, scratch, 1]),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(nr::PWRITE64, [future, scratch, 1, 0, 0, 0]),
            err(Errno::EPERM)
        );
        // EXEC keeps the execute bits as they are, whatever they are.
        let exec = created(memfd(&mut p, scratch, b"exec", MFD_ALLOW_SEALING));
        assert_eq!(add(&mut p, exec, seal::EXEC.into()), ret(0));
        assert_eq!(call(&mut p, nr::FCHMOD, [exec, 0o755, 0]), ret(0));
        assert_eq!(
            call(&mut p, nr::FCHMOD, [exec, 0o644, 0]),
            err(Errno::EPERM)
        );

        // Only memfds have seals.
        let pipe = scratch + 64;
        assert_eq!(call(&mut p, nr::PIPE2, [pipe, 0, 0]), ret(0));
        let mut ends = [0u8; 8];
        p.mm.read_user(pipe, &mut ends).unwrap();
        let read_end = u64::from(u32::from_le_bytes(ends[..4].try_into().unwrap()));
        assert_eq!(get(&mut p, read_end), err(Errno::EINVAL));
    }

    #[test]
    fn adding_seals_needs_a_writable_descriptor() {
        let (mut p, scratch) = process();
        let fd = created(memfd(&mut p, scratch, b"m", MFD_ALLOW_SEALING));
        // Reopen it read-only through /proc/self/fd.
        p.mm.write_user(scratch, format!("/proc/self/fd/{fd}\0").as_bytes())
            .unwrap();
        let Ok(SyscallResult::Return(ro)) =
            p.syscall(nr::OPENAT, [(-100i64).cast_unsigned(), scratch, 0, 0, 0, 0])
        else {
            panic!("reopen failed");
        };
        assert_eq!(
            call(&mut p, nr::FCNTL, [ro, F_ADD_SEALS, seal::GROW.into()]),
            err(Errno::EPERM)
        );
        assert_eq!(call(&mut p, nr::FCNTL, [ro, F_GET_SEALS, 0]), ret(0));
        assert_eq!(call(&mut p, nr::FTRUNCATE, [ro, 10, 0]), err(Errno::EINVAL));
    }

    #[test]
    fn ftruncate_sets_the_size() {
        let (mut p, scratch) = process();
        let fd = created(memfd(&mut p, scratch, b"t", 0));
        assert_eq!(call(&mut p, nr::FTRUNCATE, [fd, 12345, 0]), ret(0));
        let file = p
            .fds
            .get(usize::try_from(fd).unwrap())
            .unwrap()
            .host()
            .unwrap()
            .clone();
        assert_eq!(file.size(), Ok(12345));
        assert_eq!(call(&mut p, nr::FTRUNCATE, [fd, 10, 0]), ret(0));
        assert_eq!(file.size(), Ok(10));
        assert_eq!(
            call(&mut p, nr::FTRUNCATE, [fd, u64::MAX, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(call(&mut p, nr::FTRUNCATE, [77, 0, 0]), err(Errno::EBADF));
        // Not a regular file.
        assert_eq!(call(&mut p, nr::PIPE2, [scratch, 0, 0]), ret(0));
        let mut ends = [0u8; 8];
        p.mm.read_user(scratch, &mut ends).unwrap();
        let write_end = u64::from(u32::from_le_bytes(ends[4..].try_into().unwrap()));
        assert_eq!(
            call(&mut p, nr::FTRUNCATE, [write_end, 0, 0]),
            err(Errno::EINVAL)
        );
        // A status flag change keeps it writable.
        assert_eq!(call(&mut p, nr::FCNTL, [fd, F_SETFL, 0o4000]), ret(0));
        assert_eq!(call(&mut p, nr::FTRUNCATE, [fd, 0, 0]), ret(0));
    }

    #[test]
    fn seals_and_writable_mappings_cross_processes() {
        use crate::layout::PAGE_SIZE;
        use crate::shared::{WindowSpace, testing::Recorder};

        const PROT_READ: u64 = 1;
        const PROT_WRITE: u64 = 2;
        const MAP_SHARED: u64 = 1;
        const SIGCHLD: u64 = 17;

        let (mut parent, scratch) = process();
        parent
            .mm
            .set_window_space(WindowSpace::new(Box::new(Recorder::default())));

        let fd = created(memfd(&mut parent, scratch, b"shared", MFD_ALLOW_SEALING));
        assert_eq!(call(&mut parent, nr::FTRUNCATE, [fd, PAGE_SIZE, 0]), ret(0));
        parent.mm.write_user(scratch, b"hello").unwrap();
        assert_eq!(call(&mut parent, nr::WRITE, [fd, scratch, 5]), ret(5));

        // Fork a child sharing the open memfd description and window space.
        let Ok(SyscallResult::Fork(_)) = parent.syscall(nr::CLONE, [SIGCHLD, 0, 0, 0, 0, 0]) else {
            panic!("fork failed");
        };
        let mut child = parent.take_forked_child().unwrap();

        // While the child maps the memfd writably, the parent cannot add F_SEAL_WRITE.
        let Ok(SyscallResult::Return(child_map)) = child.syscall(
            nr::MMAP,
            [0, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0],
        ) else {
            panic!("child mmap failed");
        };
        assert_eq!(
            call(
                &mut parent,
                nr::FCNTL,
                [fd, F_ADD_SEALS, seal::WRITE.into()]
            ),
            err(Errno::EBUSY)
        );

        // Once the child unmaps it, the parent seals it and the child enforces every seal.
        assert_eq!(
            child.syscall(nr::MUNMAP, [child_map, PAGE_SIZE, 0, 0, 0, 0]),
            ret(0)
        );
        let all = u64::from(seal::WRITE | seal::GROW | seal::SHRINK | seal::SEAL);
        assert_eq!(call(&mut parent, nr::FCNTL, [fd, F_ADD_SEALS, all]), ret(0));
        assert_eq!(call(&mut child, nr::FCNTL, [fd, F_GET_SEALS, 0]), ret(all));
        assert_eq!(
            call(&mut child, nr::WRITE, [fd, scratch, 1]),
            err(Errno::EPERM)
        );
        assert_eq!(
            call(&mut child, nr::FTRUNCATE, [fd, 2 * PAGE_SIZE, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            call(&mut child, nr::FTRUNCATE, [fd, 1, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            child.syscall(
                nr::MMAP,
                [0, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0],
            ),
            err(Errno::EPERM)
        );
        let Ok(SyscallResult::Return(ro_map)) =
            child.syscall(nr::MMAP, [0, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0])
        else {
            panic!("read-only mmap failed");
        };
        let mut got = [0u8; 5];
        child.mm.read_user(ro_map, &mut got).unwrap();
        assert_eq!(&got, b"hello");

        // A read-only mapping in the child does not block F_SEAL_WRITE in the parent.
        let fd2 = created(memfd(&mut parent, scratch, b"ro", MFD_ALLOW_SEALING));
        assert_eq!(
            call(&mut parent, nr::FTRUNCATE, [fd2, PAGE_SIZE, 0]),
            ret(0)
        );
        parent
            .mm
            .write_user(scratch, format!("/proc/self/fd/{fd2}\0").as_bytes())
            .unwrap();
        let Ok(SyscallResult::Return(ro_fd)) =
            parent.syscall(nr::OPENAT, [(-100i64).cast_unsigned(), scratch, 0, 0, 0, 0])
        else {
            panic!("reopen failed");
        };
        let Ok(SyscallResult::Fork(_)) = parent.syscall(nr::CLONE, [SIGCHLD, 0, 0, 0, 0, 0]) else {
            panic!("second fork failed");
        };
        let mut child2 = parent.take_forked_child().unwrap();
        let Ok(SyscallResult::Return(_)) =
            child2.syscall(nr::MMAP, [0, PAGE_SIZE, PROT_READ, MAP_SHARED, ro_fd, 0])
        else {
            panic!("ro mmap failed");
        };
        assert_eq!(
            call(
                &mut parent,
                nr::FCNTL,
                [fd2, F_ADD_SEALS, seal::WRITE.into()]
            ),
            ret(0)
        );
    }

    #[test]
    fn memfds_answer_ashmem_requests() {
        let (mut p, scratch) = process();
        let fd = created(memfd(
            &mut p,
            scratch,
            b"ApplicationSharedMemory",
            MFD_ALLOW_SEALING,
        ));
        let ioctl = |p: &mut Process, request, arg| call(p, nr::IOCTL, [fd, request, arg]);
        assert_eq!(ioctl(&mut p, ASHMEM_GET_SIZE, 0), ret(0));
        assert_eq!(call(&mut p, nr::FTRUNCATE, [fd, 4096, 0]), ret(0));
        assert_eq!(ioctl(&mut p, ASHMEM_GET_SIZE, 0), ret(4096));
        let name = scratch + 1024;
        assert_eq!(ioctl(&mut p, ASHMEM_GET_NAME, name), ret(0));
        let mut got = [0xffu8; 24];
        p.mm.read_user(name, &mut got).unwrap();
        assert_eq!(&got, b"ApplicationSharedMemory\0");
        assert_eq!(ioctl(&mut p, ASHMEM_GET_NAME, 0x10), err(Errno::EFAULT));
        // How it may be mapped follows its seals, as ashmem_set_prot_region
        // sets them.
        assert_eq!(ioctl(&mut p, ASHMEM_GET_PROT_MASK, 0), ret(7));
        let future = seal::FUTURE_WRITE.into();
        assert_eq!(call(&mut p, nr::FCNTL, [fd, F_ADD_SEALS, future]), ret(0));
        assert_eq!(ioctl(&mut p, ASHMEM_GET_PROT_MASK, 0), ret(5));
        let sealed = created(memfd(&mut p, scratch, b"w", MFD_ALLOW_SEALING));
        let write = seal::WRITE.into();
        assert_eq!(
            call(&mut p, nr::FCNTL, [sealed, F_ADD_SEALS, write]),
            ret(0)
        );
        assert_eq!(
            call(&mut p, nr::IOCTL, [sealed, ASHMEM_GET_PROT_MASK, 0]),
            ret(5)
        );
        // Requests to change a region are ashmem's, not a memfd's.
        const ASHMEM_SET_SIZE: u64 = 0x4008_7703;
        assert_eq!(ioctl(&mut p, ASHMEM_SET_SIZE, 4096), err(Errno::ENOTTY));
        // An unnamed one has an empty name.
        let unnamed = created(memfd(&mut p, scratch, b"", 0));
        assert_eq!(
            call(&mut p, nr::IOCTL, [unnamed, ASHMEM_GET_NAME, name]),
            ret(0)
        );
        p.mm.read_user(name, &mut got[..1]).unwrap();
        assert_eq!(got[0], 0);
    }

    #[test]
    fn other_files_are_not_ashmem() {
        let (mut p, _) = process();
        let mut dir = std::env::temp_dir();
        dir.push(format!("budwood-ashmem-{}", std::process::id()));
        std::fs::write(&dir, b"x").unwrap();
        let file = OpenFile::from_host_path(b"/x", &dir).unwrap();
        std::fs::remove_file(&dir).unwrap();
        let fd = p.fds.insert(Arc::new(file.into()), false).unwrap() as u64;
        assert!(matches!(
            call(&mut p, nr::IOCTL, [fd, ASHMEM_GET_SIZE, 0]),
            Err(SyscallError::Unsupported(_))
        ));
        assert!(is_ashmem_request(ASHMEM_GET_NAME));
        assert!(!is_ashmem_request(0x5401));
        assert!(!is_ashmem_request(0x7700_0000));
    }
}
