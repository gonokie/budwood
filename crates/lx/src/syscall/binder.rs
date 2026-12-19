//! Binder's system calls: opening a device, its ioctls, and mapping its
//! receive buffer. The devices and their processes live in
//! [`crate::binder`].

use std::sync::Arc;

use super::fs::{AT_FDCWD, dirfd_arg};
use super::socket::lexical_path;
use super::thread::{Block, Resume};
use super::{SysError, SyscallResult};
use crate::binder::{Binder, PROTOCOL_VERSION};
use crate::errno::Errno;
use crate::fs::{Description, OpenFlags};
use crate::mm::Placement;
use crate::process::Process;
use crate::vma::{ForkChange, Prot};
use crate::wait::{WaitEnd, Waiter};

/// `_IOWR('b', 1, struct binder_write_read)`.
const BINDER_WRITE_READ: u64 = 0xc030_6201;
/// `_IOW('b', 5, __u32)`.
const BINDER_SET_MAX_THREADS: u64 = 0x4004_6205;
/// `_IOW('b', 7, __s32)`.
const BINDER_SET_CONTEXT_MGR: u64 = 0x4004_6207;
/// `_IOW('b', 8, __s32)`.
const BINDER_THREAD_EXIT: u64 = 0x4004_6208;
/// `_IOWR('b', 9, struct binder_version)`.
const BINDER_VERSION: u64 = 0xc004_6209;
/// `_IOW('b', 13, struct flat_binder_object)`.
const BINDER_SET_CONTEXT_MGR_EXT: u64 = 0x4018_620d;
/// `_IOW('b', 16, __u32)`.
const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u64 = 0x4004_6210;
/// `_IOWR('b', 17, struct binder_extended_error)`.
const BINDER_GET_EXTENDED_ERROR: u64 = 0xc00c_6211;

/// `BC_REGISTER_LOOPER`: a thread the driver asked for joins the pool.
const BC_REGISTER_LOOPER: u32 = 0x630b;
/// `BC_ENTER_LOOPER`: a thread the process made itself joins the pool.
const BC_ENTER_LOOPER: u32 = 0x630c;
/// `BC_EXIT_LOOPER`: the thread leaves the pool.
const BC_EXIT_LOOPER: u32 = 0x630d;

/// `BR_OK`.
const BR_OK: u32 = 0x7201;

/// `O_CREAT | O_EXCL`: a new file, which a device is not.
const CREATE_NEW: u32 = OpenFlags::CREAT | OpenFlags::EXCL;
/// `BR_NOOP`, which starts every read.
const BR_NOOP: u32 = 0x720c;

/// `struct binder_write_read`: what to send, and room for what comes back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct WriteRead {
    write_size: u64,
    write_consumed: u64,
    write_buffer: u64,
    read_size: u64,
    read_consumed: u64,
    read_buffer: u64,
}

impl WriteRead {
    const SIZE: usize = 48;

    fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        let &[w0, w1, w2, r0, r1, r2] = bytes.as_chunks::<8>().0 else {
            unreachable!("48 bytes are six fields");
        };
        Self {
            write_size: u64::from_le_bytes(w0),
            write_consumed: u64::from_le_bytes(w1),
            write_buffer: u64::from_le_bytes(w2),
            read_size: u64::from_le_bytes(r0),
            read_consumed: u64::from_le_bytes(r1),
            read_buffer: u64::from_le_bytes(r2),
        }
    }

    fn to_bytes(self) -> [u8; Self::SIZE] {
        let fields = [
            self.write_size,
            self.write_consumed,
            self.write_buffer,
            self.read_size,
            self.read_consumed,
            self.read_buffer,
        ];
        let mut bytes = [0; Self::SIZE];
        for (chunk, field) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            *chunk = field.to_le_bytes();
        }
        bytes
    }
}

impl Process {
    /// Opens `path` if it names a Binder device, as `openat` with `flags`,
    /// and returns the descriptor; `None` if it names none.
    pub(super) fn open_binder(
        &mut self,
        dirfd: u64,
        path: &[u8],
        flags: OpenFlags,
    ) -> Result<Option<u64>, SysError> {
        if !path.starts_with(b"/") && dirfd_arg(dirfd) != AT_FDCWD {
            return Ok(None);
        }
        let path = lexical_path(self.cwd(), path);
        let Some(context) = self.kernel().binder_device(&path) else {
            return Ok(None);
        };
        if flags.has(OpenFlags::DIRECTORY) {
            return Err(Errno::ENOTDIR.into());
        }
        if flags.has(CREATE_NEW) {
            return Err(Errno::EEXIST.into());
        }
        let binder = Binder::open(&context, self.ids().pid);
        let file = Description::binder(binder, flags.0);
        let fd = self
            .fds
            .insert(Arc::new(file), flags.has(OpenFlags::CLOEXEC))?;
        Ok(Some(fd as u64))
    }

    /// `ioctl(fd, request, arg)` on the Binder device open as `file`.
    pub(super) fn binder_ioctl(
        &mut self,
        file: Arc<Description>,
        request: u64,
        arg: u64,
    ) -> Result<SyscallResult, SysError> {
        let Some(crate::fs::Object::Binder(binder)) = file.object_ref() else {
            unreachable!("a Binder device");
        };
        match request {
            BINDER_WRITE_READ => {
                let mut bytes = [0; WriteRead::SIZE];
                self.mm.read_user(arg, &mut bytes)?;
                return self.binder_write_read(file, arg, WriteRead::from_bytes(&bytes));
            }
            BINDER_VERSION => self.mm.write_user(arg, &PROTOCOL_VERSION.to_le_bytes())?,
            // How many threads the driver may ask for, and whether it warns
            // of a flood of one-way calls: they matter once there are calls
            // to hand out (#136), and are only read for now.
            BINDER_SET_MAX_THREADS | BINDER_ENABLE_ONEWAY_SPAM_DETECTION => {
                self.mm.read_user(arg, &mut [0; 4])?;
            }
            BINDER_SET_CONTEXT_MGR => binder.become_manager(self.ids().uid)?,
            BINDER_SET_CONTEXT_MGR_EXT => {
                // The manager's own object: its address and flags matter
                // once others call it (#136).
                self.mm.read_user(arg, &mut [0; 24])?;
                binder.become_manager(self.ids().uid)?;
            }
            // The thread's state goes; nothing is kept per thread yet.
            BINDER_THREAD_EXIT => {}
            BINDER_GET_EXTENDED_ERROR => {
                // No error to explain: ID 0, the last command `BR_OK`.
                let mut error = [0; 12];
                error[4..8].copy_from_slice(&BR_OK.to_le_bytes());
                self.mm.write_user(arg, &error)?;
            }
            other => {
                return Err(SysError::Unsupported(format!(
                    "Binder ioctl request {other:#x}"
                )));
            }
        }
        Ok(SyscallResult::Return(0))
    }

    /// `BINDER_WRITE_READ`: carries out the commands in the write buffer,
    /// then reads what was sent to the thread. Either way, `bwr` goes back
    /// to `arg` with how much was consumed.
    fn binder_write_read(
        &mut self,
        file: Arc<Description>,
        arg: u64,
        mut bwr: WriteRead,
    ) -> Result<SyscallResult, SysError> {
        while bwr.write_consumed < bwr.write_size {
            let mut command = [0; 4];
            let at = bwr.write_buffer.wrapping_add(bwr.write_consumed);
            if let Err(errno) = self.mm.read_user(at, &mut command) {
                self.put_write_read(arg, bwr)?;
                return Err(errno.into());
            }
            match u32::from_le_bytes(command) {
                // Threads join and leave the pool; the pool matters once
                // there are calls to hand out (#136).
                BC_REGISTER_LOOPER | BC_ENTER_LOOPER | BC_EXIT_LOOPER => {}
                other => {
                    return Err(SysError::Unsupported(format!("Binder command {other:#x}")));
                }
            }
            bwr.write_consumed += 4;
        }
        if bwr.read_size == 0 {
            self.put_write_read(arg, bwr)?;
            return Ok(SyscallResult::Return(0));
        }
        self.binder_read(file, arg, bwr)
    }

    /// Reads what was sent to the thread into the read buffer of `bwr`,
    /// waiting for it unless the device is non-blocking. Nothing is sent
    /// to a Binder process until transactions (#136), so a read waits
    /// until a signal comes (`EINTR`, as on Linux), or fails with `EAGAIN`.
    fn binder_read(
        &mut self,
        file: Arc<Description>,
        arg: u64,
        bwr: WriteRead,
    ) -> Result<SyscallResult, SysError> {
        // Like Linux, it starts the buffer with `BR_NOOP` without counting
        // it as read until something follows.
        if bwr.read_consumed == 0
            && let Err(errno) = self.mm.write_user(bwr.read_buffer, &BR_NOOP.to_le_bytes())
        {
            self.put_write_read(arg, bwr)?;
            return Err(errno.into());
        }
        if file.is_nonblocking() {
            self.put_write_read(arg, bwr)?;
            return Err(Errno::EAGAIN.into());
        }
        if self.has_deliverable_signal() {
            self.put_write_read(arg, bwr)?;
            return Err(Errno::EINTR.into());
        }
        let waiter = Arc::new(Waiter::new());
        self.block_on(&waiter);
        let resume: Resume = Box::new(move |p, end| match end {
            WaitEnd::Woken => p.binder_read(file, arg, bwr),
            WaitEnd::TimedOut | WaitEnd::Interrupted => {
                p.put_write_read(arg, bwr)?;
                Err(Errno::EINTR.into())
            }
        });
        Ok(SyscallResult::Block(Block::for_retry(waiter, None, resume)))
    }

    fn put_write_read(&mut self, arg: u64, bwr: WriteRead) -> Result<(), Errno> {
        self.mm.write_user(arg, &bwr.to_bytes())
    }

    /// `mmap` of the Binder device `binder`: its receive buffer, shared
    /// host memory the guest may only read, and which a forked child does
    /// not inherit.
    pub(super) fn map_binder(
        &mut self,
        binder: &Binder,
        placement: Placement,
        len: u64,
        prot: Prot,
    ) -> Result<u64, SysError> {
        if prot.write {
            return Err(Errno::EPERM.into());
        }
        binder.check_map(self.ids().pid)?;
        let buffer = crate::fs::OpenFile::shared_anonymous(len)?;
        let addr = self
            .mm
            .map_shared(placement, len, prot, Arc::new(buffer), 0, false)?;
        self.mm.advise_fork(addr, len, ForkChange::DontFork)?;
        binder.set_mapped();
        Ok(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::PAGE_SIZE;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};

    const O_RDWR: u64 = 2;
    const O_NONBLOCK: u64 = OpenFlags::NONBLOCK as u64;
    const PROT_READ: u64 = 1;
    const PROT_WRITE: u64 = 2;
    const MAP_PRIVATE: u64 = 0x02;
    const AT_FDCWD: u64 = (-100i64).cast_unsigned();
    /// Where tests put paths and structures in the scratch mapping.
    const BWR: u64 = PAGE_SIZE;
    const WRITE: u64 = 2 * PAGE_SIZE;
    const READ: u64 = 3 * PAGE_SIZE;

    fn open(p: &mut Process, scratch: u64, path: &[u8], flags: u64) -> u64 {
        let mut name = path.to_vec();
        name.push(0);
        p.mm.write_user(scratch, &name).unwrap();
        match p.syscall(nr::OPENAT, [AT_FDCWD, scratch, flags, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) => fd,
            other => panic!("openat: {other:?}"),
        }
    }

    fn ioctl(p: &mut Process, fd: u64, request: u64, arg: u64) -> Result<u64, Errno> {
        match p.syscall(nr::IOCTL, [fd, request, arg, 0, 0, 0]) {
            Ok(SyscallResult::Return(value)) => match Errno::from_syscall_return(value) {
                Some(errno) => Err(errno),
                None => Ok(value),
            },
            other => panic!("ioctl: {other:?}"),
        }
    }

    fn u32_at(p: &mut Process, at: u64) -> u32 {
        let mut bytes = [0; 4];
        p.mm.read_user(at, &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    }

    fn bwr_at(p: &mut Process, at: u64) -> WriteRead {
        let mut bytes = [0; WriteRead::SIZE];
        p.mm.read_user(at, &mut bytes).unwrap();
        WriteRead::from_bytes(&bytes)
    }

    /// Puts `commands` in the write buffer and a `WriteRead` sending them
    /// with `read_size` bytes to read, and returns its address.
    fn write_read(p: &mut Process, scratch: u64, commands: &[u32], read_size: u64) -> u64 {
        let bytes: Vec<u8> = commands.iter().flat_map(|c| c.to_le_bytes()).collect();
        p.mm.write_user(scratch + WRITE, &bytes).unwrap();
        let bwr = WriteRead {
            write_size: bytes.len() as u64,
            write_buffer: scratch + WRITE,
            read_size,
            read_buffer: scratch + READ,
            ..WriteRead::default()
        };
        p.mm.write_user(scratch + BWR, &bwr.to_bytes()).unwrap();
        scratch + BWR
    }

    #[test]
    fn the_device_opens_by_any_path_to_it() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        let file = Arc::clone(p.fds.get(to_fd(fd)).unwrap());
        assert_eq!(file.path(), b"/dev/binder");
        assert_eq!(file.read(&mut [0; 4]), Err(Errno::EINVAL));
        assert_eq!(file.write(b"x", false), Err(Errno::EINVAL));
        assert_eq!(file.poll(), 0, "nothing sent to it");
        let relative = open(&mut p, scratch, b"dev/../dev/./binder", O_RDWR);
        assert!(p.fds.get(to_fd(relative)).unwrap().object_ref().is_some());
        // Android's `/dev/binder`: a character device open to everyone.
        let stat = file.stat(p.root().ids()).unwrap();
        let mode = u32::from_le_bytes(stat[16..20].try_into().unwrap());
        assert_eq!(mode, 0o020_666);
        // An absolute path needs no directory; a relative one is the
        // directory's.
        p.mm.write_user(scratch, b"/\0").unwrap();
        let Ok(SyscallResult::Return(root)) =
            p.syscall(nr::OPENAT, [AT_FDCWD, scratch, 0, 0, 0, 0])
        else {
            panic!("opened /");
        };
        p.mm.write_user(scratch, b"/dev/binder\0").unwrap();
        let Ok(SyscallResult::Return(absolute)) =
            p.syscall(nr::OPENAT, [root, scratch, O_RDWR, 0, 0, 0])
        else {
            panic!("opened");
        };
        assert!(p.fds.get(to_fd(absolute)).unwrap().object_ref().is_some());
        p.mm.write_user(scratch, b"binder\0").unwrap();
        let in_root = p.syscall(nr::OPENAT, [root, scratch, O_RDWR, 0, 0, 0]);
        assert_eq!(
            in_root,
            err(Errno::ENOENT),
            "the root's own, not the device"
        );
        let directory = OpenFlags::DIRECTORY as u64;
        p.mm.write_user(scratch, b"/dev/binder\0").unwrap();
        let excl = (OpenFlags::CREAT | OpenFlags::EXCL) as u64;
        for (flags, errno) in [(directory, Errno::ENOTDIR), (excl, Errno::EEXIST)] {
            assert_eq!(
                p.syscall(nr::OPENAT, [AT_FDCWD, scratch, flags, 0, 0, 0]),
                err(errno)
            );
        }
    }

    fn to_fd(fd: u64) -> usize {
        usize::try_from(fd).unwrap()
    }

    #[test]
    fn version_settings_and_extended_errors() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        assert_eq!(ioctl(&mut p, fd, BINDER_VERSION, scratch), Ok(0));
        assert_eq!(u32_at(&mut p, scratch), 8);
        p.mm.write_user(scratch, &15u32.to_le_bytes()).unwrap();
        assert_eq!(ioctl(&mut p, fd, BINDER_SET_MAX_THREADS, scratch), Ok(0));
        let spam = BINDER_ENABLE_ONEWAY_SPAM_DETECTION;
        assert_eq!(ioctl(&mut p, fd, spam, scratch), Ok(0));
        for request in [BINDER_VERSION, BINDER_SET_MAX_THREADS, spam] {
            assert_eq!(ioctl(&mut p, fd, request, 8), Err(Errno::EFAULT));
        }
        assert_eq!(ioctl(&mut p, fd, BINDER_THREAD_EXIT, 0), Ok(0));
        p.mm.write_user(scratch, &[0xff; 12]).unwrap();
        assert_eq!(ioctl(&mut p, fd, BINDER_GET_EXTENDED_ERROR, scratch), Ok(0));
        assert_eq!(
            [0, 4, 8].map(|at| u32_at(&mut p, scratch + at)),
            [0, BR_OK, 0]
        );
        assert_eq!(
            p.syscall(nr::IOCTL, [fd, 0xc018_620c, scratch, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "Binder ioctl request 0xc018620c".into()
            )),
            "BINDER_GET_NODE_INFO_FOR_REF, not there yet"
        );
        // Descriptor flags still work as for any file.
        assert_eq!(ioctl(&mut p, fd, 0x5451, 0), Ok(0), "FIOCLEX");
    }

    #[test]
    fn one_context_manager() {
        let (mut p, scratch) = process();
        let manager = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        let other = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        let ext = BINDER_SET_CONTEXT_MGR_EXT;
        assert_eq!(ioctl(&mut p, manager, ext, 8), Err(Errno::EFAULT));
        assert_eq!(ioctl(&mut p, manager, ext, scratch), Ok(0));
        assert_eq!(
            ioctl(&mut p, other, BINDER_SET_CONTEXT_MGR, 0),
            Err(Errno::EBUSY)
        );
        assert_eq!(p.syscall(nr::CLOSE, [manager, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(ioctl(&mut p, other, BINDER_SET_CONTEXT_MGR, 0), Ok(0));
    }

    #[test]
    fn the_receive_buffer_is_mapped_once_and_read_only() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        let len = 64 * PAGE_SIZE;
        let map =
            |p: &mut Process, prot: u64| p.syscall(nr::MMAP, [0, len, prot, MAP_PRIVATE, fd, 0]);
        assert_eq!(map(&mut p, PROT_READ | PROT_WRITE), err(Errno::EPERM));
        let Ok(SyscallResult::Return(addr)) = map(&mut p, PROT_READ) else {
            panic!("mapped");
        };
        assert_eq!(u32_at(&mut p, addr + len - 4), 0);
        assert_eq!(map(&mut p, PROT_READ), err(Errno::EBUSY), "only once");
        assert_eq!(
            p.syscall(
                nr::MPROTECT,
                [addr, PAGE_SIZE, PROT_READ | PROT_WRITE, 0, 0, 0]
            ),
            err(Errno::EACCES),
            "never writable"
        );
    }

    #[test]
    fn looper_commands_and_a_read_with_nothing_to_read() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR | O_NONBLOCK);
        let commands = [BC_ENTER_LOOPER, BC_REGISTER_LOOPER, BC_EXIT_LOOPER];
        // Only writing: every command is consumed.
        let bwr = write_read(&mut p, scratch, &commands, 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        let done = bwr_at(&mut p, bwr);
        assert_eq!((done.write_consumed, done.read_consumed), (12, 0));
        // Reading too, from a non-blocking device: `BR_NOOP` is put down
        // but not counted, and the call fails with `EAGAIN`.
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
        p.mm.write_user(scratch + READ, &[0xff; 4]).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EAGAIN)
        );
        assert_eq!(u32_at(&mut p, scratch + READ), BR_NOOP);
        let done = bwr_at(&mut p, bwr);
        assert_eq!((done.write_consumed, done.read_consumed), (4, 0));
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, 8), Err(Errno::EFAULT));
    }

    #[test]
    fn bad_buffers_and_commands_not_there_yet() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR | O_NONBLOCK);
        // A write buffer that ends in unmapped memory: what came before
        // it counts.
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 0);
        let mut sent = bwr_at(&mut p, bwr);
        sent.write_buffer = scratch + 16 * PAGE_SIZE - 4;
        sent.write_size = 8;
        p.mm.write_user(scratch + 16 * PAGE_SIZE - 4, &BC_ENTER_LOOPER.to_le_bytes())
            .unwrap();
        p.mm.write_user(bwr, &sent.to_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EFAULT)
        );
        assert_eq!(bwr_at(&mut p, bwr).write_consumed, 4);
        // A read buffer in unmapped memory.
        let bwr = write_read(&mut p, scratch, &[], 4);
        let mut sent = bwr_at(&mut p, bwr);
        sent.read_buffer = 8;
        p.mm.write_user(bwr, &sent.to_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EFAULT)
        );
        // `BC_TRANSACTION`, for #136.
        let bwr = write_read(&mut p, scratch, &[0x4040_6300], 0);
        assert_eq!(
            p.syscall(nr::IOCTL, [fd, BINDER_WRITE_READ, bwr, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "Binder command 0x40406300".into()
            ))
        );
    }

    #[test]
    fn a_blocking_read_waits_until_a_signal() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::IOCTL, [fd, BINDER_WRITE_READ, bwr, 0, 0, 0])
        else {
            panic!("blocks");
        };
        assert_eq!(block.deadline(), None);
        assert_eq!(block.waiter().ended(), None);
        let result = p.finish_block(&block, WaitEnd::Interrupted);
        assert_eq!(
            result,
            SyscallResult::Return(Errno::EINTR.as_syscall_return())
        );
        let done = bwr_at(&mut p, bwr);
        assert_eq!((done.write_consumed, done.read_consumed), (4, 0));
    }
}
