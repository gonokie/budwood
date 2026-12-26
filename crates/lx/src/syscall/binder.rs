//! Binder's system calls: opening a device, its ioctls, and mapping its
//! receive buffer. The devices and their processes live in
//! [`crate::binder`].

use std::sync::Arc;
use std::time::Duration;

use super::fs::{AT_FDCWD, dirfd_arg};
use super::socket::lexical_path;
use super::thread::{Block, Resume};
use super::{SysError, SysResult, SyscallResult};
use crate::binder::freeze::{Freeze, frozen_info};
use crate::binder::objects::RefChange;
use crate::binder::{
    BR_NOOP, BR_SPAWN_LOOPER, BUFFER_MAX, Binder, Looper, PROTOCOL_VERSION, Payload, Sender,
    TransactionData,
};
use crate::errno::Errno;
use crate::fs::{Description, Object, OpenFlags};
use crate::layout::to_usize;
use crate::mm::Placement;
use crate::process::Process;
use crate::vendor::Rest;
use crate::vma::{Access, ForkChange, Prot};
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
/// `_IOWR('b', 12, struct binder_node_info_for_ref)`.
const BINDER_GET_NODE_INFO_FOR_REF: u64 = 0xc018_620c;
/// `_IOW('b', 14, struct binder_freeze_info)`.
const BINDER_FREEZE: u64 = 0x400c_620e;
/// `_IOWR('b', 15, struct binder_frozen_status_info)`.
const BINDER_GET_FROZEN_INFO: u64 = 0xc00c_620f;
/// `_IOWR('b', 17, struct binder_extended_error)`.
const BINDER_GET_EXTENDED_ERROR: u64 = 0xc00c_6211;

/// `BC_TRANSACTION`: a call.
const BC_TRANSACTION: u32 = 0x4040_6300;
/// `BC_REPLY`: the reply to the call the thread serves.
const BC_REPLY: u32 = 0x4040_6301;
/// `BC_TRANSACTION_SG`: a call with buffer objects, and the room they take
/// after it.
const BC_TRANSACTION_SG: u32 = 0x4048_6311;
/// `BC_REPLY_SG`: a reply with buffer objects.
const BC_REPLY_SG: u32 = 0x4048_6312;
/// `BC_FREE_BUFFER`: a received buffer is done with.
const BC_FREE_BUFFER: u32 = 0x4008_6303;
/// `BC_INCREFS`: a weak count on a reference, by handle.
const BC_INCREFS: u32 = 0x4004_6304;
/// `BC_ACQUIRE`: a strong count.
const BC_ACQUIRE: u32 = 0x4004_6305;
/// `BC_RELEASE`: one strong count less.
const BC_RELEASE: u32 = 0x4004_6306;
/// `BC_DECREFS`: one weak count less.
const BC_DECREFS: u32 = 0x4004_6307;
/// `BC_INCREFS_DONE`: the answer to `BR_INCREFS`, by node.
const BC_INCREFS_DONE: u32 = 0x4010_6308;
/// `BC_ACQUIRE_DONE`: the answer to `BR_ACQUIRE`.
const BC_ACQUIRE_DONE: u32 = 0x4010_6309;
/// `BC_REQUEST_DEATH_NOTIFICATION`: a handle, then a cookie (packed).
const BC_REQUEST_DEATH_NOTIFICATION: u32 = 0x400c_630e;
/// `BC_CLEAR_DEATH_NOTIFICATION`: the same.
const BC_CLEAR_DEATH_NOTIFICATION: u32 = 0x400c_630f;
/// `BC_DEAD_BINDER_DONE`: the answer to `BR_DEAD_BINDER`, by cookie.
const BC_DEAD_BINDER_DONE: u32 = 0x4008_6310;
/// `BC_REGISTER_LOOPER`: a thread the driver asked for joins the pool.
const BC_REGISTER_LOOPER: u32 = 0x630b;
/// `BC_ENTER_LOOPER`: a thread the process made itself joins the pool.
const BC_ENTER_LOOPER: u32 = 0x630c;
/// `BC_EXIT_LOOPER`: the thread leaves the pool.
const BC_EXIT_LOOPER: u32 = 0x630d;

/// `O_CREAT | O_EXCL`: a new file, which a device is not.
pub(super) const CREATE_NEW: u32 = OpenFlags::CREAT | OpenFlags::EXCL;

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

/// A transaction's data, its objects' offsets, and the contents of the
/// buffers its buffer objects point to, as read from the sender.
type ReadPayload = (Vec<u8>, Vec<u64>, Vec<Vec<u8>>);

impl Process {
    /// Whether `path`, from `dirfd`, names a Binder device.
    pub(super) fn is_binder_device(&self, dirfd: u64, path: &[u8]) -> bool {
        (path.starts_with(b"/") || dirfd_arg(dirfd) == AT_FDCWD)
            && crate::binder::DEVICES.contains(&lexical_path(self.cwd(), path).as_slice())
    }

    /// Whether `path`, from `dirfd`, names the heap for shared buffers.
    pub(super) fn is_dma_heap(&self, dirfd: u64, path: &[u8]) -> bool {
        (path.starts_with(b"/") || dirfd_arg(dirfd) == AT_FDCWD)
            && lexical_path(self.cwd(), path) == super::DMA_HEAP
    }

    /// Opens `path` if it names a Binder or input device, or the heap for
    /// shared buffers, as `openat` with
    /// `flags`, and returns the descriptor; `None` if it names none.
    pub(super) fn open_device(
        &mut self,
        dirfd: u64,
        path: &[u8],
        flags: OpenFlags,
    ) -> Result<Option<u64>, SysError> {
        if !path.starts_with(b"/") && dirfd_arg(dirfd) != AT_FDCWD {
            return Ok(None);
        }
        let path = lexical_path(self.cwd(), path);
        let binder = self.kernel().binder_device(&path);
        let input = self.kernel().input_device(&path);
        let heap = path == super::DMA_HEAP;
        if binder.is_none() && input.is_none() && !heap {
            return Ok(None);
        }
        if flags.has(OpenFlags::DIRECTORY) {
            return Err(Errno::ENOTDIR.into());
        }
        if flags.has(CREATE_NEW) {
            return Err(Errno::EEXIST.into());
        }
        let file = match (binder, input) {
            (Some(context), _) => {
                let binder = Binder::open(&context, self.ids().pid);
                Description::binder(binder, flags.0)
            }
            (None, Some(device)) => Description::input(device.open(), flags.0),
            (None, None) => Description::special(Object::DmaHeap, flags.0),
        };
        let fd = self
            .fds
            .insert(Arc::new(file), flags.has(OpenFlags::CLOEXEC))?;
        Ok(Some(fd as u64))
    }

    /// `ioctl(fd, request, arg)` on the input device `device`. The request
    /// says how large its argument is.
    pub(super) fn input_ioctl(
        &mut self,
        device: &crate::input::Handle,
        request: u64,
        arg: u64,
    ) -> SysResult {
        let mut given = vec![0; usize::try_from(request >> 16 & 0x3fff).expect("small")];
        self.mm.read_user(arg, &mut given)?;
        let (returned, out) = device.ioctl(request, &given)?;
        self.mm.write_user(arg, &out)?;
        Ok(returned)
    }

    /// `ioctl(fd, request, arg)` on the Binder device open as `file`.
    pub(super) fn binder_ioctl(
        &mut self,
        file: Arc<Description>,
        request: u64,
        arg: u64,
    ) -> Result<SyscallResult, SysError> {
        let binder = binder_of(&file);
        let tid = self.current_tid();
        match request {
            BINDER_WRITE_READ => {
                let mut bytes = [0; WriteRead::SIZE];
                self.mm.read_user(arg, &mut bytes)?;
                return self.binder_write_read(file, arg, WriteRead::from_bytes(&bytes));
            }
            BINDER_VERSION => self.mm.write_user(arg, &PROTOCOL_VERSION.to_le_bytes())?,
            BINDER_SET_MAX_THREADS => {
                let mut max = [0; 4];
                self.mm.read_user(arg, &mut max)?;
                binder.set_max_threads(u32::from_le_bytes(max));
            }
            // Whether the driver warns of a flood of one-way calls, which
            // it does not.
            BINDER_ENABLE_ONEWAY_SPAM_DETECTION => self.mm.read_user(arg, &mut [0; 4])?,
            BINDER_SET_CONTEXT_MGR => {
                binder.become_manager(self.credentials().uid.effective, 0, 0, 0)?;
            }
            BINDER_SET_CONTEXT_MGR_EXT => {
                // The manager's own `flat_binder_object`: its type and
                // flags, then its address and cookie.
                let mut object = [0; 24];
                self.mm.read_user(arg, &mut object)?;
                let flags = u32::from_le_bytes(object[4..8].try_into().expect("four bytes"));
                let (ptr, cookie) = (u64_at(&object, 8), u64_at(&object, 16));
                binder.become_manager(self.credentials().uid.effective, ptr, cookie, flags)?;
            }
            BINDER_GET_NODE_INFO_FOR_REF => {
                // A handle, then counts and room that must be zero.
                let mut info = [0; 24];
                self.mm.read_user(arg, &mut info)?;
                if info[4..].iter().any(|&b| b != 0) {
                    return Err(Errno::EINVAL.into());
                }
                let handle = u32::from_le_bytes(info[0..4].try_into().expect("four bytes"));
                let (strong, weak) = binder.node_info(handle)?;
                info[4..8].copy_from_slice(&strong.to_le_bytes());
                info[8..12].copy_from_slice(&weak.to_le_bytes());
                self.mm.write_user(arg, &info)?;
            }
            BINDER_THREAD_EXIT => {
                binder.thread_exit(tid);
                return Ok(SyscallResult::Return(0));
            }
            BINDER_GET_EXTENDED_ERROR => {
                let error = binder.take_extended_error(tid);
                let mut bytes = [0; 12];
                bytes[0..4].copy_from_slice(&error.id.to_le_bytes());
                bytes[4..8].copy_from_slice(&error.command.to_le_bytes());
                bytes[8..12].copy_from_slice(&error.param.to_le_bytes());
                self.mm.write_user(arg, &bytes)?;
            }
            BINDER_FREEZE => {
                // The process, whether to freeze it, and for how many
                // milliseconds to wait for its calls to end.
                let [pid, enable, limit] = self.read_three(arg)?;
                let devices = self.kernel().binder_devices();
                if enable != 0 {
                    let limit = Duration::from_millis(limit.into());
                    let freeze = Freeze::start(devices, pid, limit)?;
                    return Ok(SyscallResult::Wait(Rest(Arc::new(freeze))));
                }
                Freeze::undo(&devices, pid)?;
            }
            BINDER_GET_FROZEN_INFO => {
                let [pid, ..] = self.read_three(arg)?;
                let info = frozen_info(&self.kernel().binder_devices(), pid)?;
                let told = [pid, info.sync, info.oneway].map(u32::to_le_bytes);
                self.mm.write_user(arg, &told.concat())?;
            }
            other => {
                return Err(SysError::Unsupported(format!(
                    "Binder ioctl request {other:#x}"
                )));
            }
        }
        binder.seen(tid);
        Ok(SyscallResult::Return(0))
    }

    /// The three 32-bit fields at `addr`.
    fn read_three(&mut self, addr: u64) -> Result<[u32; 3], Errno> {
        let mut bytes = [0; 12];
        self.mm.read_user(addr, &mut bytes)?;
        let words = bytes.as_chunks::<4>().0;
        Ok([0, 1, 2].map(|i| u32::from_le_bytes(words[i])))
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
            let at = bwr.write_buffer.wrapping_add(bwr.write_consumed);
            match self.binder_command(&file, at) {
                Ok(len) => bwr.write_consumed += len,
                Err(SysError::Errno(errno)) => {
                    // As on Linux, a write that fails reads nothing.
                    bwr.read_consumed = 0;
                    self.put_write_read(arg, bwr)?;
                    return Err(errno.into());
                }
                Err(other) => return Err(other),
            }
        }
        if bwr.read_size == 0 {
            binder_of(&file).seen(self.current_tid());
            self.put_write_read(arg, bwr)?;
            return Ok(SyscallResult::Return(0));
        }
        self.binder_read(file, arg, bwr)
    }

    /// Carries out the Binder command at `at`: its length, with what it
    /// takes.
    fn binder_command(&mut self, file: &Description, at: u64) -> Result<u64, SysError> {
        let binder = binder_of(file);
        let tid = self.current_tid();
        let mut command = [0; 4];
        self.mm.read_user(at, &mut command)?;
        let command = u32::from_le_bytes(command);
        let args = at.wrapping_add(4);
        match command {
            BC_TRANSACTION | BC_REPLY | BC_TRANSACTION_SG | BC_REPLY_SG => {
                let scatter = matches!(command, BC_TRANSACTION_SG | BC_REPLY_SG);
                let mut tr = [0; TransactionData::SIZE + 8];
                let len = if scatter {
                    tr.len()
                } else {
                    TransactionData::SIZE
                };
                self.mm.read_user(args, &mut tr[..len])?;
                let (tr, buffers_size) = tr.split_at(TransactionData::SIZE);
                let tr = TransactionData::from_bytes(tr.try_into().expect("its size"));
                let buffers_size = u64::from_le_bytes(buffers_size.try_into().expect("8 bytes"));
                let payload = self.transaction_payload(&tr, buffers_size);
                let ids = self.ids();
                let sender = Sender {
                    tid,
                    pid: ids.pid,
                    euid: self.credentials().uid.effective,
                };
                let fds = &self.fds;
                let files = |fd: u32| fds.get(to_usize(u64::from(fd))).ok().cloned();
                let payload = payload.map(|(data, offsets, buffers)| Payload {
                    data,
                    offsets,
                    buffers,
                    files: &files,
                });
                let reply = matches!(command, BC_REPLY | BC_REPLY_SG);
                binder.transact(sender, &tr, reply, payload);
                Ok(4 + len as u64)
            }
            BC_INCREFS => self.binder_ref(binder, args, RefChange::IncWeak),
            BC_ACQUIRE => self.binder_ref(binder, args, RefChange::IncStrong),
            BC_RELEASE => self.binder_ref(binder, args, RefChange::DecStrong),
            BC_DECREFS => self.binder_ref(binder, args, RefChange::DecWeak),
            BC_INCREFS_DONE => self.binder_node_done(binder, args, false),
            BC_ACQUIRE_DONE => self.binder_node_done(binder, args, true),
            BC_REQUEST_DEATH_NOTIFICATION => {
                let (desc, cookie) = self.handle_cookie(args)?;
                binder.request_death(tid, desc, cookie);
                Ok(16)
            }
            BC_CLEAR_DEATH_NOTIFICATION => {
                let (desc, cookie) = self.handle_cookie(args)?;
                binder.clear_death(tid, desc, cookie);
                Ok(16)
            }
            BC_DEAD_BINDER_DONE => {
                let mut cookie = [0; 8];
                self.mm.read_user(args, &mut cookie)?;
                binder.dead_binder_done(tid, u64::from_le_bytes(cookie));
                Ok(12)
            }
            BC_FREE_BUFFER => {
                let mut addr = [0; 8];
                self.mm.read_user(args, &mut addr)?;
                binder.free_buffer(tid, u64::from_le_bytes(addr));
                Ok(12)
            }
            BC_REGISTER_LOOPER => {
                binder.looper(tid, Looper::Register);
                Ok(4)
            }
            BC_ENTER_LOOPER => {
                binder.looper(tid, Looper::Enter);
                Ok(4)
            }
            BC_EXIT_LOOPER => {
                binder.looper(tid, Looper::Exit);
                Ok(4)
            }
            other => Err(SysError::Unsupported(format!("Binder command {other:#x}"))),
        }
    }

    /// A reference command on the handle at `args`: the bytes it took.
    fn binder_ref(
        &mut self,
        binder: &Binder,
        args: u64,
        change: RefChange,
    ) -> Result<u64, SysError> {
        let mut desc = [0; 4];
        self.mm.read_user(args, &mut desc)?;
        binder.update_ref(u32::from_le_bytes(desc), change);
        Ok(8)
    }

    /// The `struct binder_handle_cookie` at `args`.
    fn handle_cookie(&mut self, args: u64) -> Result<(u32, u64), Errno> {
        let mut bytes = [0; 12];
        self.mm.read_user(args, &mut bytes)?;
        let desc = u32::from_le_bytes(bytes[0..4].try_into().expect("four bytes"));
        Ok((desc, u64_at(&bytes, 4)))
    }

    /// `BC_INCREFS_DONE`, or `BC_ACQUIRE_DONE` if `strong`, for the node at
    /// `args`: the bytes it took.
    fn binder_node_done(
        &mut self,
        binder: &Binder,
        args: u64,
        strong: bool,
    ) -> Result<u64, SysError> {
        let mut node = [0; 16];
        self.mm.read_user(args, &mut node)?;
        binder.node_done(u64_at(&node, 0), u64_at(&node, 8), strong);
        Ok(20)
    }

    /// The data a transaction sends and the offsets of the Binder objects
    /// in it, read from the guest: `ENOSPC` if no receive buffer could hold
    /// them, `EINVAL` for offsets that are not whole.
    fn transaction_payload(
        &mut self,
        tr: &TransactionData,
        buffers_size: u64,
    ) -> Result<ReadPayload, Errno> {
        if tr.data_size > BUFFER_MAX || tr.offsets_size > BUFFER_MAX || buffers_size > BUFFER_MAX {
            return Err(Errno::ENOSPC);
        }
        if !tr.offsets_size.is_multiple_of(8) {
            return Err(Errno::EINVAL);
        }
        let mut data = vec![0; to_usize(tr.data_size)];
        self.mm.read_user(tr.buffer, &mut data)?;
        let mut offsets = vec![0; to_usize(tr.offsets_size)];
        self.mm.read_user(tr.offsets, &mut offsets)?;
        let offsets = offsets
            .as_chunks::<8>()
            .0
            .iter()
            .map(|offset| u64::from_le_bytes(*offset))
            .collect::<Vec<u64>>();
        // The buffers the buffer objects point to, each in the room
        // `BC_*_SG` gave, from a multiple of 8, as Linux copies them. Bad
        // objects fail as the transaction is sent.
        let mut buffers = Vec::new();
        if let Ok(found) = crate::binder::objects::objects(&data, &offsets) {
            let mut room = buffers_size;
            for (addr, len) in crate::binder::objects::buffers(&data, &found) {
                room = len
                    .checked_next_multiple_of(8)
                    .and_then(|taken| room.checked_sub(taken))
                    .ok_or(Errno::EINVAL)?;
                let mut contents = vec![0; to_usize(len)];
                self.mm.read_user(addr, &mut contents)?;
                buffers.push(contents);
            }
        }
        Ok((data, offsets, buffers))
    }

    /// Reads what was sent to the thread into the read buffer of `bwr`,
    /// waiting for it unless the device is non-blocking. A wait ends with
    /// something to read, or with `EINTR` when a signal comes, as on Linux.
    fn binder_read(
        &mut self,
        file: Arc<Description>,
        arg: u64,
        mut bwr: WriteRead,
    ) -> Result<SyscallResult, SysError> {
        let binder = binder_of(&file);
        let first = bwr.read_consumed == 0;
        let room = bwr.read_size.saturating_sub(bwr.read_consumed);
        let Some(at) = bwr.read_buffer.checked_add(bwr.read_consumed) else {
            self.put_write_read(arg, bwr)?;
            return Err(Errno::EFAULT.into());
        };
        if let Err(errno) = self.mm.check_user(at, room, Access::Write) {
            self.put_write_read(arg, bwr)?;
            return Err(errno.into());
        }
        if first && room < 4 {
            self.put_write_read(arg, bwr)?;
            return Err(Errno::EINVAL.into());
        }
        // Like Linux, it starts the buffer with `BR_NOOP` before it waits,
        // counting it as read only with something after it.
        if first && let Err(errno) = self.mm.write_user(bwr.read_buffer, &BR_NOOP.to_le_bytes()) {
            self.put_write_read(arg, bwr)?;
            return Err(errno.into());
        }
        let nonblocking = file.is_nonblocking();
        let signalled = self.has_deliverable_signal();
        let waiter = (!nonblocking && !signalled).then(|| Arc::new(Waiter::new()));
        let tid = self.current_tid();
        let free_fds = self.fds.free_slots();
        let read = match binder.read_for(tid, room, first, free_fds, waiter.as_ref()) {
            Ok(read) => read,
            Err(errno) => {
                self.put_write_read(arg, bwr)?;
                return Err(errno.into());
            }
        };
        if let Some(mut read) = read {
            // The files it carried are the reader's now, closed on exec as
            // on Linux, their descriptors written where the data has them.
            let mut installed = Vec::with_capacity(read.files.len());
            let install = || -> Result<(), Errno> {
                for (addr, file) in read.files {
                    let fd = self.fds.insert(file, true)?;
                    installed.push(fd);
                    binder.put_fd(addr, u32::try_from(fd).map_err(|_| Errno::EMFILE)?)?;
                }
                if read.spawn_looper {
                    read.bytes[..4].copy_from_slice(&BR_SPAWN_LOOPER.to_le_bytes());
                }
                self.mm.write_user(at, &read.bytes)
            };
            if let Err(errno) = install() {
                for fd in installed {
                    let _ = self.fds.close(fd);
                }
                self.put_write_read(arg, bwr)?;
                return Err(errno.into());
            }
            bwr.read_consumed += read.bytes.len() as u64;
            self.put_write_read(arg, bwr)?;
            return Ok(SyscallResult::Return(0));
        }
        let Some(waiter) = waiter else {
            self.put_write_read(arg, bwr)?;
            let errno = if nonblocking {
                Errno::EAGAIN
            } else {
                Errno::EINTR
            };
            return Err(errno.into());
        };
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
        let buffer = Arc::new(crate::fs::OpenFile::shared_anonymous(len)?);
        let addr = self
            .mm
            .map_shared(placement, len, prot, Arc::clone(&buffer) as _, 0, false)?;
        self.mm.advise_fork(addr, len, ForkChange::DontFork)?;
        binder.set_mapped(buffer, addr, len);
        Ok(addr)
    }
}

/// The Binder device open as `file`.
fn binder_of(file: &Description) -> &Binder {
    let Some(Object::Binder(binder)) = file.object_ref() else {
        unreachable!("a Binder device");
    };
    binder
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binder::BR_OK;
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

    /// What call `number` returns.
    fn call(p: &mut Process, number: u64, args: [u64; 6]) -> Result<u64, Errno> {
        match p.syscall(number, args) {
            Ok(SyscallResult::Return(value)) => match Errno::from_syscall_return(value) {
                Some(errno) => Err(errno),
                None => Ok(value),
            },
            other => panic!("call {number}: {other:?}"),
        }
    }

    fn ioctl(p: &mut Process, fd: u64, request: u64, arg: u64) -> Result<u64, Errno> {
        call(p, nr::IOCTL, [fd, request, arg, 0, 0, 0])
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
    fn a_handle_and_cookie_are_packed() {
        let (mut p, scratch) = process();
        let mut bytes = 0x1234_5678u32.to_le_bytes().to_vec();
        bytes.extend(0x1122_3344_5566_7788u64.to_le_bytes());
        bytes.push(0xff);
        p.mm.write_user(scratch, &bytes).unwrap();
        assert_eq!(
            p.handle_cookie(scratch),
            Ok((0x1234_5678, 0x1122_3344_5566_7788))
        );
        assert_eq!(p.handle_cookie(8), Err(Errno::EFAULT));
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
            p.syscall(nr::IOCTL, [fd, 0x400c_620a, scratch, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "Binder ioctl request 0x400c620a".into()
            )),
            "none there is"
        );
        // Freezing it: the process, whether to, and for how long to wait.
        let pid = p.ids().pid;
        let asked = |p: &mut Process, pid: u32, enable: u32, request| {
            let info = [pid, enable, 5].map(u32::to_le_bytes).concat();
            p.mm.write_user(scratch, &info).unwrap();
            p.syscall(nr::IOCTL, [fd, request, scratch, 0, 0, 0])
        };
        match asked(&mut p, pid, 1, BINDER_FREEZE) {
            Ok(SyscallResult::Wait(rest)) => assert_eq!(rest.run(), 0),
            other => panic!("freezing: {other:?}"),
        }
        assert_eq!(asked(&mut p, pid, 7, BINDER_GET_FROZEN_INFO), ret(0));
        let told = [0, 4, 8].map(|at| u32_at(&mut p, scratch + at));
        assert_eq!(told, [pid, 0, 0]);
        assert_eq!(asked(&mut p, pid, 0, BINDER_FREEZE), ret(0));
        for (enable, request) in [
            (0, BINDER_FREEZE),
            (1, BINDER_FREEZE),
            (0, BINDER_GET_FROZEN_INFO),
        ] {
            assert_eq!(asked(&mut p, 9999, enable, request), err(Errno::EINVAL));
        }
        // Node info: its counts must be zero, and it is the manager's.
        let mut info = [0; 24];
        info[4] = 1;
        p.mm.write_user(scratch, &info).unwrap();
        let node_info = BINDER_GET_NODE_INFO_FOR_REF;
        assert_eq!(ioctl(&mut p, fd, node_info, scratch), Err(Errno::EINVAL));
        p.mm.write_user(scratch, &[0; 24]).unwrap();
        assert_eq!(ioctl(&mut p, fd, node_info, scratch), Err(Errno::EPERM));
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
        // The reference commands, on handles and nodes it has not, are
        // taken and ignored.
        let commands = [
            BC_INCREFS,
            0,
            BC_ACQUIRE,
            0,
            BC_RELEASE,
            0,
            BC_DECREFS,
            0,
            BC_INCREFS_DONE,
            0,
            0,
            0,
            0,
            BC_ACQUIRE_DONE,
            0,
            0,
            0,
            0,
            BC_REQUEST_DEATH_NOTIFICATION,
            0,
            0,
            0,
            BC_CLEAR_DEATH_NOTIFICATION,
            0,
            0,
            0,
            BC_DEAD_BINDER_DONE,
            0,
            0,
        ];
        let bwr = write_read(&mut p, scratch, &commands, 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(
            bwr_at(&mut p, bwr).write_consumed,
            4 * commands.len() as u64
        );
        // A command Linux does not have.
        let bwr = write_read(&mut p, scratch, &[0x4048_6399], 0);
        assert_eq!(
            p.syscall(nr::IOCTL, [fd, BINDER_WRITE_READ, bwr, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "Binder command 0x40486399".into()
            ))
        );
    }

    #[test]
    fn a_blocking_read_waits_until_a_signal() {
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        // A new thread's first read returns at once, as on Linux.
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        let done = bwr_at(&mut p, bwr);
        assert_eq!((done.write_consumed, done.read_consumed), (4, 4));
        assert_eq!(u32_at(&mut p, scratch + READ), BR_NOOP);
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

    #[test]
    fn closing_the_device_ends_a_blocking_read() {
        let (mut p, scratch) = process();
        // Closed, and replaced by another file.
        for replace in [false, true] {
            let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
            assert_eq!(ioctl(&mut p, fd, BINDER_SET_MAX_THREADS, scratch), Ok(0));
            let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
            let Ok(SyscallResult::Block(block)) =
                p.syscall(nr::IOCTL, [fd, BINDER_WRITE_READ, bwr, 0, 0, 0])
            else {
                panic!("blocks");
            };
            let closed = if replace {
                p.syscall(nr::DUP3, [0, fd, 0, 0, 0, 0])
            } else {
                p.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0])
            };
            assert_eq!(closed, ret(if replace { fd } else { 0 }));
            let end = block.waiter().ended().expect("woken");
            assert_eq!(p.finish_block(&block, end), SyscallResult::Return(0));
            assert_eq!(bwr_at(&mut p, bwr).read_consumed, 4);
        }
    }

    fn no_files(_: u32) -> Option<Arc<Description>> {
        None
    }

    /// Data with no objects, to send.
    fn plain(data: &[u8]) -> Payload<'static> {
        Payload {
            data: data.to_vec(),
            offsets: Vec::new(),
            buffers: Vec::new(),
            files: &no_files,
        }
    }

    /// The words of `bytes`, to send as commands.
    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect()
    }

    fn transaction(command: u32, tr: &TransactionData) -> Vec<u32> {
        let mut words = words(&tr.to_bytes());
        words.insert(0, command);
        words
    }

    /// A Binder process of the device outside `p`, with its buffer mapped,
    /// and a looper thread 99 that has used it.
    fn outside(p: &Process, pid: u32) -> (Binder, Arc<crate::fs::OpenFile>) {
        let context = p.kernel().binder_device(b"/dev/binder").unwrap();
        let binder = Binder::open(&context, pid);
        let file = Arc::new(crate::fs::OpenFile::shared_anonymous(1 << 16).unwrap());
        binder.set_mapped(Arc::clone(&file), OUTSIDE, 1 << 16);
        binder.looper(99, Looper::Enter);
        binder.seen(99);
        (binder, file)
    }

    const OUTSIDE: u64 = 0x9900_0000;
    const OUTSIDE_THREAD: Sender = Sender {
        tid: 99,
        pid: 99,
        euid: 0,
    };

    fn map_buffer(p: &mut Process, fd: u64) -> u64 {
        match p.syscall(nr::MMAP, [0, 16 * PAGE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0]) {
            Ok(SyscallResult::Return(addr)) => addr,
            other => panic!("mmap: {other:?}"),
        }
    }

    /// The returns read into the read buffer, with a transaction's data.
    fn returns(p: &mut Process, scratch: u64, bwr: u64) -> (Vec<u32>, Option<TransactionData>) {
        let len = bwr_at(p, bwr).read_consumed;
        let mut bytes = vec![0; to_usize(len)];
        p.mm.read_user(scratch + READ, &mut bytes).unwrap();
        let mut commands = Vec::new();
        let mut at = 0;
        let mut tr = None;
        while at < bytes.len() {
            let command = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            commands.push(command);
            at += 4;
            if command == crate::binder::BR_REPLY || command == crate::binder::BR_TRANSACTION {
                tr = Some(TransactionData::from_bytes(
                    bytes[at..at + TransactionData::SIZE].try_into().unwrap(),
                ));
                at += TransactionData::SIZE;
            }
        }
        (commands, tr)
    }

    #[test]
    fn calls_and_replies_through_ioctl() {
        use crate::binder::{BR_FAILED_REPLY, BR_REPLY, BR_TRANSACTION, BR_TRANSACTION_COMPLETE};
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        let buffer = map_buffer(&mut p, fd);
        let (manager, file) = outside(&p, 99);
        manager.become_manager(0, 0, 0, 0).unwrap();
        let data = scratch + 4 * PAGE_SIZE;
        p.mm.write_user(data, b"hello").unwrap();
        let call = TransactionData {
            code: 5,
            data_size: 5,
            buffer: data,
            ..TransactionData::default()
        };
        let ids = p.ids();
        for round in 0..2 {
            let bwr = write_read(&mut p, scratch, &transaction(BC_TRANSACTION, &call), 0);
            assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
            assert_eq!(bwr_at(&mut p, bwr).write_consumed, 68);
            let read = manager.read(99, 1024, true, None).unwrap();
            assert_eq!(read.bytes[4..8], BR_TRANSACTION.to_le_bytes());
            let got = TransactionData::from_bytes(read.bytes[8..72].try_into().unwrap());
            assert_eq!((got.code, got.data_size), (5, 5));
            assert_eq!((got.sender_pid, got.sender_euid), (ids.pid, ids.uid));
            let mut sent = [0; 5];
            file.pread(&mut sent, got.buffer - OUTSIDE).unwrap();
            assert_eq!(&sent, b"hello");
            manager.free_buffer(99, got.buffer);

            // The reply is in the process's own buffer.
            let reply = TransactionData::default();
            manager.transact(OUTSIDE_THREAD, &reply, true, Ok(plain(b"ok")));
            let complete = manager.read(99, 1024, true, None).unwrap().bytes;
            assert_eq!(complete[4..], BR_TRANSACTION_COMPLETE.to_le_bytes());
            let bwr = write_read(&mut p, scratch, &[], 256);
            assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
            let (commands, reply) = returns(&mut p, scratch, bwr);
            assert_eq!(commands, [BR_NOOP, BR_TRANSACTION_COMPLETE, BR_REPLY]);
            let reply = reply.unwrap();
            assert_eq!(
                reply.buffer, buffer,
                "round {round}: freed, then used again"
            );
            let mut got = [0; 2];
            p.mm.read_user(reply.buffer, &mut got).unwrap();
            assert_eq!(&got, b"ok");
            let mut free = vec![BC_FREE_BUFFER];
            free.extend(words(&buffer.to_le_bytes()));
            let bwr = write_read(&mut p, scratch, &free, 0);
            assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
            assert_eq!(bwr_at(&mut p, bwr).write_consumed, 12);
        }

        // What cannot be sent fails, and says why.
        let error = |p: &mut Process| {
            let mut error = [0; 12];
            assert_eq!(
                ioctl(p, fd, BINDER_GET_EXTENDED_ERROR, scratch + BWR),
                Ok(0)
            );
            p.mm.read_user(scratch + BWR, &mut error).unwrap();
            (
                u32_at_bytes(&error, 4),
                i32::from_le_bytes(error[8..12].try_into().unwrap()),
            )
        };
        let bwr = write_read(&mut p, scratch, &transaction(BC_REPLY, &call), 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(
            error(&mut p),
            (BR_FAILED_REPLY, -Errno::EPROTO.get()),
            "no call to answer"
        );
        let mut big = call;
        big.data_size = BUFFER_MAX;
        big.buffer = 0x10;
        let bwr = write_read(&mut p, scratch, &transaction(BC_TRANSACTION, &big), 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(error(&mut p), (BR_FAILED_REPLY, -Errno::EFAULT.get()));
        big.data_size = BUFFER_MAX + 1;
        let bwr = write_read(&mut p, scratch, &transaction(BC_TRANSACTION, &big), 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(error(&mut p), (BR_FAILED_REPLY, -Errno::ENOSPC.get()));
        // Offsets as much as a buffer holds are read, and no more.
        big.data_size = 0;
        big.offsets_size = BUFFER_MAX;
        big.offsets = 0x10;
        let bwr = write_read(&mut p, scratch, &transaction(BC_TRANSACTION, &big), 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(error(&mut p), (BR_FAILED_REPLY, -Errno::EFAULT.get()));
        big.offsets_size = BUFFER_MAX + 8;
        let bwr = write_read(&mut p, scratch, &transaction(BC_TRANSACTION, &big), 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(error(&mut p), (BR_FAILED_REPLY, -Errno::ENOSPC.get()));
        let bwr = write_read(&mut p, scratch, &[], 256);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        let failed = vec![BR_FAILED_REPLY; 5];
        assert_eq!(returns(&mut p, scratch, bwr).0[1..], failed);

        // Offsets that are not whole, then a buffer object without the
        // room for its buffer.
        let mut objects = call;
        objects.offsets_size = 4;
        let bwr = write_read(&mut p, scratch, &transaction(BC_TRANSACTION, &objects), 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(error(&mut p), (BR_FAILED_REPLY, -Errno::EINVAL.get()));
        let offsets = scratch + 5 * PAGE_SIZE;
        // A buffer object for 8 bytes at `data`, with no parent.
        let mut object = vec![0x85, 0x2a, 0x74, 0x70, 0, 0, 0, 0];
        object.extend_from_slice(&data.to_le_bytes());
        object.extend_from_slice(&8u64.to_le_bytes());
        object.resize(40, 0);
        p.mm.write_user(data, &object).unwrap();
        p.mm.write_user(offsets, &0u64.to_le_bytes()).unwrap();
        objects.data_size = 40;
        objects.offsets_size = 8;
        objects.offsets = offsets;
        for (command, room, errno) in [
            (BC_TRANSACTION, None, Some(Errno::EINVAL)),
            (BC_TRANSACTION_SG, Some(4), Some(Errno::EINVAL)),
            (BC_TRANSACTION_SG, Some(BUFFER_MAX + 8), Some(Errno::ENOSPC)),
            // As much room as there may be: sent.
            (BC_TRANSACTION_SG, Some(BUFFER_MAX), None),
        ] {
            let mut words = transaction(command, &objects);
            if let Some(room) = room {
                let room = room.to_le_bytes();
                words.extend([
                    u32::from_le_bytes(room[..4].try_into().unwrap()),
                    u32::from_le_bytes(room[4..].try_into().unwrap()),
                ]);
            }
            let bwr = write_read(&mut p, scratch, &words, 0);
            assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
            assert_eq!(
                bwr_at(&mut p, bwr).write_consumed,
                4 * words.len() as u64,
                "{command:#x}"
            );
            assert_eq!(
                error(&mut p),
                errno.map_or((BR_OK, 0), |errno| (BR_FAILED_REPLY, -errno.get())),
                "{command:#x} {room:?}"
            );
        }
    }

    fn u32_at_bytes(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn a_manager_through_ioctl_serves_its_node_and_is_asked_for_threads() {
        use crate::binder::{BR_TRANSACTION, TF_ONE_WAY};
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR);
        map_buffer(&mut p, fd);
        let object: Vec<u8> = [0x7362_2a85u64, 0x1234, 0x5678]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        p.mm.write_user(scratch + BWR, &object).unwrap();
        let ext = BINDER_SET_CONTEXT_MGR_EXT;
        assert_eq!(ioctl(&mut p, fd, ext, scratch + BWR), Ok(0));
        p.mm.write_user(scratch + BWR, &2u32.to_le_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_SET_MAX_THREADS, scratch + BWR),
            Ok(0)
        );
        let (client, _file) = outside(&p, 77);
        let one_way = TransactionData {
            code: 9,
            flags: TF_ONE_WAY,
            ..TransactionData::default()
        };
        client.transact(OUTSIDE_THREAD, &one_way, false, Ok(plain(b"")));

        // A looper reads the call, and with no other thread waiting, is
        // asked for one.
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        let (commands, tr) = returns(&mut p, scratch, bwr);
        assert_eq!(commands, [BR_SPAWN_LOOPER, BR_TRANSACTION]);
        let tr = tr.unwrap();
        assert_eq!((tr.target, tr.cookie, tr.code), (0x1234, 0x5678, 9));

        // The thread it asked for registers, and may be asked for another,
        // up to the two.
        let Ok(SyscallResult::Spawn(thread)) = p.syscall(nr::CLONE, [0x5_0f00, 0, 0, 0, 0, 0])
        else {
            panic!("a thread");
        };
        p.switch_to(thread.tid);
        let bwr = write_read(&mut p, scratch, &[BC_REGISTER_LOOPER], 256);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(returns(&mut p, scratch, bwr).0, [BR_SPAWN_LOOPER]);
        let bwr = write_read(&mut p, scratch, &[BC_EXIT_LOOPER], 0);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        // A thread's state goes on request.
        assert_eq!(ioctl(&mut p, fd, BINDER_THREAD_EXIT, 0), Ok(0));
    }

    #[test]
    fn binder_read_preserves_work_fds_and_write_consumed_on_errors() {
        use crate::binder::objects::{BINDER_TYPE_FD, FLAT_BINDER_FLAG_ACCEPTS_FDS};
        use crate::binder::{BR_TRANSACTION, TF_ONE_WAY};
        use crate::fs::MAX_FDS;
        let (mut p, scratch) = process();
        let fd = open(&mut p, scratch, b"/dev/binder", O_RDWR | O_NONBLOCK);
        map_buffer(&mut p, fd);
        let header = 0x7362_2a85u64 | (u64::from(FLAT_BINDER_FLAG_ACCEPTS_FDS) << 32);
        let object: Vec<u8> = [header, 0x1234, 0x5678]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        p.mm.write_user(scratch + BWR, &object).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_SET_CONTEXT_MGR_EXT, scratch + BWR),
            Ok(0)
        );
        p.mm.write_user(scratch + BWR, &1u32.to_le_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_SET_MAX_THREADS, scratch + BWR),
            Ok(0)
        );

        // First read with read_size < 4 returns EINVAL without touching the buffer.
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 3);
        p.mm.write_user(scratch + READ, &0x1122_3344u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EINVAL)
        );
        assert_eq!(bwr_at(&mut p, bwr).write_consumed, 4);
        assert_eq!(u32_at(&mut p, scratch + READ), 0x1122_3344);
        // Exactly 4 bytes of room is valid for the initial BR_NOOP.
        let bwr4 = write_read(&mut p, scratch, &[], 4);
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr4),
            Err(Errno::EAGAIN)
        );
        assert_eq!(u32_at(&mut p, scratch + READ), BR_NOOP);
        p.mm.write_user(scratch + READ, &0x1122_3344u32.to_le_bytes())
            .unwrap();
        // Overflowing read_buffer + read_consumed returns EFAULT and writes back bwr.
        let mut overflow = bwr_at(&mut p, bwr);
        overflow.write_size = 4;
        overflow.write_consumed = 0;
        overflow.read_buffer = u64::MAX - 3;
        overflow.read_consumed = 8;
        overflow.read_size = 16;
        p.mm.write_user(bwr, &overflow.to_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EFAULT)
        );
        assert_eq!(bwr_at(&mut p, bwr).write_consumed, 4);
        // Non-first read with 0 remaining room succeeds without EINVAL or overwriting offset 0.
        let mut full = WriteRead {
            write_size: 0,
            write_consumed: 0,
            write_buffer: scratch + WRITE,
            read_size: 4,
            read_consumed: 4,
            read_buffer: scratch + READ,
        };
        p.mm.write_user(bwr, &full.to_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EAGAIN)
        );
        assert_eq!(u32_at(&mut p, scratch + READ), 0x1122_3344);

        // Send a transaction carrying 2 fds from an outside client.
        let (client, _client_file) = outside(&p, 77);
        let (r, _w) = crate::fs::pipe();
        let carried = Arc::new(Description::pipe(r, 0));
        let mut data = Vec::new();
        for sender_fd in [3u64, 4u64] {
            data.extend_from_slice(&u64::from(BINDER_TYPE_FD).to_le_bytes());
            data.extend_from_slice(&sender_fd.to_le_bytes());
            data.extend_from_slice(&0u64.to_le_bytes());
        }
        let tr = TransactionData {
            code: 42,
            flags: TF_ONE_WAY,
            ..TransactionData::default()
        };
        let files = |f: u32| (f == 3 || f == 4).then(|| Arc::clone(&carried));
        client.transact(
            OUTSIDE_THREAD,
            &tr,
            false,
            Ok(Payload {
                data,
                offsets: vec![0, 24],
                buffers: Vec::new(),
                files: &files,
            }),
        );

        // Partially unmapped read buffer (first 4 bytes mapped, tail unmapped) fails
        // with EFAULT before consuming the transaction.
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
        let mut partial = bwr_at(&mut p, bwr);
        partial.read_buffer = scratch + 16 * PAGE_SIZE - 4;
        p.mm.write_user(bwr, &partial.to_bytes()).unwrap();
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EFAULT)
        );
        assert_eq!(bwr_at(&mut p, bwr).write_consumed, 4);

        // Fill fd table until only 1 slot remains; reading the 2-fd transaction
        // fails with EMFILE, preserves write_consumed, leaks 0 fds, and keeps the work.
        let mut filler = Vec::new();
        for slot in 0..MAX_FDS {
            if p.fds.free_slots() <= 1 {
                break;
            }
            if p.fds.get(slot).is_err() {
                p.fds.insert_at(slot, Arc::clone(&carried), true).unwrap();
                filler.push(slot);
            }
        }
        let bwr = write_read(&mut p, scratch, &[BC_ENTER_LOOPER], 256);
        assert_eq!(
            ioctl(&mut p, fd, BINDER_WRITE_READ, bwr),
            Err(Errno::EMFILE)
        );
        assert_eq!(bwr_at(&mut p, bwr).write_consumed, 4);
        assert_eq!(p.fds.free_slots(), 1);

        // Free one slot and read with `read_consumed = 4` (`first == false`):
        // both fds are installed and offset 0 is not overwritten with BR_SPAWN_LOOPER.
        p.fds.close(filler.pop().unwrap()).unwrap();
        assert_eq!(p.fds.free_slots(), 2);
        p.mm.write_user(scratch + READ, &0xdead_beefu32.to_le_bytes())
            .unwrap();
        full = WriteRead {
            write_size: 0,
            write_consumed: 0,
            write_buffer: scratch + WRITE,
            read_size: 256,
            read_consumed: 4,
            read_buffer: scratch + READ,
        };
        p.mm.write_user(bwr, &full.to_bytes()).unwrap();
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(p.fds.free_slots(), 0);
        assert_eq!(u32_at(&mut p, scratch + READ), 0xdead_beef);
        assert_eq!(u32_at(&mut p, scratch + READ + 4), BR_TRANSACTION);
        for f in filler {
            p.fds.close(f).unwrap();
        }
        assert!(p.fds.free_slots() <= MAX_FDS);

        // Subsequent `first == true` read still gets BR_SPAWN_LOOPER since the
        // non-first read did not consume the spawn request.
        client.transact(
            OUTSIDE_THREAD,
            &TransactionData {
                code: 43,
                ..TransactionData::default()
            },
            false,
            Ok(plain(b"")),
        );
        let bwr = write_read(&mut p, scratch, &[], 256);
        assert_eq!(ioctl(&mut p, fd, BINDER_WRITE_READ, bwr), Ok(0));
        assert_eq!(
            returns(&mut p, scratch, bwr).0,
            [BR_SPAWN_LOOPER, BR_TRANSACTION]
        );
    }

    #[test]
    fn a_file_system_is_kept_through_dev_fuse() {
        use crate::fuse::{Answer, Caller, Connection, PASSTHROUGH_OPEN, Want};
        let (mut p, scratch) = process();
        let (connection, device) = Connection::new();
        let file = Arc::new(Description::fuse(device));
        let fd = p.fds.insert(Arc::clone(&file), false).unwrap() as u64;
        // A read of a question, and a write of its answer in two parts. An
        // answer comes whole however long it is: here the second part is of
        // `length` bytes.
        let buffer = scratch + PAGE_SIZE;
        let room = 5 * 1024 * 1024;
        let map = [0, room, PROT_READ | PROT_WRITE, MAP_PRIVATE | 0x20, !0, 0];
        let large = call(&mut p, nr::MMAP, map).unwrap();
        let answer = |p: &mut Process, body: &[u8], length: u64| {
            assert!(call(p, nr::READ, [fd, large, 8192, 0, 0, 0]).unwrap() >= 40);
            let mut number = [0; 8];
            p.mm.read_user(large + 8, &mut number).unwrap();
            let total = u32::try_from(16 + length).unwrap();
            let mut header = u64::from(total).to_le_bytes().to_vec();
            header.extend_from_slice(&number);
            p.mm.write_user(buffer, &header).unwrap();
            p.mm.write_user(large, &vec![0; 8192]).unwrap();
            p.mm.write_user(large, body).unwrap();
            let vectors = [buffer, 16, large, length].map(u64::to_le_bytes).concat();
            p.mm.write_user(scratch, &vectors).unwrap();
            call(p, nr::WRITEV, [fd, scratch, 2, 0, 0, 0])
        };
        assert_eq!(answer(&mut p, &[7], 64), Ok(80));
        assert!(connection.is_ready());
        assert_eq!(file.path(), b"/dev/fuse");
        let find = |name: &[u8]| {
            let caller = Caller::default();
            connection.ask(caller, vec![name.to_vec()], Want::Find)
        };
        let question = find(b"a");
        assert_eq!(answer(&mut p, &[2], 100_000), Ok(100_016));
        assert!(matches!(question.take(), Some(Ok(Answer::Done))));
        let _question = find(b"b");
        // One of 4 MiB is the longest taken. (This one's question is that
        // nobody uses `a` any more, which has no answer.)
        let longest = 4 * 1024 * 1024;
        let taken = answer(&mut p, &[2], longest - 16);
        assert_eq!(taken, Err(Errno::ENOENT));
        let refused = answer(&mut p, &[2], longest - 15);
        assert_eq!(refused, Err(Errno::EINVAL));
        // With nothing to read, a read would wait.
        file.set_status_flags(OpenFlags::NONBLOCK).unwrap();
        let read = call(&mut p, nr::READ, [fd, large, 8192, 0, 0, 0]);
        assert_eq!(read, Err(Errno::EAGAIN));
        // A file is passed by its descriptor, and gets a number.
        let pass = |p: &mut Process, passed: u32| {
            p.mm.write_user(scratch, &passed.to_le_bytes()).unwrap();
            ioctl(p, fd, PASSTHROUGH_OPEN, scratch)
        };
        let known = u32::try_from(fd).unwrap();
        assert_eq!(pass(&mut p, known), Ok(1));
        assert_eq!(pass(&mut p, known), Ok(2));
        assert_eq!(pass(&mut p, 999), Err(Errno::EBADF));
        assert_eq!(ioctl(&mut p, fd, 0x8004_e500, scratch), Err(Errno::ENOTTY));
    }

    #[test]
    fn input_devices_are_files_programs_read_and_ask() {
        use crate::fs::IdMap;
        use crate::input::{Description as Has, Device, kind};
        use crate::wait::{Waiter, events};
        let (mut p, scratch) = process();
        let device = Device::new(
            "/dev/input/event0",
            Has {
                name: "keys".into(),
                ..Has::default()
            },
        );
        p.kernel().add_input(Arc::clone(&device));
        let fd = open(
            &mut p,
            scratch,
            b"/dev/input/event0",
            O_RDWR | O_NONBLOCK | u64::from(OpenFlags::CLOEXEC),
        );
        let file = Arc::clone(p.fds.get(usize::try_from(fd).unwrap()).unwrap());
        assert_eq!(file.path(), b"/dev/input/event0");
        assert!(file.is_readable() && file.is_writable());
        assert_eq!(u64::from(file.status_flags()), O_RDWR | O_NONBLOCK);
        let mode = file.stat(IdMap::Identity).unwrap()[16..20]
            .try_into()
            .unwrap();
        assert_eq!(u32::from_le_bytes(mode), 0o020_660, "a character device");
        // EVIOCGNAME(8): it says how much there was.
        let name = 2 << 30 | 8 << 16 | 0x45 << 8 | 6;
        p.mm.write_user(scratch, &[9; 8]).unwrap();
        let asked = p.syscall(nr::IOCTL, [fd, name, scratch, 0, 0, 0]);
        assert_eq!(asked, ret(5));
        let mut read = [0; 8];
        p.mm.read_user(scratch, &mut read).unwrap();
        assert_eq!(&read, b"keys\0\x09\x09\x09");
        // An argument that is not there, and one there is no such request for.
        let asked = p.syscall(nr::IOCTL, [fd, name, 8, 0, 0, 0]);
        assert_eq!(asked, err(Errno::EFAULT));
        let asked = p.syscall(nr::IOCTL, [fd, name + 0x100, scratch, 0, 0, 0]);
        assert_eq!(asked, err(Errno::ENOTTY));
        // Reading, writing and polling are the device's.
        let read = |p: &mut Process| p.syscall(nr::READ, [fd, scratch, 48, 0, 0, 0]);
        assert_eq!(read(&mut p), err(Errno::EAGAIN));
        let waiter = || Arc::new(Waiter::new());
        let (waits, watches) = (waiter(), waiter());
        file.wait(&waits, events::IN);
        file.watch(&watches, events::IN);
        assert_eq!(file.poll() & events::IN, 0);
        device.send(&[(kind::KEY, 30, 1)]);
        assert_eq!(file.poll() & events::IN, events::IN);
        assert!(waits.ended().is_some() && watches.ended().is_some());
        assert_eq!(read(&mut p), ret(48));
        assert_eq!(p.syscall(nr::WRITE, [fd, scratch, 24, 0, 0, 0]), ret(24));
        // The runtime opens it as a program does.
        let own = p.kernel().open_input(b"/dev/input/event0").unwrap();
        assert_eq!(own.path(), device.path());
        assert!(p.kernel().open_input(b"/dev/input/event1").is_none());
        // Any other name is a file's, and not one in the host's own
        // `/dev/input`, which it may not let the test look into.
        p.mm.write_user(scratch, b"/no-input/event1\0").unwrap();
        let other = p.syscall(nr::OPENAT, [AT_FDCWD, scratch, O_RDWR, 0, 0, 0]);
        assert_eq!(other, err(Errno::ENOENT));
    }
}
