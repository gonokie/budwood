//! Storage: `fsync`, `fdatasync`, `sync`, `syncfs`, `sync_file_range`,
//! `fallocate`, `flock`, `msync`, `preadv`, `pwritev`, `preadv2`,
//! `pwritev2`, `sendfile` and `copy_file_range`.
//!
//! What SQLite and app storage need. Syncs reach stable storage as Linux's
//! do (see [`OpenFile::sync`]); preallocation reserves no space, which a
//! copy-on-write file system cannot promise anyway.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::flush::{Dirty, Flush};
use super::io::{MAX_RW_COUNT, SyscallOutcome};
use super::thread::{Block, Resume};
use super::{SysResult, SyscallResult};
use crate::errno::Errno;
use crate::fs::{Description, Lock, Object, OpenFile, OpenFlags, fd_arg};
use crate::layout::{PAGE_SIZE, align_up, to_usize};
use crate::process::Process;
use crate::shared::SharedFile;
use crate::wait::{WaitEnd, Waiter, events};

/// The highest advice `fadvise64` takes.
const POSIX_FADV_NOREUSE: u64 = 5;
/// `sync_file_range` flags.
const SYNC_FILE_RANGE_ALL: u64 = 0b111;
/// `fallocate` modes.
const FALLOC_FL_KEEP_SIZE: u64 = 0x01;
const FALLOC_FL_PUNCH_HOLE: u64 = 0x02;
const FALLOC_FL_ZERO_RANGE: u64 = 0x10;
const FALLOC_SUPPORTED: u64 = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;
/// `flock` operations.
const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
/// `msync` flags.
const MS_ASYNC: u64 = 1;
const MS_INVALIDATE: u64 = 2;
const MS_SYNC: u64 = 4;
const MS_ALL: u64 = MS_ASYNC | MS_INVALIDATE | MS_SYNC;
const MS_ASYNC_AND_SYNC: u64 = MS_ASYNC | MS_SYNC;
/// `preadv2`/`pwritev2` flags: `RWF_HIPRI`, `RWF_DSYNC`, `RWF_SYNC`,
/// `RWF_NOWAIT`, `RWF_APPEND` and `RWF_NOAPPEND`. The rest (`RWF_ATOMIC`,
/// `RWF_DONTCACHE`) need file-system support budwood does not offer.
const RWF_APPEND: u64 = 0x10;
const RWF_SUPPORTED: u64 = 0x3f;
/// `RWF_DSYNC` and `RWF_SYNC`, which macOS cannot tell apart.
const RWF_ANY_SYNC: u64 = 0x02 | 0x04;
/// How much `sendfile` and `copy_file_range` copy at a time.
const COPY_CHUNK: u64 = 65_536;
/// How often a blocked `flock` tries again: the host says nothing when a
/// lock is released.
const RECHECK: Duration = Duration::from_millis(10);

/// Flushes `dirty`, then returns `then`: at once if there is nothing to.
fn flush(dirty: Vec<Dirty>, then: u64) -> SyscallResult {
    if dirty.is_empty() {
        return SyscallResult::Return(then);
    }
    SyscallResult::Flush(Flush::new(dirty, then))
}

impl Process {
    pub(super) fn description(&self, fd: u64) -> Result<Arc<Description>, Errno> {
        Ok(Arc::clone(self.fds.get(fd_arg(fd)?)?))
    }

    /// `fsync(fd)` and `fdatasync(fd)`, which macOS cannot do separately.
    pub(super) fn sys_fsync(&mut self, fd: u64) -> SyscallOutcome {
        let file = self.description(fd)?;
        let host = Arc::clone(file.host_or(Errno::EINVAL)?);
        Ok(flush(vec![Dirty::File(host)], 0))
    }

    /// `syncfs(fd)`: the file system holding `fd`; here its file, which is
    /// what a program syncing a file system it wrote through `fd` needs.
    pub(super) fn sys_syncfs(&mut self, fd: u64) -> SyscallOutcome {
        let file = self.description(fd)?;
        // A file that cannot be synced alone is synced with the rest.
        let host = file.host().map(|host| Dirty::FileIfAny(Arc::clone(host)));
        Ok(flush(host.into_iter().collect(), 0))
    }

    /// `sync_file_range(fd, offset, nbytes, flags)`. Linux promises no
    /// durability for it, and the data is in the host's cache already, so
    /// after the checks there is nothing to do.
    pub(super) fn sys_sync_file_range(
        &mut self,
        fd: u64,
        offset: u64,
        nbytes: u64,
        flags: u64,
    ) -> SysResult {
        let file = self.description(fd)?;
        // A negative offset or length makes the end overflow or negative.
        if flags & !SYNC_FILE_RANGE_ALL != 0
            || offset
                .checked_add(nbytes)
                .is_none_or(|end| end.cast_signed() < 0)
        {
            return Err(Errno::EINVAL.into());
        }
        match file.host() {
            Some(host) if host.is_regular_or_directory() => Ok(0),
            _ => Err(Errno::ESPIPE.into()),
        }
    }

    /// `fadvise64(fd, offset, len, advice)`: how the program will read the
    /// file, which macOS is left to find out for itself.
    pub(super) fn sys_fadvise64(&mut self, fd: u64, len: u64, advice: u64) -> SysResult {
        let file = self.description(fd)?;
        let host_fifo = file.host().is_some_and(|host| host.is_fifo());
        if host_fifo || matches!(file.object_ref(), Some(Object::Pipe(_))) {
            return Err(Errno::ESPIPE.into());
        }
        if len.cast_signed() < 0 || advice & 0xffff_ffff > POSIX_FADV_NOREUSE {
            return Err(Errno::EINVAL.into());
        }
        Ok(0)
    }

    /// `fallocate(fd, mode, offset, len)`, for the modes a regular file
    /// supports on Linux's common file systems: allocating (extending the
    /// file unless `FALLOC_FL_KEEP_SIZE`), punching a hole (with
    /// `FALLOC_FL_KEEP_SIZE`) and zeroing a range. Holes are zeros that
    /// keep their space. Other modes are `EOPNOTSUPP`.
    pub(super) fn sys_fallocate(&mut self, fd: u64, mode: u64, offset: u64, len: u64) -> SysResult {
        let file = self.description(fd)?;
        let mode = mode & 0xffff_ffff;
        if offset.cast_signed() < 0 || len.cast_signed() <= 0 {
            return Err(Errno::EINVAL.into());
        }
        let punch = mode & FALLOC_FL_PUNCH_HOLE != 0;
        let zero = mode & FALLOC_FL_ZERO_RANGE != 0;
        let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
        if mode & !FALLOC_SUPPORTED != 0 || (punch && (zero || !keep_size)) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if !file.is_writable() {
            return Err(Errno::EBADF.into());
        }
        let host = match (file.host(), file.object_ref()) {
            (Some(host), _) if host.is_regular() => host,
            (Some(host), _) if host.is_fifo() => return Err(Errno::ESPIPE.into()),
            (_, Some(Object::Pipe(_))) => return Err(Errno::ESPIPE.into()),
            _ => return Err(Errno::ENODEV.into()),
        };
        let end = offset
            .checked_add(len)
            .filter(|end| end.cast_signed() >= 0)
            .ok_or(Errno::EFBIG)?;
        let size = host.size()?;
        let new_size = if keep_size { size } else { size.max(end) };
        if new_size != size {
            // Extending zero-fills, and is refused first if sealed.
            host.truncate(new_size)?;
            self.mm.truncate_shared(host.identity(), new_size);
        }
        if punch || zero {
            // What the file held before; any extension is zeros already.
            host.zero(offset, end.min(size).saturating_sub(offset))?;
        }
        Ok(0)
    }

    /// `flock(fd, operation)`. Without `LOCK_NB`, waits for a conflicting
    /// lock to go, looking again every [`RECHECK`]; a signal ends the wait
    /// (`ERESTARTSYS`, so `SA_RESTART` restarts it). Objects that are not
    /// host files cannot be shared with another process, so locking them
    /// always succeeds.
    pub(super) fn sys_flock(&mut self, fd: u64, operation: u64) -> SyscallOutcome {
        let file = self.description(fd)?;
        let operation = operation & 0xffff_ffff;
        let lock = match operation & !LOCK_NB {
            LOCK_SH => Lock::Shared,
            LOCK_EX => Lock::Exclusive,
            LOCK_UN => Lock::Unlocked,
            _ => return Err(Errno::EINVAL.into()),
        };
        let Some(host) = file.host() else {
            return Ok(SyscallResult::Return(0));
        };
        let host = Arc::clone(host);
        Ok(self.try_flock(host, lock, operation & LOCK_NB == 0))
    }

    fn try_flock(&mut self, file: Arc<OpenFile>, lock: Lock, wait: bool) -> SyscallResult {
        match file.lock(lock) {
            Ok(()) => SyscallResult::Return(0),
            Err(Errno::EAGAIN) if wait => {
                if self.has_deliverable_signal() {
                    return SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return());
                }
                let waiter = Arc::new(Waiter::new());
                self.block_on(&waiter);
                let resume: Resume = Box::new(move |p, end| {
                    Ok(match end {
                        WaitEnd::Interrupted => {
                            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
                        }
                        WaitEnd::Woken | WaitEnd::TimedOut => p.try_flock(file, lock, true),
                    })
                });
                let until = Instant::now() + RECHECK;
                SyscallResult::Block(Block::for_retry(waiter, Some(until), resume))
            }
            Err(errno) => SyscallResult::Return(errno.as_syscall_return()),
        }
    }

    /// `msync(addr, len, flags)`: writes back shared file mappings in the
    /// range with `MS_SYNC`. `MS_ASYNC` has nothing to start (the pages
    /// are the host file's own), and `MS_INVALIDATE` nothing to drop.
    pub(super) fn sys_msync(&mut self, addr: u64, len: u64, flags: u64) -> SyscallOutcome {
        let flags = flags & 0xffff_ffff;
        if flags & !MS_ALL != 0
            || flags & MS_ASYNC_AND_SYNC == MS_ASYNC_AND_SYNC
            || !addr.is_multiple_of(PAGE_SIZE)
        {
            return Err(Errno::EINVAL.into());
        }
        let end = align_up(len, PAGE_SIZE)
            .and_then(|len| addr.checked_add(len))
            .ok_or(Errno::ENOMEM)?;
        if end == addr {
            return Ok(SyscallResult::Return(0));
        }
        let (windows, mapped) = self.mm.windows_in(addr, end);
        // What is mapped is flushed even when there is a gap, as on Linux.
        let then = mapped.map_or_else(Errno::as_syscall_return, |()| 0);
        let dirty = if flags & MS_SYNC == 0 {
            Vec::new()
        } else {
            windows.into_iter().map(Dirty::Window).collect()
        };
        Ok(flush(dirty, then))
    }

    /// `preadv(fd, iov, iovcnt, offset)`, and `preadv2` with `flags`, where
    /// an offset of -1 reads at the file offset as `readv` does.
    pub(super) fn sys_preadv(
        &mut self,
        fd: u64,
        iov: u64,
        count: u64,
        offset: u64,
        flags: u64,
    ) -> SyscallOutcome {
        if rw_flags(flags)? != NOT_V2 && offset == u64::MAX {
            return self.sys_readv(fd, iov, count);
        }
        let file = self.positioned(fd, offset, false)?;
        let vectors = self.read_iovecs(iov, count)?;
        Ok(SyscallResult::Return(
            self.read_at(&file, &vectors, offset)?,
        ))
    }

    /// `pwritev(fd, iov, iovcnt, offset)`, and `pwritev2` with `flags`,
    /// where an offset of -1 writes at the file offset as `writev` does.
    /// `RWF_APPEND` writes at the end, and `RWF_DSYNC` and `RWF_SYNC` sync
    /// what was written.
    pub(super) fn sys_pwritev(
        &mut self,
        fd: u64,
        iov: u64,
        count: u64,
        offset: u64,
        flags: u64,
    ) -> SyscallOutcome {
        let flags = rw_flags(flags)?;
        let result = if flags & RWF_APPEND != 0 {
            let file = self.positioned(fd, 0, true)?;
            let vectors = self.read_iovecs(iov, count)?;
            let end = file.size()?;
            SyscallResult::Return(self.write_at(&file, &vectors, end)?)
        } else if offset == u64::MAX && flags != NOT_V2 {
            self.sys_writev(fd, iov, count)?
        } else {
            let file = self.positioned(fd, offset, true)?;
            let vectors = self.read_iovecs(iov, count)?;
            SyscallResult::Return(self.write_at(&file, &vectors, offset)?)
        };
        if flags & RWF_ANY_SYNC != 0
            && let SyscallResult::Return(written) = result
            && written.cast_signed() > 0
            && let Some(host) = self.description(fd)?.host()
        {
            return Ok(flush(vec![Dirty::File(Arc::clone(host))], written));
        }
        Ok(result)
    }

    /// `sendfile(out_fd, in_fd, offset, count)`: copies from a regular file
    /// to any descriptor open for writing. With `offset` (a pointer) it
    /// reads from `*offset` and updates it, else from `in_fd`'s file offset,
    /// which it advances. Only the bytes written are consumed. Waits for
    /// room in a full pipe or socket unless it is non-blocking.
    pub(super) fn sys_sendfile(
        &mut self,
        out_fd: u64,
        in_fd: u64,
        offset: u64,
        count: u64,
    ) -> SyscallOutcome {
        let input = self.description(in_fd)?;
        let output = self.description(out_fd)?;
        if !input.is_readable() || !output.is_writable() {
            return Err(Errno::EBADF.into());
        }
        let source = match input.host() {
            Some(host) if host.is_regular() => Arc::clone(host),
            _ => return Err(Errno::EINVAL.into()),
        };
        if output.status_flags() & OpenFlags::APPEND != 0 {
            return Err(Errno::EINVAL.into());
        }
        let start = if offset == 0 {
            source.seek(0, 1)?
        } else {
            let mut raw = [0u8; 8];
            self.mm.read_user(offset, &mut raw)?;
            let start = u64::from_le_bytes(raw);
            if start.cast_signed() < 0 {
                return Err(Errno::EINVAL.into());
            }
            start
        };
        let count = count.min(MAX_RW_COUNT);
        let (sent, stopped) = copy(&source, start, count, |data| output.write(data, false));
        if stopped == Some(Errno::EPIPE)
            && let raised @ SyscallResult::Killed(_) = self.raise_sigpipe()?
        {
            return Ok(raised);
        }
        if sent == 0
            && let Some(errno) = stopped
        {
            if errno == Errno::EAGAIN && output.host().is_none() && !output.is_nonblocking() {
                return Ok(self.try_again_after(&output, events::OUT, move |p| {
                    p.sys_sendfile(out_fd, in_fd, offset, count)
                }));
            }
            return Err(errno.into());
        }
        if offset == 0 {
            source.seek((start + sent).cast_signed(), 0)?;
        } else {
            self.mm.write_user(offset, &(start + sent).to_le_bytes())?;
        }
        Ok(SyscallResult::Return(sent))
    }

    /// Sleeps until any of `wanted` may have happened to `file`, then tries
    /// the call again.
    pub(super) fn try_again_after(
        &mut self,
        file: &Description,
        wanted: u32,
        again: impl FnOnce(&mut Self) -> SyscallOutcome + Send + 'static,
    ) -> SyscallResult {
        if self.has_deliverable_signal() {
            return SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return());
        }
        let waiter = Arc::new(Waiter::new());
        file.wait(&waiter, wanted);
        self.block_on(&waiter);
        let resume: Resume = Box::new(move |p, end| match end {
            WaitEnd::Interrupted => Ok(SyscallResult::Return(
                Errno::ERESTARTSYS.as_syscall_return(),
            )),
            WaitEnd::Woken | WaitEnd::TimedOut => again(p),
        });
        SyscallResult::Block(Block::for_retry(waiter, file.next_instant(), resume))
    }

    /// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)`:
    /// copies between regular files, from and to the offsets the pointers
    /// hold (updating them), or else the file offsets (advancing them).
    pub(super) fn sys_copy_file_range(
        &mut self,
        fd_in: u64,
        off_in: u64,
        fd_out: u64,
        off_out: u64,
        len: u64,
        flags: u64,
    ) -> SysResult {
        if flags != 0 {
            return Err(Errno::EINVAL.into());
        }
        let input = self.description(fd_in)?;
        let output = self.description(fd_out)?;
        if !input.is_readable()
            || !output.is_writable()
            || output.status_flags() & OpenFlags::APPEND != 0
        {
            return Err(Errno::EBADF.into());
        }
        let (source, target) = match (input.host(), output.host()) {
            (Some(a), Some(b)) if a.is_directory() || b.is_directory() => {
                return Err(Errno::EISDIR.into());
            }
            (Some(a), Some(b)) if a.is_regular() && b.is_regular() => (a, b),
            _ => return Err(Errno::EINVAL.into()),
        };
        let from = self.offset_arg(off_in, source)?;
        let to = self.offset_arg(off_out, target)?;
        let len = len.min(MAX_RW_COUNT);
        if source.identity() == target.identity()
            && from < to.saturating_add(len)
            && to < from.saturating_add(len)
        {
            return Err(Errno::EINVAL.into());
        }
        let mut written = to;
        let (copied, stopped) = copy(source, from, len, |data| {
            let n = target.pwrite(data, written)?;
            written += n as u64;
            Ok(n)
        });
        if copied == 0
            && let Some(errno) = stopped
        {
            return Err(errno.into());
        }
        for (pointer, file, at) in [(off_in, source, from), (off_out, target, to)] {
            if pointer == 0 {
                file.seek((at + copied).cast_signed(), 0)?;
            } else {
                self.mm.write_user(pointer, &(at + copied).to_le_bytes())?;
            }
        }
        Ok(copied)
    }

    /// The offset `pointer` holds (`EINVAL` if negative), or `file`'s
    /// offset if it is null.
    pub(super) fn offset_arg(&mut self, pointer: u64, file: &OpenFile) -> Result<u64, Errno> {
        if pointer == 0 {
            return file.seek(0, 1);
        }
        let mut raw = [0u8; 8];
        self.mm.read_user(pointer, &mut raw)?;
        let offset = u64::from_le_bytes(raw);
        if offset.cast_signed() < 0 {
            return Err(Errno::EINVAL);
        }
        Ok(offset)
    }
}

/// `sync()`: flushes every file system, which cannot fail.
pub(super) fn sys_sync() -> u64 {
    // SAFETY: sync has no preconditions.
    unsafe { libc::sync() };
    0
}

/// The `flags` argument of `preadv` and `pwritev`, which have none: no
/// flag is set, and an offset of -1 is not the file offset.
pub(super) const NOT_V2: u64 = 1 << 63;

/// Checks `preadv2`/`pwritev2` flags (`EOPNOTSUPP` for those not
/// supported), passing [`NOT_V2`] through.
fn rw_flags(flags: u64) -> Result<u64, Errno> {
    if flags == NOT_V2 {
        return Ok(flags);
    }
    let flags = flags & 0xffff_ffff;
    if flags & !RWF_SUPPORTED != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(flags)
}

/// Copies up to `count` bytes of `source` from `start` through `write`,
/// a chunk at a time, until the end of the file or a write of nothing.
/// Returns the bytes written, and the error that ended it early, if any.
fn copy(
    source: &OpenFile,
    start: u64,
    count: u64,
    mut write: impl FnMut(&[u8]) -> Result<usize, Errno>,
) -> (u64, Option<Errno>) {
    let mut buf = vec![0u8; to_usize(COPY_CHUNK.min(count))];
    let mut done = 0;
    loop {
        let want = to_usize(COPY_CHUNK.min(count - done));
        if want == 0 {
            return (done, None);
        }
        let written = match source.pread(&mut buf[..want], start + done) {
            Ok(0) => Ok(0),
            Ok(read) => write(&buf[..read]),
            Err(errno) => Err(errno),
        };
        match written {
            Ok(0) => return (done, None),
            Ok(n) => done += n as u64,
            Err(errno) => return (done, Some(errno)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::errno::Errno;
    use crate::fs::testing::syncs;
    use crate::process::Process;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process_in, ret, run_blocking};
    use crate::syscall::{SyscallError, SyscallResult};
    use crate::wait::WaitEnd;

    const O_WRONLY: u64 = 0o1;
    const O_RDWR: u64 = 0o2;
    const O_CREAT: u64 = 0o100;
    const O_APPEND: u64 = 0o2000;
    const O_NONBLOCK: u64 = 0o4000;
    const O_DIRECTORY: u64 = 0o40000;
    const O_PATH: u64 = 0o10000000;
    const AT_FDCWD: u64 = (-100i64).cast_unsigned();

    /// A process rooted in a temporary directory, with its scratch memory.
    struct Fixture {
        p: Process,
        scratch: u64,
        dir: crate::fs::testing::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = crate::fs::testing::TempDir::new();
            let (p, scratch) = process_in(dir.path());
            Self { p, scratch, dir }
        }

        fn host(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// Creates `name` holding `contents`, and opens it with `flags`.
        fn file(&mut self, name: &str, contents: &[u8], flags: u64) -> u64 {
            std::fs::write(self.host(name), contents).unwrap();
            self.open(name, flags | O_CREAT)
        }

        fn open(&mut self, name: &str, flags: u64) -> u64 {
            let path = self.scratch + 3 * 4096;
            self.p
                .mm
                .write_user(path, format!("/{name}\0").as_bytes())
                .unwrap();
            match self.call(nr::OPENAT, [AT_FDCWD, path, flags, 0o644, 0, 0]) {
                Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
                other => panic!("open {name}: {other:?}"),
            }
        }

        fn contents(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.host(name)).unwrap()
        }

        fn call(&mut self, number: u64, args: [u64; 6]) -> Result<SyscallResult, SyscallError> {
            // As the runtime does.
            match self.p.syscall(number, args)? {
                SyscallResult::Flush(flush) => Ok(SyscallResult::Return(flush.run())),
                result => Ok(result),
            }
        }

        /// A pipe's (read, write) ends.
        fn pipe(&mut self, flags: u64) -> (u64, u64) {
            let fds = self.scratch + 4 * 4096;
            assert_eq!(self.call(nr::PIPE2, [fds, flags, 0, 0, 0, 0]), ret(0));
            let mut raw = [0u8; 8];
            self.p.mm.read_user(fds, &mut raw).unwrap();
            (
                u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(raw[4..].try_into().unwrap())),
            )
        }

        fn eventfd(&mut self) -> u64 {
            let Ok(SyscallResult::Return(fd)) = self.call(nr::EVENTFD2, [0, 0, 0, 0, 0, 0]) else {
                panic!("eventfd2");
            };
            fd
        }

        /// Writes `iovec`s for `buffers` (each put in scratch memory) at
        /// `scratch`, returning the array's address.
        fn iovecs(&mut self, buffers: &[&[u8]]) -> u64 {
            let array = self.scratch;
            let mut data = self.scratch + 4096;
            for (i, buffer) in buffers.iter().enumerate() {
                self.p.mm.write_user(data, buffer).unwrap();
                let mut entry = data.to_le_bytes().to_vec();
                entry.extend_from_slice(&(buffer.len() as u64).to_le_bytes());
                self.p.mm.write_user(array + 16 * i as u64, &entry).unwrap();
                data += buffer.len() as u64;
            }
            array
        }

        fn read(&mut self, addr: u64, len: usize) -> Vec<u8> {
            let mut out = vec![0; len];
            self.p.mm.read_user(addr, &mut out).unwrap();
            out
        }

        fn offset(&mut self, fd: u64) -> u64 {
            let Ok(SyscallResult::Return(at)) = self.call(nr::LSEEK, [fd, 0, 1, 0, 0, 0]) else {
                panic!("lseek");
            };
            at
        }

        /// Fresh anonymous memory of `len` bytes.
        fn memory(&mut self, len: u64) -> u64 {
            const PRIVATE_ANONYMOUS: u64 = 0x22;
            match self.call(nr::MMAP, [0, len, 3, PRIVATE_ANONYMOUS, u64::MAX, 0]) {
                Ok(SyscallResult::Return(addr)) if addr < u64::MAX - 4096 => addr,
                other => panic!("mmap: {other:?}"),
            }
        }

        /// A named pipe's (read, write) ends, opened on the host.
        fn fifo(&mut self, name: &str) -> (u64, u64) {
            let path = std::ffi::CString::new(self.host(name).to_str().unwrap()).unwrap();
            // SAFETY: `path` is a valid C string.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            (
                self.open(name, O_NONBLOCK),
                self.open(name, O_WRONLY | O_NONBLOCK),
            )
        }

        /// A memfd holding `contents`.
        fn memfd(&mut self, contents: &[u8]) -> u64 {
            self.p.mm.write_user(self.scratch, b"m\0").unwrap();
            let Ok(SyscallResult::Return(fd)) =
                self.call(nr::MEMFD_CREATE, [self.scratch, 2, 0, 0, 0, 0])
            else {
                panic!("memfd_create");
            };
            self.p.mm.write_user(self.scratch, contents).unwrap();
            let n = contents.len() as u64;
            assert_eq!(self.call(nr::WRITE, [fd, self.scratch, n, 0, 0, 0]), ret(n));
            fd
        }

        fn put_u64(&mut self, addr: u64, value: u64) {
            self.p.mm.write_user(addr, &value.to_le_bytes()).unwrap();
        }

        fn get_u64(&mut self, addr: u64) -> u64 {
            u64::from_le_bytes(self.read(addr, 8).try_into().unwrap())
        }
    }

    #[test]
    fn fsync_syncs_files_and_directories_only() {
        let mut f = Fixture::new();
        let file = f.file("f", b"data", O_RDWR);
        let dir = f.open(".", O_DIRECTORY);
        let path = f.open("f", O_PATH);
        let (read, _) = f.pipe(0);
        for number in [nr::FSYNC, nr::FDATASYNC] {
            assert_eq!(f.call(number, [file, 0, 0, 0, 0, 0]), ret(0));
            assert_eq!(f.call(number, [dir, 0, 0, 0, 0, 0]), ret(0));
            assert_eq!(f.call(number, [read, 0, 0, 0, 0, 0]), err(Errno::EINVAL));
            assert_eq!(f.call(number, [path, 0, 0, 0, 0, 0]), err(Errno::EBADF));
            assert_eq!(f.call(number, [99, 0, 0, 0, 0, 0]), err(Errno::EBADF));
        }
    }

    #[test]
    fn sync_and_syncfs() {
        let mut f = Fixture::new();
        let file = f.file("f", b"data", O_RDWR);
        let (read, _) = f.pipe(0);
        let path = f.open("f", O_PATH);
        assert_eq!(f.call(nr::SYNC, [0; 6]), ret(0));
        assert_eq!(f.call(nr::SYNCFS, [file, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::SYNCFS, [read, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::SYNCFS, [path, 0, 0, 0, 0, 0]), err(Errno::EBADF));
        assert_eq!(f.call(nr::SYNCFS, [99, 0, 0, 0, 0, 0]), err(Errno::EBADF));
    }

    #[test]
    fn sync_file_range_checks_its_arguments() {
        let mut f = Fixture::new();
        let file = f.file("f", b"data", O_RDWR);
        let (read, _) = f.pipe(0);
        let call = |f: &mut Fixture, fd, offset: i64, nbytes: i64, flags| {
            f.call(
                nr::SYNC_FILE_RANGE,
                [
                    fd,
                    offset.cast_unsigned(),
                    nbytes.cast_unsigned(),
                    flags,
                    0,
                    0,
                ],
            )
        };
        assert_eq!(call(&mut f, file, 0, 4, 7), ret(0));
        assert_eq!(call(&mut f, file, 0, 0, 0), ret(0));
        assert_eq!(call(&mut f, file, 0, 4, 8), err(Errno::EINVAL));
        assert_eq!(call(&mut f, file, -1, 4, 0), err(Errno::EINVAL));
        assert_eq!(call(&mut f, file, 0, -1, 0), err(Errno::EINVAL));
        assert_eq!(call(&mut f, file, i64::MAX, 1, 0), err(Errno::EINVAL));
        assert_eq!(call(&mut f, read, 0, 4, 0), err(Errno::ESPIPE));
        assert_eq!(call(&mut f, 99, 0, 4, 0), err(Errno::EBADF));
    }

    const F_ADD_SEALS: u64 = 1033;
    const SEAL_GROW: u64 = 4;
    const SEAL_WRITE: u64 = 8;
    const KEEP_SIZE: u64 = 1;
    const PUNCH_HOLE: u64 = 2;
    const COLLAPSE_RANGE: u64 = 8;
    const ZERO_RANGE: u64 = 0x10;

    #[test]
    fn fallocate_extends_unless_asked_to_keep_the_size() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"abcd", O_RDWR);
        assert_eq!(f.call(nr::FALLOCATE, [fd, 0, 2, 6, 0, 0]), ret(0));
        assert_eq!(f.contents("f"), b"abcd\0\0\0\0");
        assert_eq!(f.call(nr::FALLOCATE, [fd, KEEP_SIZE, 0, 100, 0, 0]), ret(0));
        assert_eq!(f.contents("f").len(), 8, "kept");
        assert_eq!(f.call(nr::FALLOCATE, [fd, 0, 0, 4, 0, 0]), ret(0));
        assert_eq!(f.contents("f"), b"abcd\0\0\0\0", "inside: unchanged");
    }

    #[test]
    fn punched_holes_and_zeroed_ranges_read_as_zeros() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"abcdefgh", O_RDWR | O_APPEND);
        // Inside the file, whatever O_APPEND says; never past its end.
        let mode = PUNCH_HOLE | KEEP_SIZE;
        assert_eq!(f.call(nr::FALLOCATE, [fd, mode, 2, 2, 0, 0]), ret(0));
        assert_eq!(f.contents("f"), b"ab\0\0efgh");
        assert_eq!(f.call(nr::FALLOCATE, [fd, mode, 6, 100, 0, 0]), ret(0));
        assert_eq!(f.contents("f"), b"ab\0\0ef\0\0");
        assert_eq!(f.call(nr::FALLOCATE, [fd, mode, 20, 4, 0, 0]), ret(0));
        assert_eq!(f.contents("f").len(), 8);
        // `O_APPEND` on the host descriptor is preserved after punching holes.
        f.p.mm.write_user(f.scratch, b"!").unwrap();
        assert_eq!(f.call(nr::WRITE, [fd, f.scratch, 1, 0, 0, 0]), ret(1));
        assert_eq!(f.contents("f"), b"ab\0\0ef\0\0!");
        // Zeroing extends the file unless told to keep its size.
        let fd = f.file("g", b"abcdefgh", O_RDWR);
        assert_eq!(f.call(nr::FALLOCATE, [fd, ZERO_RANGE, 6, 4, 0, 0]), ret(0));
        assert_eq!(f.contents("g"), b"abcdef\0\0\0\0");
        let mode = ZERO_RANGE | KEEP_SIZE;
        assert_eq!(f.call(nr::FALLOCATE, [fd, mode, 0, 20, 0, 0]), ret(0));
        assert_eq!(f.contents("g"), [0; 10]);
    }

    #[test]
    fn fallocate_errors() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"abcd", O_RDWR);
        let read_only = f.open("f", 0);
        let (read, write) = f.pipe(0);
        let eventfd = f.eventfd();
        let call = |f: &mut Fixture, fd, mode, offset: i64, len: i64| {
            f.call(
                nr::FALLOCATE,
                [fd, mode, offset.cast_unsigned(), len.cast_unsigned(), 0, 0],
            )
        };
        assert_eq!(call(&mut f, fd, 0, 0, 0), err(Errno::EINVAL));
        assert_eq!(call(&mut f, fd, 0, -1, 4), err(Errno::EINVAL));
        assert_eq!(call(&mut f, fd, 0, 0, -4), err(Errno::EINVAL));
        for mode in [
            PUNCH_HOLE,
            PUNCH_HOLE | ZERO_RANGE | KEEP_SIZE,
            COLLAPSE_RANGE,
            0x100,
        ] {
            assert_eq!(
                call(&mut f, fd, mode, 0, 4),
                err(Errno::EOPNOTSUPP),
                "{mode:#x}"
            );
        }
        assert_eq!(call(&mut f, read_only, 0, 0, 4), err(Errno::EBADF));
        assert_eq!(call(&mut f, read, 0, 0, 4), err(Errno::EBADF));
        assert_eq!(call(&mut f, write, 0, 0, 4), err(Errno::ESPIPE));
        assert_eq!(call(&mut f, eventfd, 0, 0, 4), err(Errno::ENODEV));
        assert_eq!(call(&mut f, fd, 0, i64::MAX, 1), err(Errno::EFBIG));
        assert_eq!(call(&mut f, 99, 0, 0, 4), err(Errno::EBADF));
    }

    #[test]
    fn fallocate_respects_memfd_seals() {
        let mut f = Fixture::new();
        let fd = f.memfd(&[1; 8]);
        assert_eq!(
            f.call(nr::FCNTL, [fd, F_ADD_SEALS, SEAL_GROW, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            f.call(nr::FALLOCATE, [fd, 0, 4, 8, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(f.call(nr::FALLOCATE, [fd, 0, 0, 8, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::FCNTL, [fd, F_ADD_SEALS, SEAL_WRITE, 0, 0, 0]),
            ret(0)
        );
        let mode = PUNCH_HOLE | KEEP_SIZE;
        assert_eq!(
            f.call(nr::FALLOCATE, [fd, mode, 0, 4, 0, 0]),
            err(Errno::EPERM)
        );
    }

    const LOCK_SH: u64 = 1;
    const LOCK_EX: u64 = 2;
    const LOCK_NB: u64 = 4;
    const LOCK_UN: u64 = 8;

    #[test]
    fn flock_locks_belong_to_descriptions() {
        let mut f = Fixture::new();
        let a = f.file("f", b"", O_RDWR);
        let b = f.open("f", O_RDWR);
        let shared = f.open("f", 0);
        assert_eq!(f.call(nr::FLOCK, [a, LOCK_EX, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::FLOCK, [a, LOCK_EX, 0, 0, 0, 0]), ret(0), "again");
        for op in [LOCK_EX | LOCK_NB, LOCK_SH | LOCK_NB] {
            assert_eq!(f.call(nr::FLOCK, [b, op, 0, 0, 0, 0]), err(Errno::EAGAIN));
        }
        assert_eq!(f.call(nr::FLOCK, [a, LOCK_UN, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::FLOCK, [b, LOCK_SH | LOCK_NB, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(f.call(nr::FLOCK, [shared, LOCK_SH, 0, 0, 0, 0]), ret(0));
        // A duplicate shares its description's lock.
        let Ok(SyscallResult::Return(dup)) = f.call(nr::DUP, [b, 0, 0, 0, 0, 0]) else {
            panic!("dup");
        };
        assert_eq!(f.call(nr::FLOCK, [dup, LOCK_UN, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::FLOCK, [shared, LOCK_UN, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::FLOCK, [a, LOCK_EX | LOCK_NB, 0, 0, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn a_blocked_flock_waits_for_the_lock() {
        let mut f = Fixture::new();
        let a = f.file("f", b"", O_RDWR);
        let b = f.open("f", O_RDWR);
        assert_eq!(f.call(nr::FLOCK, [a, LOCK_EX, 0, 0, 0, 0]), ret(0));
        let Ok(SyscallResult::Block(block)) = f.call(nr::FLOCK, [b, LOCK_EX, 0, 0, 0, 0]) else {
            panic!("locked by a");
        };
        assert!(block.deadline().is_some(), "looks again");
        // Still locked: it sleeps again.
        let again = f.p.finish_block(&block, WaitEnd::TimedOut);
        let SyscallResult::Block(block) = again else {
            panic!("still locked: {again:?}");
        };
        assert_eq!(f.call(nr::FLOCK, [a, LOCK_UN, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            f.p.finish_block(&block, WaitEnd::TimedOut),
            SyscallResult::Return(0)
        );
        // A signal ends the wait, to be restarted.
        let Ok(SyscallResult::Block(block)) = f.call(nr::FLOCK, [a, LOCK_SH, 0, 0, 0, 0]) else {
            panic!("locked by b");
        };
        assert_eq!(
            f.p.finish_block(&block, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
        assert_eq!(
            run_blocking(&mut f.p, nr::FLOCK, [b, LOCK_UN, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            run_blocking(&mut f.p, nr::FLOCK, [a, LOCK_SH, 0, 0, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn flock_errors() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"", O_RDWR);
        let path = f.open("f", O_PATH);
        let (read, _) = f.pipe(0);
        for op in [0, 3, LOCK_NB, LOCK_UN | 16] {
            assert_eq!(
                f.call(nr::FLOCK, [fd, op, 0, 0, 0, 0]),
                err(Errno::EINVAL),
                "{op}"
            );
        }
        assert_eq!(
            f.call(nr::FLOCK, [path, LOCK_EX, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            f.call(nr::FLOCK, [99, LOCK_EX, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            f.call(nr::FLOCK, [read, LOCK_EX, 0, 0, 0, 0]),
            ret(0),
            "not shared"
        );
    }

    const PROT_RW: u64 = 3;
    const MAP_SHARED: u64 = 1;
    const MS_ASYNC: u64 = 1;
    const MS_INVALIDATE: u64 = 2;
    const MS_SYNC: u64 = 4;

    #[test]
    fn msync_writes_shared_mappings_back() {
        let mut f = Fixture::new();
        let fd = f.file("f", &[b'.'; 8192], O_RDWR);
        let Ok(SyscallResult::Return(map)) =
            f.call(nr::MMAP, [0, 8192, PROT_RW, MAP_SHARED, fd, 0])
        else {
            panic!("mmap");
        };
        f.p.mm.write_user(map + 4096, b"synced").unwrap();
        for flags in [MS_SYNC, MS_ASYNC, MS_INVALIDATE, MS_SYNC | MS_INVALIDATE] {
            assert_eq!(f.call(nr::MSYNC, [map, 8192, flags, 0, 0, 0]), ret(0));
        }
        assert_eq!(f.call(nr::MSYNC, [map + 4096, 1, MS_SYNC, 0, 0, 0]), ret(0));
        assert_eq!(&f.contents("f")[4096..4102], b"synced");
        // Anonymous memory has nothing to write back.
        assert_eq!(
            f.call(nr::MSYNC, [f.scratch, 4096, MS_SYNC, 0, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn msync_errors() {
        let mut f = Fixture::new();
        let s = f.scratch;
        assert_eq!(f.call(nr::MSYNC, [s, 4096, 8, 0, 0, 0]), err(Errno::EINVAL));
        let both = MS_ASYNC | MS_SYNC;
        assert_eq!(
            f.call(nr::MSYNC, [s, 4096, both, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::MSYNC, [s + 1, 4096, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::MSYNC, [s, 0, MS_SYNC, 0, 0, 0]),
            ret(0),
            "nothing"
        );
        assert_eq!(
            f.call(nr::MSYNC, [s, u64::MAX, 0, 0, 0, 0]),
            err(Errno::ENOMEM)
        );
        // The scratch mapping is 16 pages: past it, and before it.
        let end = s + 16 * 4096;
        assert_eq!(
            f.call(nr::MSYNC, [end - 4096, 8192, 0, 0, 0, 0]),
            err(Errno::ENOMEM)
        );
        assert_eq!(
            f.call(nr::MSYNC, [s - 4096, 8192, 0, 0, 0, 0]),
            err(Errno::ENOMEM)
        );
        // A hole in the middle.
        assert_eq!(f.call(nr::MUNMAP, [s + 4096, 4096, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::MSYNC, [s, 3 * 4096, 0, 0, 0, 0]),
            err(Errno::ENOMEM)
        );
    }

    const RWF_DSYNC: u64 = 2;
    const RWF_APPEND: u64 = 0x10;
    const RWF_ATOMIC: u64 = 0x40;

    #[test]
    fn vectored_positioned_reads_and_writes() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"0123456789", O_RDWR);
        let iov = f.iovecs(&[b"ab", b"", b"cde"]);
        assert_eq!(f.call(nr::PWRITEV, [fd, iov, 3, 2, 0, 0]), ret(5));
        assert_eq!(f.contents("f"), b"01abcde789");
        assert_eq!(f.offset(fd), 0, "the file offset stays");
        let iov = f.iovecs(&[b"xyz", b"....."]);
        assert_eq!(
            f.call(nr::PREADV, [fd, iov, 2, 6, 0, 0]),
            ret(4),
            "short at the end"
        );
        assert_eq!(f.read(f.scratch + 4096, 5), b"e789.");
        assert_eq!(f.offset(fd), 0);
        // Version 2: flags, and -1 for the file offset.
        assert_eq!(f.call(nr::PREADV2, [fd, iov, 1, u64::MAX, 0, 0]), ret(3));
        assert_eq!(f.read(f.scratch + 4096, 3), b"01a");
        assert_eq!(f.offset(fd), 3);
        let iov = f.iovecs(&[b"!"]);
        assert_eq!(f.call(nr::PWRITEV2, [fd, iov, 1, u64::MAX, 0, 0]), ret(1));
        assert_eq!(f.call(nr::PWRITEV2, [fd, iov, 1, 0, 0, RWF_APPEND]), ret(1));
        assert_eq!(f.call(nr::PWRITEV2, [fd, iov, 1, 1, 0, RWF_DSYNC]), ret(1));
        assert_eq!(f.contents("f"), b"0!a!cde789!");
        assert_eq!(f.call(nr::PREADV2, [fd, iov, 1, 0, 0, RWF_DSYNC]), ret(1));
    }

    #[test]
    fn vectored_positioned_errors() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"data", O_RDWR);
        let write_only = f.open("f", O_WRONLY);
        let read_only = f.open("f", 0);
        let (read, write) = f.pipe(0);
        let iov = f.iovecs(&[b"x"]);
        assert_eq!(
            f.call(nr::PREADV, [fd, iov, 1, u64::MAX, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::PWRITEV, [fd, iov, 1, u64::MAX, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::PREADV, [write_only, iov, 1, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            f.call(nr::PWRITEV, [read_only, iov, 1, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            f.call(nr::PREADV, [read, iov, 1, 0, 0, 0]),
            err(Errno::ESPIPE)
        );
        assert_eq!(
            f.call(nr::PWRITEV, [write, iov, 1, 0, 0, 0]),
            err(Errno::ESPIPE)
        );
        for number in [nr::PREADV2, nr::PWRITEV2] {
            assert_eq!(
                f.call(number, [fd, iov, 1, 0, 0, RWF_ATOMIC]),
                err(Errno::EOPNOTSUPP)
            );
        }
        assert_eq!(
            f.call(nr::PREADV, [fd, iov, 1025, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::PWRITEV, [fd, 0x10, 1, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn pwrite_appends_to_an_append_only_description() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"abcdef", O_WRONLY | O_APPEND);
        f.p.mm.write_user(f.scratch, b"XY").unwrap();
        assert_eq!(f.call(nr::PWRITE64, [fd, f.scratch, 2, 1, 0, 0]), ret(2));
        assert_eq!(f.contents("f"), b"abcdefXY");
        let iov = f.iovecs(&[b"Z"]);
        assert_eq!(f.call(nr::PWRITEV, [fd, iov, 1, 0, 0, 0]), ret(1));
        assert_eq!(f.contents("f"), b"abcdefXYZ");
    }

    #[test]
    fn sendfile_copies_from_a_file() {
        let mut f = Fixture::new();
        let input = f.file("in", b"0123456789", 0);
        let out = f.file("out", b"", O_WRONLY);
        let at = f.scratch + 512;
        // From a given offset, which it updates, leaving the file's own.
        f.put_u64(at, 2);
        assert_eq!(f.call(nr::SENDFILE, [out, input, at, 3, 0, 0]), ret(3));
        assert_eq!(f.get_u64(at), 5);
        assert_eq!(f.offset(input), 0);
        // From the file offset, which it advances; short at the end.
        assert_eq!(f.call(nr::SENDFILE, [out, input, 0, 100, 0, 0]), ret(10));
        assert_eq!(f.offset(input), 10);
        assert_eq!(f.call(nr::SENDFILE, [out, input, 0, 100, 0, 0]), ret(0));
        assert_eq!(f.contents("out"), b"2340123456789");
        assert_eq!(f.call(nr::SENDFILE, [out, input, at, 0, 0, 0]), ret(0));
    }

    #[test]
    fn sendfile_waits_for_room_in_a_pipe() {
        let mut f = Fixture::new();
        let big = vec![b'x'; 100_000];
        let input = f.file("in", &big, 0);
        let (read, write) = f.pipe(0);
        // A pipe holds 64 KiB: it takes what fits.
        let Ok(SyscallResult::Return(sent)) =
            f.call(nr::SENDFILE, [write, input, 0, 100_000, 0, 0])
        else {
            panic!("sendfile");
        };
        assert!(sent > 0 && sent < 100_000);
        let Ok(SyscallResult::Block(block)) =
            f.call(nr::SENDFILE, [write, input, 0, 100_000, 0, 0])
        else {
            panic!("the pipe is full");
        };
        // Reading makes room, which wakes it.
        let buf = f.scratch + 4096;
        assert_eq!(f.call(nr::READ, [read, buf, 4096, 0, 0, 0]), ret(4096));
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            f.p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(4096)
        );
        assert_eq!(f.offset(input), sent + 4096);
        let Ok(SyscallResult::Block(block)) = f.call(nr::SENDFILE, [write, input, 0, 1, 0, 0])
        else {
            panic!("full again");
        };
        assert_eq!(
            f.p.finish_block(&block, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
        // Non-blocking, it fails instead.
        let (_, full) = f.pipe(O_NONBLOCK);
        let at = f.scratch + 512;
        f.put_u64(at, 0);
        let filled = f.call(nr::SENDFILE, [full, input, at, 70_000, 0, 0]);
        assert!(matches!(filled, Ok(SyscallResult::Return(n)) if n < 70_000));
        assert_eq!(
            f.call(nr::SENDFILE, [full, input, at, 1, 0, 0]),
            err(Errno::EAGAIN)
        );
    }

    #[test]
    fn sendfile_errors() {
        let mut f = Fixture::new();
        let input = f.file("in", b"data", 0);
        let out = f.file("out", b"", O_WRONLY);
        let appending = f.open("out", O_WRONLY | O_APPEND);
        let write_only = f.open("in", O_WRONLY);
        let (read, write) = f.pipe(0);
        let at = f.scratch + 512;
        assert_eq!(
            f.call(nr::SENDFILE, [out, write_only, 0, 4, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            f.call(nr::SENDFILE, [input, input, 0, 4, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            f.call(nr::SENDFILE, [out, read, 0, 4, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::SENDFILE, [appending, input, 0, 4, 0, 0]),
            err(Errno::EINVAL)
        );
        f.put_u64(at, u64::MAX);
        assert_eq!(
            f.call(nr::SENDFILE, [write, input, at, 4, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            f.call(nr::SENDFILE, [write, input, 0x10, 4, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            f.call(nr::SENDFILE, [99, input, 0, 4, 0, 0]),
            err(Errno::EBADF)
        );
        // Writing to a broken pipe raises SIGPIPE, and returns EPIPE when
        // SIGPIPE is ignored.
        assert_eq!(f.call(nr::CLOSE, [read, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::SENDFILE, [write, input, 0, 4, 0, 0]),
            Ok(SyscallResult::Killed(crate::signal::Signal::SIGPIPE))
        );
        let mut ignore = [0u8; 32];
        ignore[..8].copy_from_slice(&1u64.to_le_bytes()); // SIG_IGN
        f.p.mm.write_user(at, &ignore).unwrap();
        assert_eq!(f.call(nr::RT_SIGACTION, [13, at, 0, 8, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::SENDFILE, [write, input, 0, 4, 0, 0]),
            err(Errno::EPIPE)
        );
    }

    #[test]
    fn copy_file_range_copies_between_files() {
        let mut f = Fixture::new();
        let input = f.file("in", b"0123456789", 0);
        let out = f.file("out", b"abcdefghij", O_RDWR);
        let (at_in, at_out) = (f.scratch + 512, f.scratch + 520);
        f.put_u64(at_in, 4);
        f.put_u64(at_out, 8);
        let call = |f: &mut Fixture, off_in, off_out, len| {
            f.call(nr::COPY_FILE_RANGE, [input, off_in, out, off_out, len, 0])
        };
        assert_eq!(call(&mut f, at_in, at_out, 4), ret(4));
        assert_eq!(f.contents("out"), b"abcdefgh4567");
        assert_eq!((f.get_u64(at_in), f.get_u64(at_out)), (8, 12));
        assert_eq!((f.offset(input), f.offset(out)), (0, 0));
        // From and to the file offsets, which advance; short at the end.
        assert_eq!(call(&mut f, 0, 0, 100), ret(10));
        assert_eq!(f.contents("out"), b"012345678967");
        assert_eq!((f.offset(input), f.offset(out)), (10, 10));
        assert_eq!(call(&mut f, 0, 0, 100), ret(0), "at the end");
        // Within one file, if the ranges do not overlap.
        f.put_u64(at_in, 0);
        f.put_u64(at_out, 6);
        let fd = out;
        assert_eq!(
            f.call(nr::COPY_FILE_RANGE, [fd, at_in, fd, at_out, 6, 0]),
            ret(6)
        );
        assert_eq!(f.contents("out"), b"012345012345");
    }

    #[test]
    fn copy_file_range_errors() {
        let mut f = Fixture::new();
        let input = f.file("in", b"data", O_RDWR);
        let out = f.file("out", b"", O_WRONLY);
        let appending = f.open("out", O_WRONLY | O_APPEND);
        let dir = f.open(".", O_DIRECTORY);
        let (read, _) = f.pipe(0);
        let (a, b) = (f.scratch + 512, f.scratch + 520);
        let call = |f: &mut Fixture, fd_in, off_in, fd_out, off_out, len, flags| {
            f.call(
                nr::COPY_FILE_RANGE,
                [fd_in, off_in, fd_out, off_out, len, flags],
            )
        };
        assert_eq!(call(&mut f, input, 0, out, 0, 4, 1), err(Errno::EINVAL));
        assert_eq!(call(&mut f, out, 0, input, 0, 4, 0), err(Errno::EBADF));
        assert_eq!(
            call(&mut f, input, 0, appending, 0, 4, 0),
            err(Errno::EBADF)
        );
        assert_eq!(call(&mut f, dir, 0, out, 0, 4, 0), err(Errno::EISDIR));
        assert_eq!(call(&mut f, read, 0, out, 0, 4, 0), err(Errno::EINVAL));
        f.put_u64(a, u64::MAX);
        assert_eq!(call(&mut f, input, a, out, 0, 4, 0), err(Errno::EINVAL));
        // Overlapping ranges of one file.
        f.put_u64(a, 0);
        f.put_u64(b, 2);
        assert_eq!(call(&mut f, input, a, input, b, 4, 0), err(Errno::EINVAL));
        assert_eq!(call(&mut f, input, b, input, a, 4, 0), err(Errno::EINVAL));
        assert_eq!(call(&mut f, 99, 0, out, 0, 4, 0), err(Errno::EBADF));
    }

    /// The process must be free for its other threads meanwhile.
    #[test]
    fn a_flush_is_left_to_the_runtime() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"data", O_RDWR);
        let iov = f.iovecs(&[b"x"]);
        let Ok(SyscallResult::Return(map)) =
            f.call(nr::MMAP, [0, 4096, PROT_RW, MAP_SHARED, fd, 0])
        else {
            panic!("mmap");
        };
        let mut left = Vec::new();
        for (number, args) in [
            (nr::FSYNC, [fd, 0, 0, 0, 0, 0]),
            (nr::FDATASYNC, [fd, 0, 0, 0, 0, 0]),
            (nr::SYNCFS, [fd, 0, 0, 0, 0, 0]),
            (nr::PWRITEV2, [fd, iov, 1, 0, 0, 2]),
            (nr::MSYNC, [map, 4096, MS_SYNC, 0, 0, 0]),
        ] {
            let before = syncs();
            let Ok(SyscallResult::Flush(flush)) = f.p.syscall(number, args) else {
                panic!("{number} did not leave it");
            };
            assert_eq!(syncs(), before, "{number}");
            left.push(flush);
        }
        // Closing the file or unmapping it meanwhile changes nothing.
        assert_eq!(f.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::MUNMAP, [map, 4096, 0, 0, 0, 0]), ret(0));
        let before = syncs();
        let gave: Vec<u64> = left.iter().map(crate::syscall::Flush::run).collect();
        assert_eq!(gave, [0, 0, 0, 1, 0]);
        assert_eq!(syncs(), before + 5);
        assert_eq!(left[0], left[1], "the same file");
        assert_eq!(left[2], left[2].clone());
        assert_eq!(left[4], left[4].clone());
        assert_ne!(left[0], left[2]);
    }

    #[test]
    fn syncs_reach_the_disk_only_when_asked() {
        let mut f = Fixture::new();
        let fd = f.file("f", &[b'.'; 8192], O_RDWR);
        let (read, _) = f.pipe(0);
        let before = syncs();
        assert_eq!(f.call(nr::FSYNC, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::FDATASYNC, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::SYNCFS, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(syncs(), before + 3);
        assert_eq!(f.call(nr::SYNCFS, [read, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::SYNC_FILE_RANGE, [fd, 0, 8, 7, 0, 0]), ret(0));
        assert_eq!(syncs(), before + 3, "nothing to sync");

        // Writes sync with RWF_DSYNC or RWF_SYNC, if they write anything.
        let iov = f.iovecs(&[b"x", b""]);
        for (flags, count, synced) in [(0, 1, 0), (2, 1, 1), (4, 1, 1), (6, 1, 1), (2, 0, 0)] {
            let before = syncs();
            let _ = f.call(nr::PWRITEV2, [fd, iov, count, 0, 0, flags]);
            assert_eq!(syncs(), before + synced, "{flags} {count}");
            let before_read = syncs();
            assert_eq!(f.call(nr::PREADV2, [fd, iov, 1, 0, 0, flags]), ret(1));
            assert_eq!(syncs(), before_read, "reads never sync");
            let _ = f.call(nr::PWRITEV2, [fd, iov + 16, 1, 0, 0, flags]);
            assert_eq!(syncs(), before + synced, "an empty write syncs nothing");
            let before = syncs();
            let _ = f.call(nr::PWRITEV2, [fd, 0x10, 1, 0, 0, flags]);
            assert_eq!(syncs(), before, "a failed write syncs nothing");
        }

        // msync only with MS_SYNC, and only shared file mappings.
        let Ok(SyscallResult::Return(map)) =
            f.call(nr::MMAP, [0, 8192, PROT_RW, MAP_SHARED, fd, 0])
        else {
            panic!("mmap");
        };
        let before = syncs();
        assert_eq!(f.call(nr::MSYNC, [map, 8192, MS_ASYNC, 0, 0, 0]), ret(0));
        assert_eq!(
            f.call(nr::MSYNC, [map, 8192, MS_INVALIDATE, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            f.call(nr::MSYNC, [f.scratch, 4096, MS_SYNC, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(syncs(), before);
        assert_eq!(
            f.call(nr::MSYNC, [map + 4096, 4096, MS_SYNC, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(syncs(), before + 1);
    }

    #[test]
    fn named_pipes_are_not_files() {
        let mut f = Fixture::new();
        let (read, write) = f.fifo("p");
        let out = f.file("out", b"", O_RDWR);
        // A device is neither.
        std::fs::create_dir(f.host("dev")).unwrap();
        let null = f.open("dev/null", O_WRONLY);
        assert_eq!(
            f.call(nr::FALLOCATE, [null, 0, 0, 4, 0, 0]),
            err(Errno::ENODEV)
        );
        assert_eq!(
            f.call(nr::SYNC_FILE_RANGE, [read, 0, 4, 0, 0, 0]),
            err(Errno::ESPIPE)
        );
        assert_eq!(
            f.call(nr::FALLOCATE, [write, 0, 0, 4, 0, 0]),
            err(Errno::ESPIPE)
        );
        assert_eq!(
            f.call(nr::SENDFILE, [out, read, 0, 4, 0, 0]),
            err(Errno::EINVAL)
        );
        for (from, to) in [(read, out), (out, write)] {
            assert_eq!(
                f.call(nr::COPY_FILE_RANGE, [from, 0, to, 0, 4, 0]),
                err(Errno::EINVAL)
            );
        }
    }

    #[test]
    fn a_blocked_flock_looks_again_soon() {
        let mut f = Fixture::new();
        let a = f.file("f", b"", O_RDWR);
        let b = f.open("f", O_RDWR);
        assert_eq!(f.call(nr::FLOCK, [a, LOCK_EX, 0, 0, 0, 0]), ret(0));
        let asked = std::time::Instant::now();
        let Ok(SyscallResult::Block(block)) = f.call(nr::FLOCK, [b, LOCK_SH, 0, 0, 0, 0]) else {
            panic!("locked by a");
        };
        let deadline = block.deadline().expect("looks again");
        assert!(deadline > asked && deadline <= asked + std::time::Duration::from_secs(1));
    }

    #[test]
    fn large_ranges_go_a_chunk_at_a_time() {
        let mut f = Fixture::new();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let fd = f.file("big", &data, O_RDWR);
        // Zeroing, from an offset.
        let mode = ZERO_RANGE | KEEP_SIZE;
        assert_eq!(
            f.call(nr::FALLOCATE, [fd, mode, 1000, 150_000, 0, 0]),
            ret(0)
        );
        let mut expected = data.clone();
        expected[1000..151_000].fill(0);
        assert_eq!(f.contents("big"), expected);
        // Copying, to an offset.
        let out = f.file("out", b"", O_RDWR);
        let at = f.scratch + 512;
        f.put_u64(at, 7);
        let n = expected.len() as u64;
        assert_eq!(f.call(nr::COPY_FILE_RANGE, [fd, 0, out, at, n, 0]), ret(n));
        assert_eq!(f.contents("out")[7..], expected);
        // Sending.
        let sent = f.file("sent", b"", O_WRONLY);
        assert_eq!(f.call(nr::LSEEK, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.call(nr::SENDFILE, [sent, fd, 0, n + 1, 0, 0]), ret(n));
        assert_eq!(f.contents("sent"), expected);
        // Gathered and scattered, with a big buffer after a small one.
        let big = f.memory(160 * 1024);
        f.p.mm.write_user(big, &data[..150_000]).unwrap();
        f.p.mm.write_user(f.scratch + 4096, b"ab").unwrap();
        let iov = f.scratch;
        let vectors = [(f.scratch + 4096, 2), (0x10, 0), (big, 150_000)];
        for (i, (base, len)) in vectors.into_iter().enumerate() {
            let entry = [base.to_le_bytes(), u64::to_le_bytes(len)].concat();
            f.p.mm.write_user(iov + 16 * i as u64, &entry).unwrap();
        }
        assert_eq!(f.call(nr::PWRITEV, [out, iov, 3, 5, 0, 0]), ret(150_002));
        let written = f.contents("out");
        assert_eq!(&written[5..7], b"ab");
        assert_eq!(written[7..150_007], data[..150_000]);
        f.p.mm.write_user(big, &[0; 150_000]).unwrap();
        assert_eq!(f.call(nr::PREADV, [out, iov, 3, 5, 0, 0]), ret(150_002));
        assert_eq!(f.read(f.scratch + 4096, 2), b"ab");
        assert_eq!(f.read(big, 150_000), data[..150_000]);
    }

    #[test]
    fn a_fault_partway_makes_a_short_write() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"", O_RDWR);
        let iov = f.scratch;
        f.p.mm.write_user(f.scratch + 4096, b"abc").unwrap();
        for (i, (base, len)) in [(f.scratch + 4096, 3), (0x10, 4)].into_iter().enumerate() {
            let entry = [u64::to_le_bytes(base), u64::to_le_bytes(len)].concat();
            f.p.mm.write_user(iov + 16 * i as u64, &entry).unwrap();
        }
        assert_eq!(f.call(nr::PWRITEV, [fd, iov, 2, 2, 0, 0]), ret(3));
        assert_eq!(f.contents("f"), b"\0\0abc");
        assert_eq!(f.call(nr::PREADV, [fd, iov, 2, 0, 0, 0]), ret(3));
    }

    #[test]
    fn copies_check_their_ends_in_order() {
        let mut f = Fixture::new();
        let input = f.file("in", b"0123456789", O_RDWR);
        let write_only = f.open("in", O_WRONLY);
        let appending = f.file("out", b"", O_WRONLY | O_APPEND);
        let read_only = f.open("out", 0);
        // An unreadable source is EBADF before an appending target is
        // EINVAL.
        assert_eq!(
            f.call(nr::SENDFILE, [appending, write_only, 0, 4, 0, 0]),
            err(Errno::EBADF)
        );
        // An unwritable target is EBADF even with nothing to copy.
        let at = f.scratch + 512;
        f.put_u64(at, 10);
        assert_eq!(
            f.call(nr::COPY_FILE_RANGE, [input, at, read_only, 0, 4, 0]),
            err(Errno::EBADF)
        );
        // Ranges of one file that only touch do not overlap.
        let (from, to) = (f.scratch + 512, f.scratch + 520);
        f.put_u64(from, 6);
        f.put_u64(to, 2);
        assert_eq!(
            f.call(nr::COPY_FILE_RANGE, [input, from, input, to, 4, 0]),
            ret(4)
        );
        assert_eq!(f.contents("in"), b"0167896789");
    }

    #[test]
    fn a_copy_that_writes_nothing_fails() {
        let mut f = Fixture::new();
        let input = f.file("in", b"data", 0);
        let sealed = f.memfd(b"....");
        assert_eq!(
            f.call(nr::FCNTL, [sealed, F_ADD_SEALS, SEAL_WRITE, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            f.call(nr::COPY_FILE_RANGE, [input, 0, sealed, 0, 4, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(f.offset(input), 0, "nothing consumed");
    }

    #[test]
    fn truncate_sets_the_size_of_a_file_by_its_path() {
        let mut f = Fixture::new();
        let shared = f.file("f", b"abcdef", O_RDWR);
        std::fs::create_dir(f.host("dir")).unwrap();
        let fifo = std::ffi::CString::new(f.host("fifo").to_str().unwrap()).unwrap();
        // SAFETY: the path is a C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        // A page past the new end is gone from mappings too.
        const SHARED: u64 = 1;
        let Ok(SyscallResult::Return(map)) = f.call(nr::MMAP, [0, 4096, 1, SHARED, shared, 0])
        else {
            panic!("mmap");
        };
        assert_eq!(f.read(map, 3), b"abc");
        let mut truncate = |name: &str, length: u64| {
            let path = f.scratch;
            let text = format!("{name}\0");
            f.p.mm.write_user(path, text.as_bytes()).unwrap();
            f.call(nr::TRUNCATE, [path, length, 0, 0, 0, 0])
        };
        assert_eq!(truncate("/f", 3), ret(0));
        assert_eq!(truncate("/f", u64::MAX), err(Errno::EINVAL));
        assert_eq!(truncate("/none", 0), err(Errno::ENOENT));
        assert_eq!(truncate("/dir", 0), err(Errno::EISDIR));
        assert_eq!(truncate("/fifo", 0), err(Errno::EINVAL));
        assert_eq!(f.contents("f"), b"abc");
        assert_eq!(f.read(map, 3), b"abc");
        let path = f.scratch;
        f.p.mm.write_user(path, b"/f\0").unwrap();
        assert_eq!(f.call(nr::TRUNCATE, [path, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(f.contents("f"), b"");
        assert_eq!(f.p.mm.read_user(map, &mut [0]), Err(Errno::EFAULT));
    }

    #[test]
    fn advice_on_reading_is_checked() {
        let mut f = Fixture::new();
        let fd = f.file("f", b"abcd", O_RDWR);
        let (read, _) = f.pipe(0);
        let mut advise = |fd, len: u64, advice| f.call(nr::FADVISE64, [fd, 0, len, advice, 0, 0]);
        for advice in 0..=5 {
            assert_eq!(advise(fd, 0, advice), ret(0));
        }
        assert_eq!(advise(fd, i64::MAX as u64, 3), ret(0));
        assert_eq!(advise(fd, 0, 6), err(Errno::EINVAL));
        assert_eq!(advise(fd, 1 << 63, 3), err(Errno::EINVAL));
        assert_eq!(advise(read, 0, 9), err(Errno::ESPIPE));
        assert_eq!(advise(99, 0, 0), err(Errno::EBADF));
    }

    #[test]
    fn a_pipe_holds_as_much_as_asked() {
        const SET: u64 = 1031;
        const GET: u64 = 1032;
        const MIB: u64 = 1 << 20;
        let mut f = Fixture::new();
        let file = f.file("f", b"", O_RDWR);
        let (read, write) = f.pipe(0);
        let mut fcntl = |fd, cmd, arg| f.call(nr::FCNTL, [fd, cmd, arg, 0, 0, 0]);
        assert_eq!(fcntl(read, GET, 0), ret(65536));
        // Whole pages, and a power of two of them, from either end.
        assert_eq!(fcntl(write, SET, 0x21000), ret(0x40000));
        assert_eq!(fcntl(read, GET, 0), ret(0x40000));
        assert_eq!(fcntl(read, SET, 0), ret(4096));
        assert_eq!(fcntl(read, SET, MIB), ret(MIB));
        assert_eq!(fcntl(read, SET, MIB + 1), err(Errno::EPERM));
        assert_eq!(fcntl(read, SET, (1 << 31) + 1), err(Errno::EINVAL));
        assert_eq!(fcntl(file, SET, 4096), err(Errno::EBADF));
        assert_eq!(fcntl(file, GET, 0), err(Errno::EBADF));
        // Never less than is in it.
        f.p.mm.write_user(f.scratch, &[1; 4097]).unwrap();
        let args = [write, f.scratch, 4097, 0, 0, 0];
        assert_eq!(f.call(nr::WRITE, args), ret(4097));
        let smallest = [read, SET, 4096, 0, 0, 0];
        assert_eq!(f.call(nr::FCNTL, smallest), err(Errno::EBUSY));
        let args = [read, f.scratch, 1, 0, 0, 0];
        assert_eq!(f.call(nr::READ, args), ret(1));
        assert_eq!(f.call(nr::FCNTL, smallest), ret(4096));
        // Root may ask for more, and keeps it from then on.
        let own = f.p.credentials().clone();
        f.p.set_credentials(crate::creds::Credentials::new(0, 0));
        assert_eq!(
            f.call(nr::FCNTL, [read, SET, 2 * MIB, 0, 0, 0]),
            ret(2 * MIB)
        );
        f.p.set_credentials(own);
        assert_eq!(
            f.call(nr::FCNTL, [read, SET, 2 * MIB, 0, 0, 0]),
            ret(2 * MIB)
        );
        let more = f.call(nr::FCNTL, [read, SET, 4 * MIB, 0, 0, 0]);
        assert_eq!(more, err(Errno::EPERM));
        f.p.set_credentials(crate::creds::Credentials::new(0, 0));
        let most = f.call(nr::FCNTL, [read, SET, 1 << 31, 0, 0, 0]);
        assert_eq!(most, ret(1 << 31));
        f.p.set_credentials(crate::creds::Credentials::new(501, 20));
        // One of the host's is as big as it is.
        let name = std::ffi::CString::new(f.host("fifo").to_str().unwrap()).unwrap();
        // SAFETY: the path is a C string.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let fifo = f.open("fifo", O_RDWR);
        let mut fcntl = |cmd, arg| f.call(nr::FCNTL, [fifo, cmd, arg, 0, 0, 0]);
        assert_eq!(fcntl(GET, 0), ret(65536));
        assert_eq!(fcntl(SET, 4096), ret(65536));
        assert_eq!(fcntl(SET, 65537), err(Errno::EPERM));
    }

    #[test]
    fn files_have_no_verity() {
        let mut f = Fixture::new();
        let file = f.file("f", b"", O_RDWR);
        let (read, _) = f.pipe(0);
        for request in [0x4080_6685, 0xc004_6686] {
            let refused = f.call(nr::IOCTL, [file, request, 0, 0, 0, 0]);
            assert_eq!(refused, err(Errno::EOPNOTSUPP));
            assert!(f.call(nr::IOCTL, [read, request, 0, 0, 0, 0]).is_err());
        }
    }

    #[test]
    fn removing_pages_zeroes_them_in_the_file() {
        const REMOVE: u64 = 9;
        const SHARED: u64 = 1;
        const PRIVATE: u64 = 2;
        let mut f = Fixture::new();
        let fd = f.file("f", &[7; 3 * 4096 + 5], O_RDWR);
        let read_only = f.open("f", 0);
        let mut map = |prot, flags, fd| {
            let args = [0, 4 * 4096, prot, flags, fd, 0];
            match f.call(nr::MMAP, args) {
                Ok(SyscallResult::Return(at)) => at,
                other => panic!("mmap: {other:?}"),
            }
        };
        let (shared, private) = (map(3, SHARED, fd), map(3, PRIVATE, fd));
        let never_written = map(1, SHARED, read_only);
        let anonymous = map(3, PRIVATE | 0x20, 0);
        let mut remove = |at, pages: u64| f.call(nr::MADVISE, [at, pages * 4096, REMOVE, 0, 0, 0]);
        assert_eq!(remove(shared + 4096, 1), ret(0));
        assert_eq!(remove(shared + 3 * 4096, 1), ret(0));
        assert_eq!(remove(private, 1), err(Errno::EACCES));
        assert_eq!(remove(never_written, 1), err(Errno::EACCES));
        assert_eq!(remove(anonymous, 1), err(Errno::EINVAL));
        assert_eq!(remove(shared + 1, 1), err(Errno::EINVAL));
        let left = [vec![7; 4096], vec![0; 4096], vec![7; 4096], vec![0; 5]].concat();
        assert_eq!(f.contents("f"), left);
        assert_eq!(f.read(shared, 3 * 4096), left[..3 * 4096]);
        assert_eq!(f.call(nr::MLOCK, [shared, 4096, 0, 0, 0, 0]), ret(0));
        let locked = f.call(nr::MADVISE, [shared, 4096, REMOVE, 0, 0, 0]);
        assert_eq!(locked, err(Errno::EINVAL));
    }
}
