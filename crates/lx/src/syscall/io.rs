//! Reading and writing: `read`, `pread64`, `readv`, `write`, `pwrite64`,
//! `writev`.
//!
//! Host files never block the caller: the host call returns. Pipes,
//! eventfds and timerfds report `EAGAIN` instead of blocking, and unless the descriptor
//! is non-blocking the call then sleeps until the object changes and tries
//! again, keeping what it has already written (see [`Io`]).

use std::sync::Arc;

use super::{SysError, SyscallResult};
use crate::errno::Errno;
use crate::fs::{Description, Object, OpenFile, PIPE_BUF, fd_arg};
use crate::layout::{PAGE_SIZE, to_usize};
use crate::process::Process;
use crate::signal::Signal;
use crate::vma::Access;
use crate::wait::{WaitEnd, Waiter, events};

use super::pending::Sender;
use super::signal::Target;
use super::thread::Block;

/// Linux caps a single read or write at `MAX_RW_COUNT` (2 GiB minus a page).
pub(super) const MAX_RW_COUNT: u64 = 0x7fff_f000;
/// Linux's `UIO_MAXIOV`.
const UIO_MAXIOV: u64 = 1024;
/// Bytes moved per host call.
const CHUNK: usize = 64 * 1024;
/// The longest message written: more than any reader of a file asks for.
const MAX_MESSAGE: u64 = 4_194_304;

/// A `read`, `readv`, `write` or `writev` in progress, which a sleep may
/// interrupt: retried when woken, it goes on where it stopped.
#[derive(Debug, Clone)]
pub(super) struct Io {
    file: Arc<Description>,
    write: bool,
    /// The guest buffers, as `(base, len)`.
    vectors: Vec<(u64, u64)>,
    /// Bytes already written by earlier tries (reads stop at the first
    /// data, so they never resume).
    done: u64,
}

impl Io {
    /// The description, the buffers and whether it writes.
    pub(super) fn into_parts(self) -> (Arc<Description>, Vec<(u64, u64)>, bool) {
        (self.file, self.vectors, self.write)
    }

    /// The bytes asked for.
    fn total(&self) -> u64 {
        self.vectors.iter().map(|&(_, len)| len).sum()
    }
}

impl PartialEq for Io {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.file, &other.file)
            && (self.write, &self.vectors, self.done) == (other.write, &other.vectors, other.done)
    }
}

impl Eq for Io {}

/// Caps `vectors` to `MAX_RW_COUNT` bytes in all, as Linux does.
fn cap(vectors: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut left = MAX_RW_COUNT;
    vectors
        .into_iter()
        .map(|(base, len)| {
            let len = len.min(left);
            left -= len;
            (base, len)
        })
        .collect()
}

impl Process {
    pub(super) fn file(&self, fd: u64) -> Result<Arc<Description>, Errno> {
        Ok(Arc::clone(self.fds.get(fd_arg(fd)?)?))
    }

    /// Reads the `iovec` array at `iov`, rejecting totals Linux rejects.
    pub(super) fn read_iovecs(&mut self, iov: u64, count: u64) -> Result<Vec<(u64, u64)>, Errno> {
        if count > UIO_MAXIOV {
            return Err(Errno::EINVAL);
        }
        let mut raw = vec![0u8; to_usize(count) * 16];
        self.mm.read_user(iov, &mut raw)?;
        let mut total = 0u64;
        let mut vectors = Vec::with_capacity(raw.len() / 16);
        for entry in raw.as_chunks::<16>().0 {
            let base = u64::from_le_bytes(entry[..8].try_into().expect("8 bytes"));
            let len = u64::from_le_bytes(entry[8..].try_into().expect("8 bytes"));
            total = total
                .checked_add(len)
                .filter(|&t| t.cast_signed() >= 0)
                .ok_or(Errno::EINVAL)?;
            vectors.push((base, len));
        }
        Ok(cap(vectors))
    }

    pub(super) fn sys_read(&mut self, fd: u64, buf: u64, count: u64) -> SyscallOutcome {
        let file = self.file(fd)?;
        self.transfer(Io {
            file,
            write: false,
            vectors: cap(vec![(buf, count)]),
            done: 0,
        })
    }

    pub(super) fn sys_readv(&mut self, fd: u64, iov: u64, count: u64) -> SyscallOutcome {
        let file = self.file(fd)?;
        let vectors = self.read_iovecs(iov, count)?;
        self.transfer(Io {
            file,
            write: false,
            vectors,
            done: 0,
        })
    }

    pub(super) fn sys_write(&mut self, fd: u64, buf: u64, count: u64) -> SyscallOutcome {
        let file = self.file(fd)?;
        self.transfer(Io {
            file,
            write: true,
            vectors: cap(vec![(buf, count)]),
            done: 0,
        })
    }

    pub(super) fn sys_writev(&mut self, fd: u64, iov: u64, count: u64) -> SyscallOutcome {
        let file = self.file(fd)?;
        let vectors = self.read_iovecs(iov, count)?;
        self.transfer(Io {
            file,
            write: true,
            vectors,
            done: 0,
        })
    }

    pub(super) fn sys_pread64(
        &mut self,
        fd: u64,
        buf: u64,
        count: u64,
        offset: u64,
    ) -> SyscallOutcome {
        let vectors = cap(vec![(buf, count)]);
        let file = self.file(fd)?;
        if let Some(Object::Cgroup(control)) = file.object_ref() {
            if !file.is_readable() {
                return Err(Errno::EBADF.into());
            }
            if offset.cast_signed() < 0 {
                return Err(Errno::EINVAL.into());
            }
            return Ok(SyscallResult::Return(
                self.read_into(&vectors, |chunk, at| {
                    control.read_at(offset.saturating_add(at), chunk)
                })?,
            ));
        }
        let file = self.positioned(fd, offset, false)?;
        if let Some(reading) = self.reading(&file, offset, (buf, count)) {
            return Ok(SyscallResult::Read(reading));
        }
        Ok(SyscallResult::Return(
            self.read_at(&file, &vectors, offset)?,
        ))
    }

    pub(super) fn sys_pwrite64(
        &mut self,
        fd: u64,
        buf: u64,
        count: u64,
        offset: u64,
    ) -> Result<u64, SysError> {
        let file = self.positioned(fd, offset, true)?;
        Ok(self.write_at(&file, &cap(vec![(buf, count)]), offset)?)
    }

    /// The host file a positioned read or write of `fd` at `offset` goes
    /// to, checked as Linux checks it: open for the access (`EBADF`), the
    /// offset not negative (`EINVAL`), and a file with positions, not a
    /// pipe or socket (`ESPIPE`).
    pub(super) fn positioned(
        &self,
        fd: u64,
        offset: u64,
        write: bool,
    ) -> Result<Arc<OpenFile>, Errno> {
        let file = self.file(fd)?;
        let allowed = if write {
            file.is_writable()
        } else {
            file.is_readable()
        };
        if !allowed {
            return Err(Errno::EBADF);
        }
        if offset.cast_signed() < 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Arc::clone(file.host_or(Errno::ESPIPE)?))
    }

    /// Reads host `file` from `offset` into the buffers, without moving the
    /// file offset, as `pread64` and `preadv` do.
    /// Raises `SIGPIPE` on the calling thread, as Linux does when a write to a
    /// pipe or socket hits `EPIPE`.
    pub(super) fn raise_sigpipe(&mut self) -> Result<SyscallResult, SysError> {
        self.send_self(
            u64::from(Signal::SIGPIPE.number()),
            Some(Target::Thread(self.current_tid())),
            Sender::Kill,
        )
    }

    pub(super) fn read_at(
        &mut self,
        file: &OpenFile,
        vectors: &[(u64, u64)],
        offset: u64,
    ) -> Result<u64, Errno> {
        self.read_into(vectors, |chunk, at| file.pread(chunk, offset + at))
    }

    /// Writes the buffers to host `file` from `offset`, without moving the
    /// file offset, as `pwrite64` and `pwritev` do. It stops at a short
    /// write, or at the first byte it cannot read (`EFAULT` if that is the
    /// first); an error after some bytes makes a short write.
    pub(super) fn write_at(
        &mut self,
        file: &OpenFile,
        vectors: &[(u64, u64)],
        offset: u64,
    ) -> Result<u64, Errno> {
        match self.write_gathered(vectors, 0, |chunk, at| file.pwrite(chunk, offset + at)) {
            (0, Some(errno)) => Err(errno),
            (done, _) => Ok(done),
        }
    }

    /// Makes one try at `io`, and sleeps if a pipe or eventfd is not ready
    /// for all of it (unless the descriptor is non-blocking).
    pub(super) fn transfer(&mut self, io: Io) -> SyscallOutcome {
        if io.file.is_socket() {
            // Keeps a datagram whole, and passes the socket's own options.
            return self.socket_io(io);
        }
        let blocking = io.file.host().is_none() && !io.file.is_nonblocking();
        if !io.write {
            return match self.read_vectors(&io) {
                Err(Errno::EAGAIN) if blocking => Ok(self.wait_for_io(io)),
                result => Ok(SyscallResult::Return(result?)),
            };
        }
        let (written, stopped) = self.write_vectors(&io);
        let done = io.done + written;
        match stopped {
            // The pipe or eventfd is full: wait for room for the rest.
            Some(Errno::EAGAIN) | None if blocking && done < io.total() => {
                Ok(self.wait_for_io(Io { done, ..io }))
            }
            Some(Errno::EPIPE) => {
                // Linux raises SIGPIPE as well, even after a partial write.
                let raised = self.raise_sigpipe()?;
                match raised {
                    SyscallResult::Killed(_) => Ok(raised),
                    _ if done > 0 => Ok(SyscallResult::Return(done)),
                    _ => Err(Errno::EPIPE.into()),
                }
            }
            Some(errno) if done == 0 => Err(errno.into()),
            _ => Ok(SyscallResult::Return(done)),
        }
    }

    /// Sleeps until the object behind `io` may be ready, or a handler is
    /// due, in which case the call ends at once.
    fn wait_for_io(&mut self, io: Io) -> SyscallResult {
        if self.has_deliverable_signal() {
            return interrupted_io(io.done);
        }
        let waiter = Arc::new(Waiter::new());
        if io.write {
            let needed = if io.total() <= PIPE_BUF as u64 {
                to_usize(io.total())
            } else {
                1
            };
            io.file.wait_for_write(&waiter, needed);
        } else {
            io.file.wait(&waiter, events::IN);
        }
        self.block_on(&waiter);
        let deadline = io.file.next_instant();
        SyscallResult::Block(Block::for_io(waiter, deadline, io))
    }

    /// Reads into the buffers of `io` in order, stopping at the first short
    /// read: more data may never come (a terminal or pipe), and for a file
    /// it means the end.
    fn read_vectors(&mut self, io: &Io) -> Result<u64, Errno> {
        self.read_into(&io.vectors, |chunk, _| io.file.read(chunk))
    }

    /// Fills the buffers in order with `read(chunk, at)`, where `at` counts
    /// the bytes read before the chunk, stopping at the first short read.
    /// An error after some bytes is a short read.
    ///
    /// Like Linux, a read fills a buffer up to its first page that cannot
    /// be written, and fails with `EFAULT` only if that is the first byte.
    /// Each read asks for no more than fits, so no input is lost.
    pub(super) fn read_into(
        &mut self,
        vectors: &[(u64, u64)],
        mut read: impl FnMut(&mut [u8], u64) -> Result<usize, Errno>,
    ) -> Result<u64, Errno> {
        let mut done = 0u64;
        for &(base, len) in vectors {
            let fits = self.accessible_prefix(base, len, Access::Write);
            let result = if fits == 0 && len > 0 {
                Err(Errno::EFAULT)
            } else {
                let before = done;
                self.read_chunks(base, fits, |chunk, n| read(chunk, before + n))
            };
            match result {
                Ok(n) => {
                    done += n;
                    if n < len {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(errno) => return Err(errno),
            }
        }
        Ok(done)
    }

    /// Reads up to `count` bytes into guest memory at `buf` (already
    /// found to be writable), with `read(chunk, done)` filling each chunk.
    fn read_chunks(
        &mut self,
        buf: u64,
        count: u64,
        mut read: impl FnMut(&mut [u8], u64) -> Result<usize, Errno>,
    ) -> Result<u64, Errno> {
        let mut chunk = vec![0u8; CHUNK.min(to_usize(count))];
        let mut done = 0u64;
        while done < count {
            let len = CHUNK.min(to_usize(count - done));
            let n = match read(&mut chunk[..len], done) {
                Ok(n) => n,
                Err(_) if done > 0 => break,
                Err(errno) => return Err(errno),
            };
            self.mm.write_user(buf + done, &chunk[..n])?;
            done += n as u64;
            if n < len {
                break;
            }
        }
        Ok(done)
    }

    /// Writes the buffers of `io`, after the bytes earlier tries wrote.
    /// Returns how many more were written, and the error that stopped it
    /// early, if one did (else it stopped at the end, or at a short write).
    /// A write of at most `PIPE_BUF` bytes in all goes to a pipe whole or
    /// not at all, so it is gathered into one piece first. So is a message.
    fn write_vectors(&mut self, io: &Io) -> (u64, Option<Errno>) {
        let total = io.total();
        let message = io.file.takes_messages();
        if message && total > MAX_MESSAGE {
            return (0, Some(Errno::EINVAL));
        }
        if total <= PIPE_BUF as u64 || message {
            // Gathered up to the first byte that cannot be read; a write cut
            // short by a fault is no longer atomic, as on Linux.
            let mut data = Vec::with_capacity(to_usize(total));
            let mut fault = None;
            for &(base, len) in &io.vectors {
                let start = data.len();
                data.resize(start + to_usize(len), 0);
                let (copied, err) = self.mm.read_user_prefix(base, &mut data[start..]);
                data.truncate(start + copied);
                if err.is_some() {
                    fault = err;
                    break;
                }
            }
            let data = &data[to_usize(io.done).min(data.len())..];
            if data.is_empty() {
                return (0, fault);
            }
            return match write_retrying(&io.file, data, fault.is_none()) {
                Ok(n) if n == data.len() => (n as u64, fault),
                Ok(n) => (n as u64, None),
                Err(errno) => (0, Some(errno)),
            };
        }
        self.write_gathered(&io.vectors, io.done, |chunk, _| {
            write_retrying(&io.file, chunk, false)
        })
    }

    /// Writes the buffers in order, after the first `skip` bytes, with
    /// `write(chunk, at)`, where `at` counts the bytes written before the
    /// chunk. Returns how many were written, and the error that stopped it
    /// early, if one did (else it stopped at the end, or a short write).
    fn write_gathered(
        &mut self,
        vectors: &[(u64, u64)],
        mut skip: u64,
        mut write: impl FnMut(&[u8], u64) -> Result<usize, Errno>,
    ) -> (u64, Option<Errno>) {
        let mut done = 0u64;
        for &(base, len) in vectors {
            if skip >= len {
                skip -= len;
                continue;
            }
            let (base, len) = (base + skip, len - skip);
            skip = 0;
            let (n, stopped) = self.write_from_user(base, len, |chunk, at| write(chunk, done + at));
            done += n;
            if stopped.is_some() || n < len {
                return (done, stopped);
            }
        }
        (done, None)
    }

    /// Writes `count` bytes of guest memory at `buf` with `write(chunk,
    /// at)`, `at` counting the bytes before the chunk: returns how many
    /// were written and the error that stopped it early, if one did.
    fn write_from_user(
        &mut self,
        buf: u64,
        count: u64,
        mut write: impl FnMut(&[u8], u64) -> Result<usize, Errno>,
    ) -> (u64, Option<Errno>) {
        let mut chunk = vec![0u8; CHUNK.min(to_usize(count))];
        let mut done = 0u64;
        while done < count {
            let Some(addr) = buf.checked_add(done) else {
                return (done, Some(Errno::EFAULT));
            };
            let cap = CHUNK.min(to_usize(count - done));
            // Like Linux, write what is readable before a bad page.
            let (len, fault) = self.mm.read_user_prefix(addr, &mut chunk[..cap]);
            let written = if len == 0 {
                Ok(0)
            } else {
                write(&chunk[..len], done)
            };
            match written {
                Ok(n) => {
                    done += n as u64;
                    if fault.is_some() && n == len {
                        return (done, fault);
                    }
                    if n < len {
                        break;
                    }
                }
                Err(errno) => return (done, Some(errno)),
            }
        }
        (done, None)
    }

    /// How many bytes from `addr`, up to `len`, allow `access`: whole pages
    /// up to the first that does not.
    pub(super) fn accessible_prefix(&self, addr: u64, len: u64, access: Access) -> u64 {
        let limit = addr.saturating_add(len);
        let mut end = addr;
        while end < limit {
            let page_end = (end | (PAGE_SIZE - 1)).saturating_add(1);
            let step = page_end.min(limit) - end;
            if self.mm.check_user(end, step, access).is_err() {
                break;
            }
            end += step;
        }
        end - addr
    }

    /// Ends a read or write that slept.
    pub(super) fn finish_io(&mut self, io: Io, end: WaitEnd) -> SyscallResult {
        match end {
            // Woken, or a timerfd's expiration came: try again.
            WaitEnd::Woken | WaitEnd::TimedOut => match self.transfer(io) {
                Ok(result) => result,
                Err(SysError::Errno(errno)) => SyscallResult::Return(errno.as_syscall_return()),
                Err(SysError::Unsupported(what)) => unreachable!("a retried transfer: {what}"),
            },
            WaitEnd::Interrupted => interrupted_io(io.done),
        }
    }
}

/// A sleeping read or write cut short by a signal: what it moved, or else
/// it runs again after a handler with `SA_RESTART` (`EINTR` otherwise).
fn interrupted_io(done: u64) -> SyscallResult {
    if done > 0 {
        SyscallResult::Return(done)
    } else {
        SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
    }
}

/// What a call that may sleep returns.
pub(super) type SyscallOutcome = Result<SyscallResult, SysError>;

/// One write, retried if a host signal interrupts it.
fn write_retrying(file: &Description, data: &[u8], atomic: bool) -> Result<usize, Errno> {
    loop {
        match file.write(data, atomic) {
            Err(Errno::EINTR) => {}
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PAGE_SIZE, PIPE_BUF, SyscallResult};
    use crate::errno::Errno;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, process_with_file, ret};
    use crate::wait::WaitEnd;

    #[test]
    fn write_validates_descriptor_and_buffer() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::WRITE, [3, scratch, 1, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [1, 0x10, 1, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [1, scratch, 0, 0, 0, 0]),
            ret(0),
            "empty writes succeed"
        );
    }

    #[test]
    fn writev_validates_vectors() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::WRITEV, [1, scratch, 1025, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::WRITEV, [1, 0x10, 1, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // Two vectors whose lengths overflow when summed.
        let mut iov = Vec::new();
        for _ in 0..2 {
            iov.extend_from_slice(&scratch.to_le_bytes());
            iov.extend_from_slice(&(u64::MAX / 2 + 1).to_le_bytes());
        }
        p.mm.write_user(scratch, &iov).unwrap();
        assert_eq!(
            p.syscall(nr::WRITEV, [1, scratch, 2, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(p.syscall(nr::WRITEV, [1, scratch, 0, 0, 0, 0]), ret(0));
    }

    #[test]
    fn read_pread_and_readv() {
        let (mut p, scratch, fd, _dir) = process_with_file(b"0123456789");
        assert_eq!(p.syscall(nr::READ, [fd, scratch, 4, 0, 0, 0]), ret(4));
        assert_eq!(
            p.syscall(nr::PREAD64, [fd, scratch + 4, 3, 7, 0, 0]),
            ret(3)
        );
        let mut iov = Vec::new();
        for (base, len) in [(scratch + 100, 2), (scratch + 200, 100)] {
            iov.extend_from_slice(&u64::to_le_bytes(base));
            iov.extend_from_slice(&u64::to_le_bytes(len));
        }
        p.mm.write_user(scratch + 300, &iov).unwrap();
        assert_eq!(
            p.syscall(nr::READV, [fd, scratch + 300, 2, 0, 0, 0]),
            ret(6),
            "pread left the offset at 4"
        );
        let mut got = [0u8; 7];
        p.mm.read_user(scratch, &mut got).unwrap();
        assert_eq!(&got, b"0123789");
        let mut got = [0u8; 2];
        p.mm.read_user(scratch + 100, &mut got).unwrap();
        assert_eq!(&got, b"45");
        let mut got = [0u8; 4];
        p.mm.read_user(scratch + 200, &mut got).unwrap();
        assert_eq!(&got, b"6789");
        assert_eq!(
            p.syscall(nr::READ, [fd, scratch, 4, 0, 0, 0]),
            ret(0),
            "end of file"
        );
    }

    #[test]
    fn reads_stop_at_the_first_bad_page_and_lose_nothing() {
        let (mut p, scratch, fd, _dir) = process_with_file(b"abc");
        // Wholly unmapped: nothing is read.
        assert_eq!(
            p.syscall(nr::READ, [fd, 0x10, 3, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // Two good bytes before the end of the scratch mapping: as on
        // Linux, a short read of what fits.
        let tail = scratch + 16 * 4096 - 2;
        assert_eq!(p.syscall(nr::READ, [fd, tail, 3, 0, 0, 0]), ret(2));
        assert_eq!(
            p.syscall(nr::READ, [fd, scratch, 3, 0, 0, 0]),
            ret(1),
            "then the rest"
        );
        let mut got = [0u8; 1];
        p.mm.read_user(scratch, &mut got).unwrap();
        assert_eq!(&got, b"c");
        assert_eq!(p.syscall(nr::PREAD64, [fd, tail, 3, 0, 0, 0]), ret(2));
        assert_eq!(
            p.syscall(nr::PREAD64, [fd, 0x10, 3, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::PREAD64, [fd, scratch, 1, u64::MAX, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::READ, [99, scratch, 1, 0, 0, 0]),
            err(Errno::EBADF)
        );
    }

    #[test]
    fn writes_from_file_past_eof_or_unpopulated_userfaultfd_fail_cleanly() {
        let (mut p, scratch, file_fd, _dir) = process_with_file(b"hello");
        // Pipe to receive what is written before a fault.
        assert_eq!(p.syscall(nr::PIPE2, [scratch, 0, 0, 0, 0, 0]), ret(0));
        let mut fds = [0u8; 8];
        p.mm.read_user(scratch, &mut fds).unwrap();
        let read_fd = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
        let write_fd = u64::from(u32::from_le_bytes(fds[4..].try_into().unwrap()));

        // Map 2 pages of a 5-byte file: page 0 is readable, page 1 is past EOF.
        let mapped = match p.syscall(nr::MMAP, [0, 2 * PAGE_SIZE, 1, 2, file_fd, 0]) {
            Ok(SyscallResult::Return(a)) => a,
            other => panic!("mmap failed: {other:?}"),
        };
        // Short write (<= PIPE_BUF) starting past EOF fails with EFAULT.
        assert_eq!(
            p.syscall(nr::WRITE, [write_fd, mapped + PAGE_SIZE, 16, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // Large write (> PIPE_BUF) starting past EOF fails with EFAULT.
        assert_eq!(
            p.syscall(
                nr::WRITE,
                [write_fd, mapped + PAGE_SIZE, PAGE_SIZE + 16, 0, 0, 0]
            ),
            err(Errno::EFAULT)
        );
        // Large write spanning page 0 (valid) into page 1 (past EOF) writes page 0.
        assert_eq!(
            p.syscall(nr::WRITE, [write_fd, mapped, PAGE_SIZE + 16, 0, 0, 0]),
            ret(PAGE_SIZE)
        );
        // Drain the pipe and check the first bytes match the file.
        assert_eq!(
            p.syscall(nr::READ, [read_fd, scratch + 64, PAGE_SIZE, 0, 0, 0]),
            ret(PAGE_SIZE)
        );
        let mut head = [0u8; 5];
        p.mm.read_user(scratch + 64, &mut head).unwrap();
        assert_eq!(&head, b"hello");

        // Small write (<= PIPE_BUF) straddling the end of page 0 into page 1 writes the valid prefix.
        assert_eq!(
            p.syscall(nr::WRITE, [write_fd, mapped + PAGE_SIZE - 4, 8, 0, 0, 0]),
            ret(4)
        );

        // Unpopulated userfaultfd-registered anonymous page fails with EFAULT instead of panicking.
        let uffd_fd = match p.syscall(nr::USERFAULTFD, [0, 0, 0, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) => fd,
            other => panic!("userfaultfd failed: {other:?}"),
        };
        let mut api = [0u8; 24];
        api[..8].copy_from_slice(&0xAAu64.to_le_bytes());
        p.mm.write_user(scratch, &api).unwrap();
        assert_eq!(
            p.syscall(nr::IOCTL, [uffd_fd, 0xc018_aa3f, scratch, 0, 0, 0]),
            ret(0)
        );
        let anon = match p.syscall(nr::MMAP, [0, PAGE_SIZE, 3, 0x22, u64::MAX, 0]) {
            Ok(SyscallResult::Return(a)) => a,
            other => panic!("mmap anon failed: {other:?}"),
        };
        let mut reg = [0u8; 32];
        reg[..8].copy_from_slice(&anon.to_le_bytes());
        reg[8..16].copy_from_slice(&PAGE_SIZE.to_le_bytes());
        reg[16..24].copy_from_slice(&1u64.to_le_bytes()); // UFFDIO_REGISTER_MODE_MISSING
        p.mm.write_user(scratch, &reg).unwrap();
        assert_eq!(
            p.syscall(nr::IOCTL, [uffd_fd, 0xc020_aa00, scratch, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [write_fd, anon, 16, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn blocking_pipe_write_waits_for_its_own_room() {
        let (mut p, _) = process();
        let scratch = match p.syscall(nr::MMAP, [0, 32 * PAGE_SIZE, 3, 0x22, u64::MAX, 0]) {
            Ok(SyscallResult::Return(addr)) => addr,
            other => panic!("mmap failed: {other:?}"),
        };
        assert_eq!(p.syscall(nr::PIPE2, [scratch, 0, 0, 0, 0, 0]), ret(0));
        let mut fds = [0u8; 8];
        p.mm.read_user(scratch, &mut fds).unwrap();
        let read_fd = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
        let write_fd = u64::from(u32::from_le_bytes(fds[4..].try_into().unwrap()));

        // Fill the 64 KiB pipe, leaving PIPE_BUF - 1 bytes free.
        let fill = 16 * PAGE_SIZE - (PIPE_BUF as u64 - 1);
        assert_eq!(
            p.syscall(nr::WRITE, [write_fd, scratch, fill, 0, 0, 0]),
            ret(fill)
        );

        // An atomic write of exactly PIPE_BUF blocks until PIPE_BUF bytes fit.
        let block = match p.syscall(nr::WRITE, [write_fd, scratch, PIPE_BUF as u64, 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected Block, got {other:?}"),
        };
        assert_eq!(block.waiter().ended(), None, "less than PIPE_BUF free");
        assert_eq!(p.syscall(nr::READ, [read_fd, scratch, 1, 0, 0, 0]), ret(1));
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(PIPE_BUF as u64)
        );

        // Now the pipe is completely full; a non-atomic write (> PIPE_BUF)
        // blocks, and when 1 byte is freed it writes immediately on retry.
        let big = PIPE_BUF as u64 + 1;
        let block = match p.syscall(nr::WRITE, [write_fd, scratch, big, 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected Block, got {other:?}"),
        };
        assert_eq!(block.waiter().ended(), None);
        assert_eq!(p.syscall(nr::READ, [read_fd, scratch, 1, 0, 0, 0]), ret(1));
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        let block2 = match p.finish_block(&block, WaitEnd::Woken) {
            SyscallResult::Block(block) => block,
            other => panic!("expected partial write then Block, got {other:?}"),
        };
        assert_eq!(block2.waiter().ended(), None);
        // Drain the rest so the remaining bytes finish cleanly.
        assert_eq!(
            p.syscall(nr::READ, [read_fd, scratch, 16 * PAGE_SIZE, 0, 0, 0]),
            ret(16 * PAGE_SIZE)
        );
        assert_eq!(
            p.finish_block(&block2, WaitEnd::Woken),
            SyscallResult::Return(big)
        );

        // Non-pipe blocking write (full eventfd) also wakes through wait_for_write.
        let efd = match p.syscall(nr::EVENTFD2, [0, 0, 0, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) => fd,
            other => panic!("eventfd2 failed: {other:?}"),
        };
        p.mm.write_user(scratch, &(u64::MAX - 1).to_le_bytes())
            .unwrap();
        assert_eq!(p.syscall(nr::WRITE, [efd, scratch, 8, 0, 0, 0]), ret(8));
        p.mm.write_user(scratch, &1u64.to_le_bytes()).unwrap();
        let efd_block = match p.syscall(nr::WRITE, [efd, scratch, 8, 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected full eventfd Block, got {other:?}"),
        };
        assert_eq!(efd_block.waiter().ended(), None);
        assert_eq!(p.syscall(nr::READ, [efd, scratch + 8, 8, 0, 0, 0]), ret(8));
        assert_eq!(efd_block.waiter().ended(), Some(WaitEnd::Woken));
    }
}
