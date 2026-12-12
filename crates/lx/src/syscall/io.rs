//! Reading and writing: `read`, `pread64`, `readv`, `write`, `writev`.

use std::sync::Arc;

use super::SysResult;
use crate::errno::Errno;
use crate::fs::{OpenFile, fd_arg};
use crate::layout::to_usize;
use crate::process::Process;
use crate::vma::Access;

/// Linux caps a single read or write at `MAX_RW_COUNT` (2 GiB minus a page).
const MAX_RW_COUNT: u64 = 0x7fff_f000;
/// Linux's `UIO_MAXIOV`.
const UIO_MAXIOV: u64 = 1024;
/// Bytes moved per host call.
const CHUNK: usize = 64 * 1024;

/// Where a read happens in the file.
#[derive(Debug, Clone, Copy)]
enum At {
    /// At (and advancing) the file offset.
    Offset,
    /// At this position, leaving the offset alone (`pread64`).
    Position(u64),
}

impl Process {
    fn file(&self, fd: u64) -> Result<Arc<OpenFile>, Errno> {
        Ok(Arc::clone(self.fds.get(fd_arg(fd)?)?))
    }

    /// Reads the `iovec` array at `iov`, rejecting totals Linux rejects.
    fn read_iovecs(&mut self, iov: u64, count: u64) -> Result<Vec<(u64, u64)>, Errno> {
        if count > UIO_MAXIOV {
            return Err(Errno::EINVAL);
        }
        let mut raw = vec![0u8; to_usize(count) * 16];
        self.mm.read_user(iov, &mut raw)?;
        let vectors: Vec<(u64, u64)> = raw
            .as_chunks::<16>()
            .0
            .iter()
            .map(|v| {
                let base = u64::from_le_bytes(v[..8].try_into().expect("8 bytes"));
                let len = u64::from_le_bytes(v[8..].try_into().expect("8 bytes"));
                (base, len)
            })
            .collect();
        // The total must fit in ssize_t.
        vectors.iter().try_fold(0u64, |total, &(_, len)| {
            total
                .checked_add(len)
                .filter(|&t| t <= i64::MAX.unsigned_abs())
                .ok_or(Errno::EINVAL)
        })?;
        Ok(vectors)
    }

    pub(super) fn sys_read(&mut self, fd: u64, buf: u64, count: u64) -> SysResult {
        let file = self.file(fd)?;
        Ok(self.read_to_user(&file, buf, count.min(MAX_RW_COUNT), At::Offset)?)
    }

    pub(super) fn sys_pread64(&mut self, fd: u64, buf: u64, count: u64, offset: u64) -> SysResult {
        let file = self.file(fd)?;
        if offset.cast_signed() < 0 {
            return Err(Errno::EINVAL.into());
        }
        Ok(self.read_to_user(&file, buf, count.min(MAX_RW_COUNT), At::Position(offset))?)
    }

    pub(super) fn sys_readv(&mut self, fd: u64, iov: u64, count: u64) -> SysResult {
        let file = self.file(fd)?;
        let vectors = self.read_iovecs(iov, count)?;
        let mut done = 0u64;
        for (base, len) in vectors {
            let len = len.min(MAX_RW_COUNT - done);
            match self.read_to_user(&file, base, len, At::Offset) {
                Ok(n) => {
                    done += n;
                    if n < len || done == MAX_RW_COUNT {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(done)
    }

    pub(super) fn sys_write(&mut self, fd: u64, buf: u64, count: u64) -> SysResult {
        let file = self.file(fd)?;
        Ok(self.write_from_user(&file, buf, count.min(MAX_RW_COUNT))?)
    }

    pub(super) fn sys_writev(&mut self, fd: u64, iov: u64, count: u64) -> SysResult {
        let file = self.file(fd)?;
        let vectors = self.read_iovecs(iov, count)?;
        let mut done = 0u64;
        for (base, len) in vectors {
            let len = len.min(MAX_RW_COUNT - done);
            match self.write_from_user(&file, base, len) {
                Ok(n) => {
                    done += n;
                    if n < len || done == MAX_RW_COUNT {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(done)
    }

    /// Reads up to `count` bytes from `file` into guest memory at `buf`. The
    /// whole buffer is checked first, so a bad buffer fails before input is
    /// consumed. Stops at the first short read: more data may never come
    /// (a terminal or pipe), and for a file it means the end.
    fn read_to_user(
        &mut self,
        file: &OpenFile,
        buf: u64,
        count: u64,
        at: At,
    ) -> Result<u64, Errno> {
        self.mm.check_user(buf, count, Access::Write)?;
        let mut chunk = vec![0u8; CHUNK.min(to_usize(count))];
        let mut done = 0u64;
        while done < count {
            let len = CHUNK.min(to_usize(count - done));
            let n = match at {
                At::Offset => file.read(&mut chunk[..len]),
                At::Position(position) => file.pread(&mut chunk[..len], position + done),
            };
            let n = match n {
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

    /// Writes `count` bytes of guest memory at `buf` to `file`. Like Linux,
    /// an error after some bytes were written is reported as a short write.
    fn write_from_user(&mut self, file: &OpenFile, buf: u64, count: u64) -> Result<u64, Errno> {
        let mut chunk = vec![0u8; CHUNK.min(to_usize(count))];
        let mut done = 0u64;
        while done < count {
            let len = CHUNK.min(to_usize(count - done));
            let written = buf
                .checked_add(done)
                .ok_or(Errno::EFAULT)
                .and_then(|addr| self.mm.read_user(addr, &mut chunk[..len]))
                .and_then(|()| write_retrying(file, &chunk[..len]));
            match written {
                Ok(n) => {
                    done += n as u64;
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
}

/// One write, retried if a host signal interrupts it.
fn write_retrying(file: &OpenFile, data: &[u8]) -> Result<usize, Errno> {
    loop {
        match file.write(data) {
            Err(Errno::EINTR) => {}
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::errno::Errno;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, process_with_file, ret};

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
    fn bad_read_buffers_consume_nothing() {
        let (mut p, scratch, fd, _dir) = process_with_file(b"abc");
        // The buffer runs off the end of the scratch mapping.
        let tail = scratch + 16 * 4096 - 2;
        assert_eq!(
            p.syscall(nr::READ, [fd, tail, 3, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::READ, [fd, scratch, 3, 0, 0, 0]),
            ret(3),
            "still at offset 0"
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
}
