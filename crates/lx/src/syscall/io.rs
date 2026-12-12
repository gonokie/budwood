//! `write` and `writev`.
//!
//! The guest's file descriptors 0, 1 and 2 are the runtime's own standard
//! streams; no other descriptor exists yet.

use super::{SysError, SysResult};
use crate::errno::Errno;
use crate::layout::to_usize;
use crate::process::Process;

/// Linux caps a single read or write at `MAX_RW_COUNT` (2 GiB minus a page).
const MAX_RW_COUNT: u64 = 0x7fff_f000;
/// Linux's `UIO_MAXIOV`.
const UIO_MAXIOV: u64 = 1024;
/// Bytes copied out of the guest per host `write`.
const CHUNK: usize = 64 * 1024;

fn host_fd(fd: u64) -> Result<i32, Errno> {
    match fd {
        0 => Ok(libc::STDIN_FILENO),
        1 => Ok(libc::STDOUT_FILENO),
        2 => Ok(libc::STDERR_FILENO),
        _ => Err(Errno::EBADF),
    }
}

impl Process {
    pub(super) fn sys_write(&mut self, fd: u64, buf: u64, count: u64) -> SysResult {
        let fd = host_fd(fd)?;
        Ok(self.write_from_user(fd, buf, count.min(MAX_RW_COUNT))?)
    }

    pub(super) fn sys_writev(&mut self, fd: u64, iov: u64, iovcnt: u64) -> SysResult {
        let fd = host_fd(fd)?;
        if iovcnt > UIO_MAXIOV {
            return Err(Errno::EINVAL.into());
        }
        let mut raw = vec![0u8; to_usize(iovcnt) * 16];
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
        // Linux rejects a total that does not fit in ssize_t.
        let mut total = 0u64;
        for &(_, len) in &vectors {
            total = total
                .checked_add(len)
                .filter(|&t| t <= i64::MAX as u64)
                .ok_or(SysError::Errno(Errno::EINVAL))?;
        }
        let mut written = 0u64;
        for (base, len) in vectors {
            let len = len.min(MAX_RW_COUNT - written);
            match self.write_from_user(fd, base, len) {
                Ok(n) => {
                    written += n;
                    if n < len || written == MAX_RW_COUNT {
                        break;
                    }
                }
                Err(_) if written > 0 => break,
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(written)
    }

    /// Writes `count` bytes of guest memory at `buf` to a host descriptor,
    /// returning how many were written. Like Linux, an error after some bytes
    /// were written is reported as a short write.
    fn write_from_user(&mut self, fd: i32, buf: u64, count: u64) -> Result<u64, Errno> {
        let mut chunk = vec![0u8; CHUNK.min(to_usize(count))];
        let mut written = 0u64;
        while written < count {
            let len = CHUNK.min(to_usize(count - written));
            let copied = buf
                .checked_add(written)
                .ok_or(Errno::EFAULT)
                .and_then(|addr| self.mm.read_user(addr, &mut chunk[..len]));
            let n = match copied {
                Ok(()) => write_all_or_short(fd, &chunk[..len]),
                Err(errno) => Err(errno),
            };
            match n {
                Ok(n) => {
                    written += n as u64;
                    if n < len {
                        break;
                    }
                }
                Err(_) if written > 0 => break,
                Err(errno) => return Err(errno),
            }
        }
        Ok(written)
    }
}

/// One host `write`, retried if interrupted by a signal.
fn write_all_or_short(fd: i32, data: &[u8]) -> Result<usize, Errno> {
    loop {
        // SAFETY: `data` is a valid buffer of `data.len()` bytes.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n >= 0 {
            return Ok(n.cast_unsigned());
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(Errno::last_host());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::errno::Errno;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::process;

    fn ret(value: u64) -> Result<SyscallResult, crate::syscall::SyscallError> {
        Ok(SyscallResult::Return(value))
    }

    #[test]
    fn write_validates_descriptor_and_buffer() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::WRITE, [3, scratch, 1, 0, 0, 0]),
            ret(Errno::EBADF.as_syscall_return())
        );
        assert_eq!(
            p.syscall(nr::WRITE, [1, 0x10, 1, 0, 0, 0]),
            ret(Errno::EFAULT.as_syscall_return())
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
            ret(Errno::EINVAL.as_syscall_return())
        );
        assert_eq!(
            p.syscall(nr::WRITEV, [1, 0x10, 1, 0, 0, 0]),
            ret(Errno::EFAULT.as_syscall_return())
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
            ret(Errno::EINVAL.as_syscall_return())
        );
        assert_eq!(p.syscall(nr::WRITEV, [1, scratch, 0, 0, 0, 0]), ret(0));
    }
}
