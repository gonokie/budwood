//! Linux error numbers.

use core::fmt;

/// A Linux `errno` value (positive).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Errno(i32);

#[allow(missing_docs)] // The names are the standard errno names.
impl Errno {
    pub const EPERM: Self = Self(1);
    pub const EIO: Self = Self(5);
    pub const EBADF: Self = Self(9);
    pub const EAGAIN: Self = Self(11);
    pub const ENOMEM: Self = Self(12);
    pub const EFAULT: Self = Self(14);
    pub const EEXIST: Self = Self(17);
    pub const EINVAL: Self = Self(22);
    pub const EDEADLK: Self = Self(35);
    pub const ENOSYS: Self = Self(38);
    pub const EDQUOT: Self = Self(122);
}

impl Errno {
    /// The positive errno value.
    pub const fn get(self) -> i32 {
        self.0
    }

    /// The value a system call returns in `x0` for this error: `-errno`.
    pub const fn as_syscall_return(self) -> u64 {
        (-(self.0 as i64)).cast_unsigned()
    }

    /// Translates a macOS `errno` from a host call to its Linux equivalent.
    ///
    /// Values 1-34 share their meaning on both systems except 11. Errors that
    /// have no direct counterpart become `EIO`.
    pub fn from_host(host: i32) -> Self {
        match host {
            libc::EDEADLK => Self::EDEADLK,
            libc::EAGAIN => Self::EAGAIN,
            libc::EDQUOT => Self::EDQUOT,
            1..=34 => Self(host),
            _ => Self::EIO,
        }
    }

    /// The current thread's host `errno`, translated to Linux.
    pub fn last_host() -> Self {
        Self::from_host(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

impl fmt::Debug for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Errno({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_return_is_negative_errno() {
        assert_eq!(Errno::ENOSYS.as_syscall_return().cast_signed(), -38);
        assert_eq!(Errno::EFAULT.as_syscall_return(), 0xffff_ffff_ffff_fff2);
    }

    #[test]
    fn host_errno_translation() {
        assert_eq!(Errno::from_host(libc::EPIPE), Errno(32));
        assert_eq!(Errno::from_host(libc::EBADF), Errno::EBADF);
        // macOS and Linux disagree on 11 and 35.
        assert_eq!(Errno::from_host(libc::EAGAIN), Errno::EAGAIN);
        assert_eq!(Errno::from_host(libc::EDEADLK), Errno::EDEADLK);
        assert_eq!(Errno::from_host(libc::EDQUOT), Errno::EDQUOT);
        assert_eq!(Errno::from_host(libc::ENOTSUP), Errno::EIO);
        assert_eq!(Errno::from_host(0), Errno::EIO);
    }
}
