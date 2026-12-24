//! Linux error numbers.

use core::fmt;

/// A Linux `errno` value (positive).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Errno(i32);

#[allow(missing_docs)] // The names are the standard errno names.
impl Errno {
    pub const EPERM: Self = Self(1);
    pub const ENOENT: Self = Self(2);
    pub const ESRCH: Self = Self(3);
    pub const EINTR: Self = Self(4);
    pub const EIO: Self = Self(5);
    pub const ENXIO: Self = Self(6);
    pub const E2BIG: Self = Self(7);
    pub const ENOEXEC: Self = Self(8);
    pub const EBADF: Self = Self(9);
    pub const ECHILD: Self = Self(10);
    pub const EAGAIN: Self = Self(11);
    pub const ENOMEM: Self = Self(12);
    pub const EACCES: Self = Self(13);
    pub const EFAULT: Self = Self(14);
    pub const EBUSY: Self = Self(16);
    pub const EEXIST: Self = Self(17);
    pub const EXDEV: Self = Self(18);
    pub const ENODEV: Self = Self(19);
    pub const ENOTDIR: Self = Self(20);
    pub const EISDIR: Self = Self(21);
    pub const EINVAL: Self = Self(22);
    pub const EMFILE: Self = Self(24);
    pub const ENOTTY: Self = Self(25);
    pub const EFBIG: Self = Self(27);
    pub const ENOSPC: Self = Self(28);
    pub const ESPIPE: Self = Self(29);
    pub const EPIPE: Self = Self(32);
    pub const EDOM: Self = Self(33);
    pub const ERANGE: Self = Self(34);
    pub const EDEADLK: Self = Self(35);
    pub const ENAMETOOLONG: Self = Self(36);
    pub const ENOSYS: Self = Self(38);
    pub const ENOTEMPTY: Self = Self(39);
    pub const ELOOP: Self = Self(40);
    pub const ENODATA: Self = Self(61);
    pub const EPROTO: Self = Self(71);
    pub const EOVERFLOW: Self = Self(75);
    pub const ENOTSOCK: Self = Self(88);
    pub const EDESTADDRREQ: Self = Self(89);
    pub const EMSGSIZE: Self = Self(90);
    pub const EPROTOTYPE: Self = Self(91);
    pub const ENOPROTOOPT: Self = Self(92);
    pub const EPROTONOSUPPORT: Self = Self(93);
    pub const ESOCKTNOSUPPORT: Self = Self(94);
    pub const EOPNOTSUPP: Self = Self(95);
    pub const EAFNOSUPPORT: Self = Self(97);
    pub const EADDRINUSE: Self = Self(98);
    pub const EADDRNOTAVAIL: Self = Self(99);
    pub const ENETDOWN: Self = Self(100);
    pub const ENETUNREACH: Self = Self(101);
    pub const ENETRESET: Self = Self(102);
    pub const ECONNABORTED: Self = Self(103);
    pub const ECONNRESET: Self = Self(104);
    pub const ENOBUFS: Self = Self(105);
    pub const EISCONN: Self = Self(106);
    pub const ENOTCONN: Self = Self(107);
    pub const ETIMEDOUT: Self = Self(110);
    pub const ECONNREFUSED: Self = Self(111);
    pub const EHOSTDOWN: Self = Self(112);
    pub const EHOSTUNREACH: Self = Self(113);
    pub const EALREADY: Self = Self(114);
    pub const EINPROGRESS: Self = Self(115);
    pub const EDQUOT: Self = Self(122);
    // Linux's codes for a call a signal cut short, which never reach the
    // program: delivering the signal turns them into a restart or `EINTR`.
    pub const ERESTARTSYS: Self = Self(512);
    pub const ERESTARTNOINTR: Self = Self(513);
    pub const ERESTARTNOHAND: Self = Self(514);
    pub const ERESTART_RESTARTBLOCK: Self = Self(516);
    // The kernel's own code for an operation an object lacks, which BPF
    // calls give programs as it is.
    pub const ENOTSUPP: Self = Self(524);
}

impl Errno {
    /// The positive errno value.
    pub const fn get(self) -> i32 {
        self.0
    }

    /// Whether this is one of Linux's codes for a call a signal cut short
    /// ([`Errno::ERESTARTSYS`] and the like), which signal delivery turns
    /// into a restart or `EINTR`.
    #[must_use]
    pub fn is_restart(self) -> bool {
        matches!(self.0, 512 | 513 | 514 | 516)
    }

    /// The value a system call returns in `x0` for this error: `-errno`.
    pub const fn as_syscall_return(self) -> u64 {
        (-(self.0 as i64)).cast_unsigned()
    }

    /// The error a system call's return value reports, if it is one: Linux
    /// returns `-errno` for errors, which are 1 to 4095.
    pub fn from_syscall_return(value: u64) -> Option<Self> {
        let negated = value.cast_signed().checked_neg()?;
        (1..=4095)
            .contains(&negated)
            .then(|| Self(i32::try_from(negated).expect("at most 4095")))
    }

    /// Translates a macOS `errno` from a host call to its Linux equivalent.
    ///
    /// Values 1-34 share their meaning on both systems except 11. Errors that
    /// have no direct counterpart become `EIO`.
    pub fn from_host(host: i32) -> Self {
        match host {
            libc::EDEADLK => Self::EDEADLK,
            libc::EAGAIN => Self::EAGAIN,
            1..=34 => Self(host),
            libc::ENAMETOOLONG => Self::ENAMETOOLONG,
            libc::ELOOP => Self::ELOOP,
            libc::ENOTEMPTY => Self::ENOTEMPTY,
            libc::ENOSYS => Self::ENOSYS,
            libc::EOVERFLOW => Self::EOVERFLOW,
            #[allow(unreachable_patterns)] // ENOTSUP == EOPNOTSUPP on Linux
            libc::ENOTSUP | libc::EOPNOTSUPP => Self::EOPNOTSUPP,
            libc::ETIMEDOUT => Self::ETIMEDOUT,
            libc::EDQUOT => Self::EDQUOT,
            libc::ENOTSOCK => Self::ENOTSOCK,
            libc::EDESTADDRREQ => Self::EDESTADDRREQ,
            libc::EMSGSIZE => Self::EMSGSIZE,
            libc::EPROTOTYPE => Self::EPROTOTYPE,
            libc::ENOPROTOOPT => Self::ENOPROTOOPT,
            libc::EPROTONOSUPPORT => Self::EPROTONOSUPPORT,
            libc::ESOCKTNOSUPPORT => Self::ESOCKTNOSUPPORT,
            libc::EAFNOSUPPORT => Self::EAFNOSUPPORT,
            libc::EADDRINUSE => Self::EADDRINUSE,
            libc::ECONNRESET => Self::ECONNRESET,
            libc::ENOBUFS => Self::ENOBUFS,
            libc::EISCONN => Self::EISCONN,
            libc::ENOTCONN => Self::ENOTCONN,
            libc::ECONNREFUSED => Self::ECONNREFUSED,
            libc::EADDRNOTAVAIL => Self::EADDRNOTAVAIL,
            libc::ENETDOWN => Self::ENETDOWN,
            libc::ENETUNREACH => Self::ENETUNREACH,
            libc::ENETRESET => Self::ENETRESET,
            libc::ECONNABORTED => Self::ECONNABORTED,
            libc::EHOSTDOWN => Self::EHOSTDOWN,
            libc::EHOSTUNREACH => Self::EHOSTUNREACH,
            libc::EALREADY => Self::EALREADY,
            libc::EINPROGRESS => Self::EINPROGRESS,
            _ => Self::EIO,
        }
    }

    /// Translates the host error behind an I/O error.
    pub fn from_io(error: &std::io::Error) -> Self {
        error.raw_os_error().map_or(Self::EIO, Self::from_host)
    }

    /// The current thread's host `errno`, translated to Linux.
    pub fn last_host() -> Self {
        Self::from_host(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

impl Errno {
    /// The symbolic name, such as `"ENOENT"`, if this crate defines it.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            1 => "EPERM",
            2 => "ENOENT",
            3 => "ESRCH",
            4 => "EINTR",
            5 => "EIO",
            6 => "ENXIO",
            7 => "E2BIG",
            8 => "ENOEXEC",
            9 => "EBADF",
            10 => "ECHILD",
            11 => "EAGAIN",
            12 => "ENOMEM",
            13 => "EACCES",
            14 => "EFAULT",
            16 => "EBUSY",
            17 => "EEXIST",
            18 => "EXDEV",
            19 => "ENODEV",
            20 => "ENOTDIR",
            21 => "EISDIR",
            22 => "EINVAL",
            24 => "EMFILE",
            25 => "ENOTTY",
            27 => "EFBIG",
            29 => "ESPIPE",
            32 => "EPIPE",
            33 => "EDOM",
            34 => "ERANGE",
            35 => "EDEADLK",
            36 => "ENAMETOOLONG",
            38 => "ENOSYS",
            39 => "ENOTEMPTY",
            40 => "ELOOP",
            75 => "EOVERFLOW",
            88 => "ENOTSOCK",
            89 => "EDESTADDRREQ",
            90 => "EMSGSIZE",
            91 => "EPROTOTYPE",
            92 => "ENOPROTOOPT",
            93 => "EPROTONOSUPPORT",
            94 => "ESOCKTNOSUPPORT",
            61 => "ENODATA",
            95 => "EOPNOTSUPP",
            97 => "EAFNOSUPPORT",
            98 => "EADDRINUSE",
            104 => "ECONNRESET",
            105 => "ENOBUFS",
            106 => "EISCONN",
            107 => "ENOTCONN",
            110 => "ETIMEDOUT",
            111 => "ECONNREFUSED",
            122 => "EDQUOT",
            512 => "ERESTARTSYS",
            513 => "ERESTARTNOINTR",
            514 => "ERESTARTNOHAND",
            516 => "ERESTART_RESTARTBLOCK",
            524 => "ENOTSUPP",
            _ => return None,
        })
    }
}

impl fmt::Debug for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "Errno({})", self.0),
        }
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
        // macOS numbers these differently.
        assert_eq!(Errno::from_host(libc::ELOOP), Errno(40));
        assert_eq!(Errno::from_host(libc::ENAMETOOLONG), Errno(36));
        assert_eq!(Errno::from_host(libc::ENOTEMPTY), Errno(39));
        assert_eq!(Errno::from_host(libc::ENOTSUP), Errno(95));
        assert_eq!(Errno::from_host(libc::EOPNOTSUPP), Errno(95));
        // Socket errors, which macOS numbers differently.
        assert_eq!(Errno::from_host(libc::EADDRINUSE), Errno(98));
        assert_eq!(Errno::from_host(libc::ECONNREFUSED), Errno(111));
        assert_eq!(Errno::from_host(libc::ENOTCONN), Errno(107));
        assert_eq!(Errno::from_host(libc::ENOTSOCK), Errno(88));
        assert_eq!(Errno::from_host(libc::EMSGSIZE), Errno(90));
        for (host, linux) in [
            (libc::EADDRNOTAVAIL, 99),
            (libc::ENETDOWN, 100),
            (libc::ENETUNREACH, 101),
            (libc::ENETRESET, 102),
            (libc::ECONNABORTED, 103),
            (libc::EHOSTDOWN, 112),
            (libc::EHOSTUNREACH, 113),
            (libc::EALREADY, 114),
            (libc::EINPROGRESS, 115),
        ] {
            assert_eq!(Errno::from_host(host), Errno(linux));
        }
        #[cfg(target_os = "macos")]
        let unmapped = libc::EAUTH;
        #[cfg(not(target_os = "macos"))]
        let unmapped = libc::EKEYEXPIRED;
        assert_eq!(
            Errno::from_host(unmapped),
            Errno::EIO,
            "no mapped counterpart"
        );
        assert_eq!(Errno::from_host(0), Errno::EIO);
        assert_eq!(
            Errno::from_syscall_return(Errno::ENOENT.as_syscall_return()),
            Some(Errno::ENOENT)
        );
        assert_eq!(
            Errno::from_syscall_return((-4095i64).cast_unsigned()),
            Some(Errno(4095))
        );
        assert_eq!(Errno::from_syscall_return((-4096i64).cast_unsigned()), None);
        assert_eq!(Errno::from_syscall_return(0), None);
        assert_eq!(Errno::from_syscall_return(5), None);
        assert_eq!(Errno::from_syscall_return(i64::MIN.cast_unsigned()), None);
        let io = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(Errno::from_io(&io), Errno::ENOENT);
        assert_eq!(Errno::from_io(&std::io::Error::other("x")), Errno::EIO);
    }

    #[test]
    fn debug_uses_names() {
        assert_eq!(format!("{:?}", Errno::ENOENT), "ENOENT");
        assert_eq!(format!("{:?}", Errno::E2BIG), "E2BIG");
        assert_eq!(format!("{:?}", Errno::ENOTSUPP), "ENOTSUPP");
        assert_eq!(format!("{:?}", Errno::ENOEXEC), "ENOEXEC");
        assert_eq!(format!("{:?}", Errno::ECHILD), "ECHILD");
        assert_eq!(format!("{:?}", Errno::EFBIG), "EFBIG");
        assert_eq!(format!("{:?}", Errno::ENODATA), "ENODATA");
        assert_eq!(format!("{:?}", Errno(200)), "Errno(200)");
    }
}
