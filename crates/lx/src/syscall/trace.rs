//! Describing system calls for `--trace`, strace style.

use super::table::nr;
use crate::process::Process;

/// The longest string shown before it is cut off with `...`.
const MAX_SHOWN: usize = 256;

/// Which arguments of a call are path names.
fn path_args(number: u64) -> &'static [usize] {
    match number {
        nr::STATFS
        | nr::TRUNCATE
        | nr::CHDIR
        | nr::CHROOT
        | nr::EXECVE
        | nr::SETXATTR
        | nr::LSETXATTR
        | nr::GETXATTR
        | nr::LGETXATTR => &[0],
        nr::OPENAT
        | nr::OPENAT2
        | nr::NEWFSTATAT
        | nr::FACCESSAT
        | nr::FACCESSAT2
        | nr::READLINKAT
        | nr::MKNODAT
        | nr::MKDIRAT
        | nr::UNLINKAT
        | nr::FCHMODAT
        | nr::FCHMODAT2
        | nr::FCHOWNAT
        | nr::UTIMENSAT
        | nr::STATX
        | nr::EXECVEAT
        | nr::INOTIFY_ADD_WATCH => &[1],
        nr::SYMLINKAT => &[0, 2],
        nr::LINKAT | nr::RENAMEAT | nr::RENAMEAT2 => &[1, 3],
        _ => &[],
    }
}

/// Quotes `bytes` as a C string literal would show them.
fn quote(bytes: &[u8], truncated: bool) -> String {
    let mut out = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('"');
    if truncated {
        out.push_str("...");
    }
    out
}

impl Process {
    /// Describes a call about to be made: its name and arguments, with path
    /// names read from guest memory. Call it before the call runs, while
    /// the inputs are as the guest passed them.
    pub fn describe_call(&mut self, number: u64, args: &[u64; 6]) -> String {
        let name = super::name(number).map_or_else(|| format!("syscall_{number}"), str::to_owned);
        let paths = path_args(number);
        let args = args
            .iter()
            .enumerate()
            .map(|(i, &arg)| {
                if paths.contains(&i)
                    && let Some((bytes, truncated)) = self.peek_string(arg)
                {
                    quote(&bytes, truncated)
                } else {
                    format!("{arg:#x}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!("{name}({args})")
    }

    /// Reads up to [`MAX_SHOWN`] bytes of the string at `addr`, and whether
    /// it goes on; `None` if it is unreadable.
    fn peek_string(&mut self, addr: u64) -> Option<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        for i in 0..=MAX_SHOWN as u64 {
            let mut byte = [0u8];
            self.mm.read_user(addr.checked_add(i)?, &mut byte).ok()?;
            if byte[0] == 0 {
                return Some((out, false));
            }
            if out.len() == MAX_SHOWN {
                return Some((out, true));
            }
            out.push(byte[0]);
        }
        unreachable!("the loop returns by MAX_SHOWN + 1 bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::testing::process;

    #[test]
    fn paths_are_shown_as_strings() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, b"/system/lib64/libc.so\0")
            .unwrap();
        let cwd = (-100i64).cast_unsigned();
        assert_eq!(
            p.describe_call(nr::OPENAT, &[cwd, scratch, 0x80000, 0, 0, 0]),
            "openat(0xffffffffffffff9c, \"/system/lib64/libc.so\", 0x80000, 0x0, 0x0, 0x0)"
        );
        assert_eq!(
            p.describe_call(nr::WRITE, &[1, scratch, 5, 0, 0, 0]),
            "write(0x1, 0x10000, 0x5, 0x0, 0x0, 0x0)".replace("0x10000", &format!("{scratch:#x}")),
            "only path arguments are read"
        );
        assert_eq!(
            p.describe_call(9999, &[0; 6]),
            "syscall_9999(0x0, 0x0, 0x0, 0x0, 0x0, 0x0)"
        );
    }

    #[test]
    fn odd_strings() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, b"a\"b\\c\n\x01\0").unwrap();
        assert_eq!(
            p.describe_call(nr::CHDIR, &[scratch, 0, 0, 0, 0, 0]),
            "chdir(\"a\\\"b\\\\c\\n\\x01\", 0x0, 0x0, 0x0, 0x0, 0x0)"
        );
        // Unreadable: shown as the pointer.
        assert_eq!(
            p.describe_call(nr::CHDIR, &[0x10, 0, 0, 0, 0, 0]),
            "chdir(0x10, 0x0, 0x0, 0x0, 0x0, 0x0)"
        );
        // Long: cut off.
        p.mm.write_user(scratch, &[b'x'; MAX_SHOWN + 10]).unwrap();
        p.mm.write_user(scratch + MAX_SHOWN as u64 + 10, &[0])
            .unwrap();
        let described = p.describe_call(nr::CHDIR, &[scratch, 0, 0, 0, 0, 0]);
        assert!(described.starts_with(&format!("chdir(\"{}\"...,", "x".repeat(MAX_SHOWN))));
        // Exactly the limit is not cut off.
        p.mm.write_user(scratch + MAX_SHOWN as u64, &[0]).unwrap();
        let described = p.describe_call(nr::CHDIR, &[scratch, 0, 0, 0, 0, 0]);
        assert!(described.starts_with(&format!("chdir(\"{}\",", "x".repeat(MAX_SHOWN))));
    }

    #[test]
    fn two_path_calls() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, b"old\0new\0").unwrap();
        assert_eq!(
            p.describe_call(nr::RENAMEAT, &[3, scratch, 4, scratch + 4, 0, 0]),
            "renameat(0x3, \"old\", 0x4, \"new\", 0x0, 0x0)"
        );
    }
}
