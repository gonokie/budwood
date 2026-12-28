//! The initial process stack, laid out as Linux's `execve` does.
//!
//! From the stack pointer upwards: `argc`, the `argv` pointers and a null,
//! the `envp` pointers and a null, the auxiliary vector ending in `AT_NULL`,
//! then (higher up) the 16 `AT_RANDOM` bytes and the strings themselves.

use core::fmt;

use crate::layout::{align_down, to_usize};

/// Auxiliary vector keys (`AT_*`) the loader emits.
#[allow(missing_docs)] // The names are the standard `AT_*` names.
pub mod auxv {
    pub const AT_NULL: u64 = 0;
    pub const AT_PHDR: u64 = 3;
    pub const AT_PHENT: u64 = 4;
    pub const AT_PHNUM: u64 = 5;
    pub const AT_PAGESZ: u64 = 6;
    pub const AT_BASE: u64 = 7;
    pub const AT_FLAGS: u64 = 8;
    pub const AT_ENTRY: u64 = 9;
    pub const AT_UID: u64 = 11;
    pub const AT_EUID: u64 = 12;
    pub const AT_GID: u64 = 13;
    pub const AT_EGID: u64 = 14;
    pub const AT_HWCAP: u64 = 16;
    pub const AT_CLKTCK: u64 = 17;
    pub const AT_SECURE: u64 = 23;
    pub const AT_SYSINFO_EHDR: u64 = 33;
    pub const AT_RANDOM: u64 = 25;
    pub const AT_HWCAP2: u64 = 26;
    pub const AT_EXECFN: u64 = 31;
}

/// Linux limits argument and environment strings to a quarter of the stack.
pub const MAX_STRINGS: usize = 2 << 20;

/// Why the stack could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackError {
    /// A string contains a NUL byte, so the guest would see it truncated.
    InteriorNul,
    /// Arguments and environment exceed [`MAX_STRINGS`] (`E2BIG`).
    TooLarge,
}

impl fmt::Display for StackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InteriorNul => write!(f, "an argument or environment string contains a NUL byte"),
            Self::TooLarge => write!(f, "arguments and environment are too large"),
        }
    }
}

impl std::error::Error for StackError {}

/// What goes on the initial stack.
#[derive(Debug)]
pub struct StackContents<'a> {
    /// `argv` strings.
    pub args: &'a [Vec<u8>],
    /// `envp` strings (`KEY=value`).
    pub env: &'a [Vec<u8>],
    /// The path for `AT_EXECFN`.
    pub execfn: &'a [u8],
    /// Auxiliary vector entries. `AT_RANDOM`, `AT_EXECFN` and `AT_NULL` are
    /// added by [`build`] because they point into the stack.
    pub auxv: &'a [(u64, u64)],
    /// The 16 bytes `AT_RANDOM` points to.
    pub random: [u8; 16],
}

/// A built stack: `bytes` belong at guest address `sp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialStack {
    /// The initial stack pointer (16-byte aligned).
    pub sp: u64,
    /// Where the arguments' strings are, the environment's right after.
    pub args: core::ops::Range<u64>,
    /// The memory from `sp` up to the stack top.
    pub bytes: Vec<u8>,
}

/// Lays out the initial stack below `top`.
pub fn build(top: u64, contents: &StackContents<'_>) -> Result<InitialStack, StackError> {
    let strings = contents
        .args
        .iter()
        .chain(contents.env)
        .map(Vec::as_slice)
        .chain(core::iter::once(contents.execfn));
    let mut strings_len = 0usize;
    for s in strings {
        if s.contains(&0) {
            return Err(StackError::InteriorNul);
        }
        strings_len += s.len() + 1;
    }
    if strings_len > MAX_STRINGS {
        return Err(StackError::TooLarge);
    }

    // Strings sit just below an 8-byte end marker at the top, as Linux's
    // execve copies them: the path at the top, below it the environment's
    // strings in order, and below those the arguments' in order, each block
    // contiguous. Programs that rename themselves overwrite the arguments
    // in place, sizing them from argv[0] to the end of the last.
    let execfn_addr = top - 8 - (contents.execfn.len() as u64 + 1);
    let block = |strings: &[Vec<u8>], end: u64| {
        let len: u64 = strings.iter().map(|s| s.len() as u64 + 1).sum();
        let mut at = end - len;
        let addrs = strings
            .iter()
            .map(|s| {
                let addr = at;
                at += s.len() as u64 + 1;
                addr
            })
            .collect::<Vec<u64>>();
        (addrs, end - len)
    };
    let (env_addrs, env_start) = block(contents.env, execfn_addr);
    let (arg_addrs, arg_start) = block(contents.args, env_start);
    let random_addr = align_down(arg_start - 16, 16);

    let mut auxv = contents.auxv.to_vec();
    auxv.extend([
        (auxv::AT_RANDOM, random_addr),
        (auxv::AT_EXECFN, execfn_addr),
        (auxv::AT_NULL, 0),
    ]);
    let words = 1 + arg_addrs.len() + 1 + env_addrs.len() + 1 + 2 * auxv.len();
    let sp = align_down(random_addr - words as u64 * 8, 16);

    let mut bytes = vec![0u8; to_usize(top - sp)];
    let mut put = |addr: u64, data: &[u8]| {
        let at = to_usize(addr - sp);
        bytes[at..at + data.len()].copy_from_slice(data);
    };
    let mut table = Vec::with_capacity(words);
    table.push(arg_addrs.len() as u64);
    table.extend(&arg_addrs);
    table.push(0);
    table.extend(&env_addrs);
    table.push(0);
    for (key, value) in &auxv {
        table.extend([*key, *value]);
    }
    for (i, word) in table.iter().enumerate() {
        put(sp + i as u64 * 8, &word.to_le_bytes());
    }
    put(random_addr, &contents.random);
    put(execfn_addr, contents.execfn);
    for (addr, s) in env_addrs
        .iter()
        .zip(contents.env)
        .chain(arg_addrs.iter().zip(contents.args))
    {
        put(*addr, s);
    }
    Ok(InitialStack {
        sp,
        args: arg_start..env_start,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: u64 = crate::layout::STACK_TOP;

    /// Reads the stack back the way a C runtime's `_start` would.
    struct Parsed {
        args: Vec<Vec<u8>>,
        env: Vec<Vec<u8>>,
        auxv: Vec<(u64, u64)>,
    }

    fn parse(stack: &InitialStack) -> Parsed {
        let word = |addr: u64| {
            let at = to_usize(addr - stack.sp);
            u64::from_le_bytes(stack.bytes[at..at + 8].try_into().unwrap())
        };
        let string = |addr: u64| {
            let at = to_usize(addr - stack.sp);
            let len = stack.bytes[at..]
                .iter()
                .position(|&b| b == 0)
                .expect("NUL terminated");
            stack.bytes[at..at + len].to_vec()
        };
        let argc = word(stack.sp);
        let mut cursor = stack.sp + 8;
        let mut args = Vec::new();
        for _ in 0..argc {
            args.push(string(word(cursor)));
            cursor += 8;
        }
        assert_eq!(word(cursor), 0, "argv is null terminated");
        cursor += 8;
        let mut env = Vec::new();
        while word(cursor) != 0 {
            env.push(string(word(cursor)));
            cursor += 8;
        }
        cursor += 8;
        let mut auxv = Vec::new();
        loop {
            let (key, value) = (word(cursor), word(cursor + 8));
            auxv.push((key, value));
            cursor += 16;
            if key == auxv::AT_NULL {
                break;
            }
        }
        Parsed { args, env, auxv }
    }

    fn strings(items: &[&str]) -> Vec<Vec<u8>> {
        items.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn strings_are_one_block_in_execves_order() {
        let args = strings(&["/system/bin/app_process64", "-Xzygote", "", "--zygote"]);
        let env = strings(&["A=1", "", "PATH=/system/bin"]);
        let stack = build(
            TOP,
            &StackContents {
                args: &args,
                env: &env,
                execfn: b"/system/bin/app_process64",
                auxv: &[],
                random: [0; 16],
            },
        )
        .unwrap();
        let word = |addr: u64| {
            let at = to_usize(addr - stack.sp);
            u64::from_le_bytes(stack.bytes[at..at + 8].try_into().unwrap())
        };
        let argc = to_usize(word(stack.sp));
        let pointers = |first: u64, count: usize| -> Vec<u64> {
            (0..count).map(|i| word(first + 8 * i as u64)).collect()
        };
        let arg_addrs = pointers(stack.sp + 8, argc);
        let env_addrs = pointers(stack.sp + 8 * (argc as u64 + 2), env.len());
        // Each string starts where the one before ends, arguments first.
        let all: Vec<(u64, &Vec<u8>)> = arg_addrs
            .iter()
            .copied()
            .zip(&args)
            .chain(env_addrs.iter().copied().zip(&env))
            .collect();
        for pair in all.windows(2) {
            let ((at, s), (next, _)) = (pair[0], pair[1]);
            assert_eq!(
                at + s.len() as u64 + 1,
                next,
                "{:?}",
                String::from_utf8_lossy(s)
            );
        }
        // Then the path, just below the end marker.
        let (last, last_env) = all[all.len() - 1];
        let execfn = last + last_env.len() as u64 + 1;
        assert_eq!(
            execfn + b"/system/bin/app_process64".len() as u64 + 1,
            TOP - 8
        );
        let parsed = parse(&stack);
        let at_execfn = parsed.auxv.iter().find(|(key, _)| *key == auxv::AT_EXECFN);
        assert_eq!(at_execfn, Some(&(auxv::AT_EXECFN, execfn)));
        // Android sizes the argument block so, to rename itself in place.
        let block = arg_addrs[argc - 1] + args[argc - 1].len() as u64 + 1 - arg_addrs[0];
        let expected: usize = args.iter().map(|s| s.len() + 1).sum();
        assert_eq!(block, expected as u64);
        // With no arguments or environment, the path still tops the stack.
        let bare = build(
            TOP,
            &StackContents {
                args: &[],
                env: &[],
                execfn: b"/x",
                auxv: &[],
                random: [0; 16],
            },
        )
        .unwrap();
        let parsed = parse(&bare);
        let at_execfn = parsed.auxv.iter().find(|(key, _)| *key == auxv::AT_EXECFN);
        assert_eq!(at_execfn, Some(&(auxv::AT_EXECFN, TOP - 8 - 3)));
    }

    #[test]
    fn layout_round_trips() {
        let args = strings(&["/bin/hello", "first", ""]);
        let env = strings(&["HOME=/root", "LANG=C"]);
        let random = *b"0123456789abcdef";
        let stack = build(
            TOP,
            &StackContents {
                args: &args,
                env: &env,
                execfn: b"/bin/hello",
                auxv: &[(auxv::AT_PAGESZ, 4096)],
                random,
            },
        )
        .unwrap();

        assert_eq!(
            stack.sp % 16,
            0,
            "the AArch64 ABI requires a 16-byte aligned SP"
        );
        assert_eq!(stack.sp + stack.bytes.len() as u64, TOP);
        let parsed = parse(&stack);
        assert_eq!(parsed.args, args);
        assert_eq!(parsed.env, env);
        assert_eq!(parsed.auxv[0], (auxv::AT_PAGESZ, 4096));
        assert_eq!(parsed.auxv.last(), Some(&(auxv::AT_NULL, 0)));

        let lookup = |key| parsed.auxv.iter().find(|(k, _)| *k == key).unwrap().1;
        let random_at = to_usize(lookup(auxv::AT_RANDOM) - stack.sp);
        assert_eq!(&stack.bytes[random_at..random_at + 16], &random);
        let execfn_at = to_usize(lookup(auxv::AT_EXECFN) - stack.sp);
        assert_eq!(&stack.bytes[execfn_at..execfn_at + 11], b"/bin/hello\0");
    }

    #[test]
    fn empty_argv_and_env() {
        let stack = build(
            TOP,
            &StackContents {
                args: &[],
                env: &[],
                execfn: b"x",
                auxv: &[],
                random: [0; 16],
            },
        )
        .unwrap();
        let parsed = parse(&stack);
        assert!(parsed.args.is_empty() && parsed.env.is_empty());
        assert_eq!(parsed.auxv.len(), 3, "AT_RANDOM, AT_EXECFN, AT_NULL");
    }

    #[test]
    fn alignment_holds_for_every_string_length() {
        for len in 0..40 {
            let args = vec![vec![b'a'; len]];
            let stack = build(
                TOP,
                &StackContents {
                    args: &args,
                    env: &[],
                    execfn: b"x",
                    auxv: &[],
                    random: [0; 16],
                },
            )
            .unwrap();
            assert_eq!(stack.sp % 16, 0);
            assert_eq!(parse(&stack).args, args);
        }
    }

    #[test]
    fn rejects_bad_strings() {
        let nul = vec![b"a\0b".to_vec()];
        let contents = StackContents {
            args: &nul,
            env: &[],
            execfn: b"x",
            auxv: &[],
            random: [0; 16],
        };
        assert_eq!(build(TOP, &contents), Err(StackError::InteriorNul));
        let huge = vec![vec![b'x'; MAX_STRINGS]];
        let contents = StackContents {
            args: &huge,
            env: &[],
            execfn: b"x",
            auxv: &[],
            random: [0; 16],
        };
        assert_eq!(build(TOP, &contents), Err(StackError::TooLarge));
    }
}
