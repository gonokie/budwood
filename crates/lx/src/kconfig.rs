//! `/proc/config.gz`: how the kernel was built.
//!
//! lx was not built from Linux's options, so it lists those that describe
//! what it does, and as not set those a program might expect that it does
//! not do. Android reads the file for `CONFIG_VMAP_STACK`, and its VINTF
//! checks for others.

use crate::syscall::KERNEL_RELEASE;

/// What lx does.
const SET: [&str; 30] = [
    "64BIT",
    "ANDROID_BINDER_IPC",
    "ARM64",
    "ARM64_4K_PAGES",
    "ARM64_VA_BITS_39",
    "BPF",
    "BPF_SYSCALL",
    "CGROUPS",
    "EPOLL",
    "EVENTFD",
    "FILE_LOCKING",
    "FUTEX",
    // This file.
    "IKCONFIG",
    "IKCONFIG_PROC",
    "INET",
    "INOTIFY_USER",
    "MEMBARRIER",
    "MEMFD_CREATE",
    "MMU",
    "NET",
    "NET_KEY",
    "PROC_FS",
    "SECCOMP",
    "SECCOMP_FILTER",
    "SHMEM",
    "SMP",
    "TIMERFD",
    "TMPFS",
    "UNIX",
    "USERFAULTFD",
];

/// What it does not.
const NOT_SET: [&str; 4] = [
    // It runs no 32-bit programs.
    "COMPAT",
    "MODULES",
    "SWAP",
    // It has no kernel stacks, in vmalloc or out: `/proc/meminfo` counts 0
    // for both.
    "VMAP_STACK",
];

/// The options as Linux's `.config` has them.
fn config() -> String {
    let release = String::from_utf8_lossy(KERNEL_RELEASE);
    let mut text = format!(
        "#\n# Automatically generated file; DO NOT EDIT.\n\
         # Linux/arm64 {release} Kernel Configuration\n#\n"
    );
    for name in SET {
        text += &format!("CONFIG_{name}=y\n");
    }
    for name in NOT_SET {
        text += &format!("# CONFIG_{name} is not set\n");
    }
    text
}

/// The contents of `/proc/config.gz`.
pub(crate) fn config_gz() -> Vec<u8> {
    gzip(config().as_bytes())
}

/// `data`, at most 65,535 bytes, as a gzip file (RFC 1952) that holds it
/// as it is, in one stored block (RFC 1951).
fn gzip(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("one block's worth");
    // Deflate, no flags, no time, no extra flags, made on Unix.
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    // The last block, stored.
    out.push(1);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::from(len).to_le_bytes());
    out
}

/// The CRC-32 gzip ends with.
fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            let carry = crc % 2 == 1;
            crc >> 1 ^ if carry { 0xedb8_8320 } else { 0 }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_gzip_is_as_the_rfcs_have_it() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926, "the check value");
        let expected = [
            &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3][..],
            &[1, 9, 0, 0xf6, 0xff],
            b"123456789",
            &[0x26, 0x39, 0xf4, 0xcb, 9, 0, 0, 0],
        ];
        assert_eq!(gzip(b"123456789"), expected.concat());
    }

    #[test]
    fn a_process_finds_it_in_proc() {
        let (p, _) = crate::syscall::testing::process();
        let gz = p.generated_file(b"/proc/config.gz").unwrap();
        let text = config();
        assert_eq!(gz[..2], [0x1f, 0x8b]);
        assert_eq!(&gz[15..15 + text.len()], text.as_bytes());
    }

    #[test]
    fn options_are_listed_once_as_androids_parser_takes_them() {
        let text = config();
        let mut names = Vec::new();
        for line in text.lines() {
            if let Some(set) = line.strip_suffix("=y") {
                names.push(set.to_owned());
            } else if let Some(unset) = line.strip_suffix(" is not set") {
                names.push(unset.trim_start_matches("# ").to_owned());
            } else {
                assert!(line.starts_with('#') && !line.contains("CONFIG_"));
            }
        }
        assert_eq!(names.len(), SET.len() + NOT_SET.len());
        assert!(names.iter().all(|name| name.starts_with("CONFIG_")));
        names.sort();
        names.dedup();
        assert_eq!(names.len(), SET.len() + NOT_SET.len());
        assert!(text.contains("\n# CONFIG_VMAP_STACK is not set\n"));
        assert!(text.contains("# Linux/arm64 6.12.0 Kernel Configuration\n"));
    }
}
