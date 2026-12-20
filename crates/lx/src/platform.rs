//! Thin host-OS wrappers so `lx` builds and passes its unit and mutation tests
//! on both macOS (the production host) and Linux (fast hosted CI runners).

#[cfg(target_os = "macos")]
#[path = "platform/macos.rs"]
mod imp;

#[cfg(not(target_os = "macos"))]
#[path = "platform/linux.rs"]
mod imp;

pub(crate) use imp::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, chmod_nofollow, discard_host_pages, fd_name, open_host,
    pwrite_at, rename_with_flags, reuse_host_pages, stat_fields, sync_fd,
};

const ST_RDONLY: u64 = 0x0001;
const ST_NOSUID: u64 = 0x0002;
const ST_NODEV: u64 = 0x0004;
const ST_NOEXEC: u64 = 0x0008;
const ST_VALID: u64 = 0x0020;

/// Translates host mount flags into Linux `statfs.f_flags`.
fn translate_statfs_flags(raw_flags: u64) -> u64 {
    let mut flags = ST_VALID;
    for (host_bit, linux_bit) in [
        (imp::MNT_RDONLY, ST_RDONLY),
        (imp::MNT_NOSUID, ST_NOSUID),
        (imp::MNT_NODEV, ST_NODEV),
        (imp::MNT_NOEXEC, ST_NOEXEC),
    ] {
        if raw_flags & host_bit != 0 {
            flags += linux_bit;
        }
    }
    flags
}

/// Extracts Linux `(f_flags, f_bsize)` from a host `statfs`.
pub(crate) fn statfs_flags_and_bsize(host: &libc::statfs) -> (u64, u64) {
    let (raw_flags, bsize) = imp::statfs_raw(host);
    (translate_statfs_flags(raw_flags), bsize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statfs_flag_translation_covers_each_mount_bit() {
        // SAFETY: an all-zero `libc::statfs` is valid plain data.
        let mut host: libc::statfs = unsafe { core::mem::zeroed() };
        host.f_bsize = 4096;
        assert_eq!(statfs_flags_and_bsize(&host), (ST_VALID, 4096));

        for (host_bit, linux_bit) in [
            (imp::MNT_RDONLY, ST_RDONLY),
            (imp::MNT_NOSUID, ST_NOSUID),
            (imp::MNT_NODEV, ST_NODEV),
            (imp::MNT_NOEXEC, ST_NOEXEC),
        ] {
            assert_eq!(translate_statfs_flags(host_bit), ST_VALID | linux_bit);
        }
    }
}
