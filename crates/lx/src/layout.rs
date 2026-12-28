//! Fixed addresses and sizes of the guest address space.

/// Guest page size. Linux programs, including Android before 15, assume 4 KiB.
pub const PAGE_SIZE: u64 = 4096;

/// User virtual addresses are 39 bits wide (512 GiB), matching Linux/arm64's
/// `CONFIG_ARM64_VA_BITS=39` used by 4 KiB Android GKI kernels.
pub const USER_VA_END: u64 = 1 << 39;

/// Lowest address a program may map (Linux's default `vm.mmap_min_addr`).
pub const MMAP_MIN_ADDR: u64 = 0x1_0000;

/// One past the highest stack address.
pub const STACK_TOP: u64 = USER_VA_END;

/// Size of the main thread's stack (Linux's default `RLIMIT_STACK`).
pub const STACK_SIZE: u64 = 8 << 20;

/// Highest address handed out by `mmap` without a hint. Like Linux's
/// `mmap_base`, it leaves room below the stack for a maximum-size stack plus a
/// guard gap.
pub const MMAP_TOP: u64 = STACK_TOP - (256 << 20);

/// Load address for position-independent executables, as Linux/arm64's
/// `ELF_ET_DYN_BASE` (two thirds of the 39-bit address space), 64 KiB aligned.
pub const ET_DYN_BASE: u64 = 0x55_5555_0000;

/// Guest physical address of guest RAM.
pub const RAM_IPA_BASE: u64 = 0x1_0000_0000;

/// Where windows onto shared files go: the guest physical addresses below
/// guest RAM, above the first GiB (see [`crate::shared`]).
pub const WINDOW_IPA_BASE: u64 = 1 << 30;

/// One past the last window address.
pub const WINDOW_IPA_END: u64 = RAM_IPA_BASE;

/// Guest physical and virtual address of the EL1 runtime region. It is
/// identity mapped, sits at the top of the 36-bit IPA space every Apple Silicon
/// Mac supports, and is reserved in the user address map so programs cannot
/// map over it.
pub const KERNEL_BASE: u64 = (1 << 36) - KERNEL_SIZE;

/// Size of the EL1 runtime region: one 16 KiB host page of code and one of
/// stack, the granularity at which the hypervisor maps memory.
pub const KERNEL_SIZE: u64 = 2 * HOST_PAGE_SIZE;

/// Host (and stage-2) page size on Apple Silicon.
pub const HOST_PAGE_SIZE: u64 = 16 * 1024;

/// Rounds `value` down to a multiple of `align` (a power of two).
pub const fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value & !(align - 1)
}

/// Rounds `value` up to a multiple of `align` (a power of two), or `None` on
/// overflow.
pub const fn align_up(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    match value.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

/// The most guest RAM the IPA layout leaves room for, below the shim.
pub const RAM_MAX_SIZE: u64 = 56 << 30;

// The layout's invariants, checked at compile time.
const _: () = {
    assert!(KERNEL_BASE.is_multiple_of(HOST_PAGE_SIZE));
    assert!(
        WINDOW_IPA_BASE.is_multiple_of(HOST_PAGE_SIZE) && WINDOW_IPA_BASE < WINDOW_IPA_END,
        "windows are host-page aligned"
    );
    assert!(
        RAM_IPA_BASE.is_multiple_of(HOST_PAGE_SIZE) && RAM_MAX_SIZE.is_multiple_of(HOST_PAGE_SIZE)
    );
    assert!(
        RAM_IPA_BASE + RAM_MAX_SIZE <= KERNEL_BASE,
        "guest RAM overlaps the shim"
    );
    assert!(MMAP_MIN_ADDR < ET_DYN_BASE && ET_DYN_BASE < MMAP_TOP);
    assert!(MMAP_TOP + STACK_SIZE < STACK_TOP);
};

/// Whether `value` is a multiple of [`PAGE_SIZE`].
pub const fn is_page_aligned(value: u64) -> bool {
    value.is_multiple_of(PAGE_SIZE)
}

/// Converts a guest size or offset to a host `usize`. Lossless: the crate
/// only builds for 64-bit hosts (see the check in `lib.rs`).
#[allow(
    clippy::cast_possible_truncation,
    reason = "usize is 64 bits wide on every supported host"
)]
pub const fn to_usize(value: u64) -> usize {
    value as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_helpers() {
        assert_eq!(align_down(0x1fff, PAGE_SIZE), 0x1000);
        assert_eq!(align_up(0x1001, PAGE_SIZE), Some(0x2000));
        assert_eq!(align_up(0x1000, PAGE_SIZE), Some(0x1000));
        assert_eq!(align_up(u64::MAX, PAGE_SIZE), None);
        assert!(is_page_aligned(0x3000));
        assert!(!is_page_aligned(0x3001));
    }

    #[test]
    fn to_usize_is_lossless() {
        assert_eq!(to_usize(u64::MAX), usize::MAX);
        assert_eq!(to_usize(PAGE_SIZE), 4096);
    }
}
