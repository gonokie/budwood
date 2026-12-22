//! What macOS says about the Mac.

use std::ffi::CStr;

/// The number macOS has by `name`, a `sysctl`.
pub(crate) fn number(name: &CStr) -> Option<u64> {
    // Little-endian, so a 32-bit one fills the lower half.
    let mut value = 0u64;
    let mut len = size_of::<u64>();
    // SAFETY: `name` is NUL-terminated, `value` has room for `len` bytes, and
    // nothing is set.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            core::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_have_names() {
        // One of 64 bits, one of 32, and none.
        assert!(number(c"hw.memsize").is_some_and(|size| size >= 8 << 30));
        assert_eq!(number(c"hw.pagesize32"), Some(16384));
        assert_eq!(number(c"hw.no_such_thing"), None);
    }
}
