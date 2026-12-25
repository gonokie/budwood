//! Numbers in what was made elsewhere, which may be damaged.

/// The `N` bytes at `at` of `data`.
pub(super) fn array<const N: usize>(data: &[u8], at: usize) -> Result<[u8; N], String> {
    slice(data, at, N).map(|bytes| bytes.try_into().expect("as many"))
}

/// The `len` bytes at `at` of `data`.
pub(super) fn slice(data: &[u8], at: usize, len: usize) -> Result<&[u8], String> {
    at.checked_add(len)
        .and_then(|end| data.get(at..end))
        .ok_or_else(|| "it is damaged".into())
}

pub(super) fn u16_at(data: &[u8], at: usize) -> Result<u16, String> {
    array(data, at).map(u16::from_le_bytes)
}

pub(super) fn u32_at(data: &[u8], at: usize) -> Result<u32, String> {
    array(data, at).map(u32::from_le_bytes)
}

pub(super) fn u64_at(data: &[u8], at: usize) -> Result<u64, String> {
    array(data, at).map(u64::from_le_bytes)
}

/// A place in `data` that is so many `units` of `size`.
pub(super) fn place(units: u64, size: u64) -> Result<usize, String> {
    units
        .checked_mul(size)
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(|| "it is damaged".into())
}
