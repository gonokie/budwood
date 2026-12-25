//! Memory for what is large: a file's contents, or room for some.

use std::fs::OpenOptions;
use std::ops::{Deref, DerefMut};
use std::os::fd::{AsRawFd as _, RawFd};
use std::path::Path;
use std::ptr::null_mut;

/// Memory that is given back when this is dropped.
pub(super) struct Mapped {
    start: *mut u8,
    len: usize,
}

// SAFETY: it is memory like any other, which this owns.
unsafe impl Send for Mapped {}
// SAFETY: as above.
unsafe impl Sync for Mapped {}

impl Mapped {
    /// What the file at `path` has.
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let file = super::open(path)?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        // Not shared, so that what is written to it stays in memory.
        Self::map(len, libc::MAP_PRIVATE, file.as_raw_fd())
    }

    /// The contents of a new file at `path` of `len` bytes.
    pub(super) fn create(path: &Path, len: u64) -> Result<Self, String> {
        let mut options = OpenOptions::new();
        let file = options.read(true).write(true).create_new(true).open(path);
        let failed = |e| format!("cannot write {}: {e}", path.display());
        let file = file.map_err(failed)?;
        file.set_len(len).map_err(failed)?;
        Self::map(len, libc::MAP_SHARED, file.as_raw_fd())
    }

    /// Room for `len` bytes, which are 0.
    pub(super) fn memory(len: usize) -> Result<Self, String> {
        let len = u64::try_from(len).expect("a length");
        Self::map(len, libc::MAP_PRIVATE | libc::MAP_ANON, -1)
    }

    fn map(len: u64, flags: i32, file: RawFd) -> Result<Self, String> {
        let len = usize::try_from(len).ok().filter(|len| *len > 0);
        let len = len.ok_or("it is empty")?;
        let access = libc::PROT_READ | libc::PROT_WRITE;
        // SAFETY: macOS picks where, so nothing that is there is replaced.
        let start = unsafe { libc::mmap(null_mut(), len, access, flags, file, 0) };
        if start == libc::MAP_FAILED {
            return Err(format!("no memory: {}", std::io::Error::last_os_error()));
        }
        let start = start.cast();
        Ok(Self { start, len })
    }
}

impl Deref for Mapped {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: there are `len` bytes, for as long as this is there. The files
        // are budwood's own or the user's image, which nobody changes meanwhile.
        unsafe { std::slice::from_raw_parts(self.start, self.len) }
    }
}

impl DerefMut for Mapped {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and nobody else has it.
        unsafe { std::slice::from_raw_parts_mut(self.start, self.len) }
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: it was mapped so, and nothing borrows it any more.
        unsafe { libc::munmap(self.start.cast(), self.len) };
    }
}
