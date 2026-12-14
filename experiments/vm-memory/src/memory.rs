//! Host memory: mappings of anonymous memory and of shared memory objects,
//! which the other experiments use too.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// A range of the host address space, unmapped on drop.
#[derive(Debug)]
pub struct Mapping {
    start: NonNull<u8>,
    len: usize,
}

// SAFETY: a mapping is a range of the address space, usable from any
// thread; moving it changes no memory. It is not `Sync`: `read` and `write`
// copy without synchronizing, so another thread wanting the same memory
// maps it again and orders its accesses through atomics.
unsafe impl Send for Mapping {}

impl Mapping {
    /// `len` bytes of private anonymous memory.
    pub fn anonymous(len: usize) -> io::Result<Self> {
        Self::mmap(len, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0)
    }

    /// `len` bytes of the shared memory object `fd`, from `offset`.
    pub fn shared(fd: RawFd, offset: usize, len: usize) -> io::Result<Self> {
        let offset = libc::off_t::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        Self::mmap(len, libc::MAP_SHARED, fd, offset)
    }

    fn mmap(len: usize, flags: i32, fd: RawFd, offset: libc::off_t) -> io::Result<Self> {
        // SAFETY: a new mapping with no address hint replaces nothing.
        let start = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                fd,
                offset,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let start = NonNull::new(start.cast()).ok_or(io::ErrorKind::InvalidData)?;
        Ok(Self { start, len })
    }

    /// Takes over `len` bytes the kernel mapped at `start`.
    ///
    /// # Safety
    ///
    /// The range must be a mapping that nothing else unmaps.
    pub unsafe fn from_raw(start: NonNull<u8>, len: usize) -> Self {
        Self { start, len }
    }

    /// The mapping's first byte.
    pub fn start(&self) -> NonNull<u8> {
        self.start
    }

    /// The mapping's size in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the mapping is empty, which a mapping never is.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copies bytes out of the mapping from offset `at`.
    pub fn read(&self, at: usize, out: &mut [u8]) {
        let from = self.at(at, out.len());
        // SAFETY: `from` starts `out.len()` readable bytes of the mapping,
        // and `out` is not in it.
        unsafe { core::ptr::copy_nonoverlapping(from, out.as_mut_ptr(), out.len()) };
    }

    /// Copies `bytes` into the mapping at offset `at`.
    pub fn write(&self, at: usize, bytes: &[u8]) {
        let to = self.at(at, bytes.len());
        // SAFETY: `to` starts `bytes.len()` writable bytes of the mapping,
        // and `bytes` is not in it.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len()) };
    }

    /// The 8-byte word at `offset`, for memory guests use atomically.
    pub fn word(&self, offset: usize) -> &AtomicU64 {
        assert!(offset.is_multiple_of(8), "word {offset:#x}");
        let word = self.at(offset, 8);
        // SAFETY: the word is in the mapping and aligned, and is only
        // accessed atomically while the mapping lives (`&self`).
        unsafe { AtomicU64::from_ptr(word.cast()) }
    }

    /// The address of `len` bytes at `offset`, which must be inside.
    fn at(&self, offset: usize, len: usize) -> *mut u8 {
        assert!(
            offset.checked_add(len).is_some_and(|end| end <= self.len),
            "{len} bytes at {offset:#x} are outside the mapping"
        );
        // SAFETY: the offset is inside the mapping (asserted).
        unsafe { self.start.as_ptr().add(offset) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the range this value owns.
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
    }
}

/// Makes a shared memory object of `len` bytes with no name, which child
/// processes inherit.
pub fn shared_object(len: usize) -> io::Result<OwnedFd> {
    // The name lives only until `shm_unlink` below, and macOS allows 31
    // bytes.
    static MADE: AtomicU32 = AtomicU32::new(0);
    let n = MADE.fetch_add(1, Ordering::Relaxed);
    let name = CString::new(format!("/budwood-{}-{n}", std::process::id()))
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `name` is a valid C string for the duration of the call.
    let fd = unsafe {
        libc::shm_open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `shm_open` returned a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: as above; the object stays alive through `fd`.
    unsafe { libc::shm_unlink(name.as_ptr()) };
    let size = libc::off_t::try_from(len).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `fd` is open; these change only its size and flags.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // `shm_open` sets close-on-exec; the workers need the descriptor.
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_mappings_of_one_object_share_memory() {
        let fd = shared_object(0x8000).unwrap();
        let a = Mapping::shared(fd.as_raw_fd(), 0, 0x8000).unwrap();
        let b = Mapping::shared(fd.as_raw_fd(), 0x4000, 0x4000).unwrap();
        a.write(0x4008, &7u64.to_le_bytes());
        assert_eq!(b.word(8).load(Ordering::Relaxed), 7);
        b.word(16).store(9, Ordering::Relaxed);
        assert_eq!(a.word(0x4010).load(Ordering::Relaxed), 9);
        // Inherited by children: close-on-exec is off.
        // SAFETY: `fd` is open.
        assert_eq!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) }, 0);
    }

    #[test]
    fn anonymous_memory_starts_zeroed() {
        let m = Mapping::anonymous(0x4000).unwrap();
        assert_eq!(m.len(), 0x4000);
        assert_eq!(m.word(0x3ff8).load(Ordering::Relaxed), 0);
        m.write(0, &[1; 8]);
        assert_eq!(m.word(0).load(Ordering::Relaxed), 0x0101_0101_0101_0101);
        let mut out = [0; 3];
        m.read(6, &mut out);
        assert_eq!(out, [1, 1, 0]);
    }

    #[test]
    #[should_panic(expected = "8 bytes at 0x4000 are outside")]
    fn words_stay_inside() {
        let _ = Mapping::anonymous(0x4000).unwrap().word(0x4000);
    }

    #[test]
    #[should_panic(expected = "word 0x4")]
    fn words_are_aligned() {
        let _ = Mapping::anonymous(0x4000).unwrap().word(4);
    }
}
