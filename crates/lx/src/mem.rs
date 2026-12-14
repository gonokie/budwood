//! Guest physical memory.
//!
//! Guest RAM is one anonymous host mapping, reserved with `MAP_NORESERVE` so
//! the host commits pages only when they are touched. It is carved into 4 KiB
//! frames for page tables and user pages.
//!
//! Every address space in the VM takes its frames from the one guest RAM,
//! which they share (`Arc<GuestRam>`). Each frame has a reference count, so
//! that address spaces can share frames copy-on-write: a frame returns to
//! the allocator when its last reference goes.
//!
//! The host never holds references into guest RAM across calls: all access
//! copies through [`GuestRam::read`] and [`GuestRam::write`]. The guest can
//! only change this memory while a vCPU runs, and the host only touches it
//! while every vCPU is stopped.

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::layout::{HOST_PAGE_SIZE, PAGE_SIZE, to_usize};

/// Guest RAM has no free frame left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfMemory;

/// Hands out 4 KiB frames from a fixed range of guest physical addresses,
/// and counts the references to each.
#[derive(Debug)]
struct FrameAllocator {
    base: u64,
    /// First never-allocated frame. Frames at and above it are untouched, so
    /// still zero from the anonymous mapping.
    next_fresh: u64,
    end: u64,
    /// Freed frames, which may hold stale data.
    recycled: Vec<u64>,
    /// The references to each frame below `next_fresh`, by frame number;
    /// zero for a free one.
    refs: Vec<u32>,
}

/// A frame handed out by [`FrameAllocator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    ipa: u64,
    /// Whether the frame may hold stale data and must be zeroed before use.
    dirty: bool,
}

impl FrameAllocator {
    fn new(base: u64, end: u64) -> Self {
        Self {
            base,
            next_fresh: base,
            end,
            recycled: Vec::new(),
            refs: Vec::new(),
        }
    }

    fn alloc(&mut self) -> Result<Frame, OutOfMemory> {
        let frame = if let Some(ipa) = self.recycled.pop() {
            Frame { ipa, dirty: true }
        } else if self.next_fresh < self.end {
            let ipa = self.next_fresh;
            self.next_fresh += PAGE_SIZE;
            self.refs.push(0);
            Frame { ipa, dirty: false }
        } else {
            return Err(OutOfMemory);
        };
        *self.refs_of(frame.ipa) = 1;
        Ok(frame)
    }

    /// The reference count of the allocated frame at `ipa`.
    ///
    /// # Panics
    ///
    /// Panics if `ipa` is not a frame ever allocated: frames come from the
    /// runtime's own page tables, so that is a runtime bug.
    fn refs_of(&mut self, ipa: u64) -> &mut u32 {
        let n = ipa
            .checked_sub(self.base)
            .filter(|off| off.is_multiple_of(PAGE_SIZE))
            .and_then(|off| usize::try_from(off / PAGE_SIZE).ok())
            .filter(|&n| n < self.refs.len());
        let n = n.unwrap_or_else(|| panic!("{ipa:#x} is not an allocated frame"));
        &mut self.refs[n]
    }

    fn share(&mut self, ipa: u64) {
        let refs = self.refs_of(ipa);
        assert!(*refs > 0, "sharing free frame {ipa:#x}");
        *refs = refs.checked_add(1).expect("frame reference count overflow");
    }

    fn free(&mut self, ipa: u64) {
        let refs = self.refs_of(ipa);
        assert!(*refs > 0, "double free of frame {ipa:#x}");
        *refs -= 1;
        if *refs == 0 {
            self.recycled.push(ipa);
        }
    }

    #[cfg(test)]
    fn allocated(&self) -> u64 {
        (self.next_fresh - self.base) / PAGE_SIZE - self.recycled.len() as u64
    }
}

/// Guest RAM: a host mapping that appears at a fixed guest physical address.
///
/// It is memory the vCPUs share, so every access takes `&self`: the
/// runtime reaches it only through raw-pointer copies and atomics, never
/// references.
#[derive(Debug)]
pub struct GuestRam {
    host: NonNull<u8>,
    len: u64,
    ipa_base: u64,
    frames: Mutex<FrameAllocator>,
}

impl GuestRam {
    /// Reserves `len` bytes of guest RAM that the guest will see at
    /// `ipa_base`. Both must be multiples of the 16 KiB host page.
    pub fn new(ipa_base: u64, len: u64) -> io::Result<Self> {
        if len == 0
            || !len.is_multiple_of(HOST_PAGE_SIZE)
            || !ipa_base.is_multiple_of(HOST_PAGE_SIZE)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guest RAM base and size must be non-zero multiples of 16 KiB",
            ));
        }
        let size = usize::try_from(len).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: an anonymous private mapping with no address hint has no
        // preconditions.
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let host = NonNull::new(ptr.cast::<u8>()).ok_or(io::ErrorKind::OutOfMemory)?;
        Ok(Self {
            host,
            len,
            ipa_base,
            frames: Mutex::new(FrameAllocator::new(ipa_base, ipa_base + len)),
        })
    }

    /// Host address of the start of guest RAM, for mapping it into the VM.
    pub fn host_base(&self) -> NonNull<u8> {
        self.host
    }

    /// Size in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Guest RAM is never empty; provided for API completeness with `len`.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Guest physical address of the first byte.
    pub fn ipa_base(&self) -> u64 {
        self.ipa_base
    }

    /// Whether guest physical address `ipa` is in this RAM.
    pub fn contains(&self, ipa: u64) -> bool {
        ipa.checked_sub(self.ipa_base)
            .is_some_and(|off| off < self.len)
    }

    fn frames(&self) -> MutexGuard<'_, FrameAllocator> {
        // The allocator's state is consistent after every operation.
        self.frames.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of frames currently allocated.
    #[cfg(test)]
    pub(crate) fn allocated_frames(&self) -> u64 {
        self.frames().allocated()
    }

    /// Allocates a zeroed 4 KiB frame, with one reference, and returns its
    /// guest physical address.
    pub fn alloc_frame(&self) -> Result<u64, OutOfMemory> {
        let frame = self.frames().alloc()?;
        if frame.dirty {
            self.fill(frame.ipa, PAGE_SIZE, 0);
        }
        Ok(frame.ipa)
    }

    /// Allocates a frame holding a copy of the frame at `from`, with one
    /// reference, and returns its guest physical address. It isn't zeroed
    /// first, since the copy overwrites all of it.
    pub fn duplicate_frame(&self, from: u64) -> Result<u64, OutOfMemory> {
        let frame = self.frames().alloc()?.ipa;
        let (src, dst) = (
            self.host_ptr(from, PAGE_SIZE),
            self.host_ptr(frame, PAGE_SIZE),
        );
        // SAFETY: both are valid for a page (checked by `host_ptr`), and
        // distinct frames, since `frame` was free and `from` is not.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, to_usize(PAGE_SIZE)) };
        Ok(frame)
    }

    /// Adds a reference to the allocated frame at `ipa`.
    pub fn share_frame(&self, ipa: u64) {
        self.frames().share(ipa);
    }

    /// The references to the allocated frame at `ipa`: more than one if it
    /// is shared.
    pub fn frame_refs(&self, ipa: u64) -> u32 {
        *self.frames().refs_of(ipa)
    }

    /// Drops a reference to the frame at `ipa`; the last one returns it to
    /// the allocator.
    pub fn free_frame(&self, ipa: u64) {
        self.frames().free(ipa);
    }

    /// Host pointer for `ipa..ipa + len`.
    ///
    /// # Panics
    ///
    /// Panics if the range is not inside guest RAM. Callers only pass
    /// addresses taken from the runtime's own page tables, so a bad address is
    /// a runtime bug, never guest input.
    fn host_ptr(&self, ipa: u64, len: u64) -> *mut u8 {
        let offset = ipa
            .checked_sub(self.ipa_base)
            .filter(|off| off.checked_add(len).is_some_and(|end| end <= self.len))
            .unwrap_or_else(|| {
                panic!("guest physical range {ipa:#x}+{len:#x} is outside guest RAM")
            });
        // SAFETY: `offset + len <= self.len`, so the result stays inside the
        // mapping (and `offset` fits in usize because the mapping does).
        unsafe { self.host.as_ptr().add(to_usize(offset)) }
    }

    /// Copies guest memory at `ipa` into `buf`.
    pub fn read(&self, ipa: u64, buf: &mut [u8]) {
        let src = self.host_ptr(ipa, buf.len() as u64);
        // SAFETY: `src` is valid for `buf.len()` bytes (checked by
        // `host_ptr`) and cannot overlap a Rust-owned buffer.
        unsafe { core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), buf.len()) };
    }

    /// Copies `data` into guest memory at `ipa`.
    pub fn write(&self, ipa: u64, data: &[u8]) {
        let dst = self.host_ptr(ipa, data.len() as u64);
        // SAFETY: `dst` is valid for `data.len()` bytes (checked by
        // `host_ptr`) and cannot overlap a Rust-owned buffer.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
    }

    /// Sets `len` bytes at `ipa` to `byte`.
    pub fn fill(&self, ipa: u64, len: u64, byte: u8) {
        let dst = self.host_ptr(ipa, len);
        // SAFETY: `dst` is valid for `len` bytes (checked by `host_ptr`).
        unsafe { core::ptr::write_bytes(dst, byte, to_usize(len)) };
    }

    /// The `u64` at an 8-byte aligned `ipa`, as one atomic access.
    fn atomic_u64(&self, ipa: u64) -> &AtomicU64 {
        assert!(ipa.is_multiple_of(8), "unaligned u64 at {ipa:#x}");
        let ptr = self.host_ptr(ipa, 8).cast::<u64>();
        // SAFETY: `ptr` is valid for 8 bytes for as long as `self` lives,
        // 8-byte aligned (the mapping is page aligned and `ipa` is
        // aligned), and only ever accessed through raw pointers or atomics.
        unsafe { AtomicU64::from_ptr(ptr) }
    }

    /// Reads a little-endian `u64` at an 8-byte aligned `ipa` in one access,
    /// as a translation table walker would.
    pub fn read_u64(&self, ipa: u64) -> u64 {
        self.atomic_u64(ipa).load(Ordering::Acquire)
    }

    /// Writes a little-endian `u64` at an 8-byte aligned `ipa` in one
    /// access, so that a table walker on another vCPU sees either the old
    /// descriptor or the new one, never a mix, and sees everything written
    /// before it (such as a zeroed table it points to).
    pub fn write_u64(&self, ipa: u64, value: u64) {
        self.atomic_u64(ipa).store(value, Ordering::Release);
    }
}

// SAFETY: `GuestRam` owns its private mapping outright; the pointer is never
// shared with other Rust values, and every access goes through raw-pointer
// copies or atomics, which are valid from any thread. (vCPUs access the
// memory concurrently, as hardware shared with another agent; the runtime
// never forms references to it.)
unsafe impl Send for GuestRam {}

// SAFETY: as above: shared access is what the type is for, through copies
// and atomics, and the allocator is behind a lock.
unsafe impl Sync for GuestRam {}

impl Drop for GuestRam {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the mapping created in `new`; `len` fit in
        // usize when it was mapped.
        unsafe { libc::munmap(self.host.as_ptr().cast(), to_usize(self.len)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x4000_0000;

    fn ram(pages: u64) -> GuestRam {
        GuestRam::new(BASE, pages * PAGE_SIZE).expect("allocate guest RAM")
    }

    #[test]
    fn rejects_misaligned_geometry() {
        assert!(GuestRam::new(BASE, 0).is_err());
        assert!(
            GuestRam::new(BASE, PAGE_SIZE).is_err(),
            "4 KiB is below the 16 KiB host page"
        );
        assert!(GuestRam::new(BASE + PAGE_SIZE, HOST_PAGE_SIZE).is_err());
    }

    #[test]
    fn frames_are_unique_until_exhausted() {
        let ram = ram(4);
        let frames: Vec<u64> = (0..4).map(|_| ram.alloc_frame().unwrap()).collect();
        assert_eq!(
            frames,
            vec![BASE, BASE + 0x1000, BASE + 0x2000, BASE + 0x3000]
        );
        assert_eq!(ram.alloc_frame(), Err(OutOfMemory));
        assert_eq!(ram.allocated_frames(), 4);
    }

    #[test]
    fn recycled_frames_come_back_zeroed() {
        let ram = ram(4);
        let frame = ram.alloc_frame().unwrap();
        ram.fill(frame, PAGE_SIZE, 0xaa);
        ram.free_frame(frame);
        assert_eq!(ram.allocated_frames(), 0);
        let again = ram.alloc_frame().unwrap();
        assert_eq!(again, frame, "freed frames are reused first");
        let mut page = vec![0xff; to_usize(PAGE_SIZE)];
        ram.read(again, &mut page);
        assert!(page.iter().all(|&b| b == 0));
    }

    #[test]
    fn a_frame_is_free_when_its_last_reference_goes() {
        let ram = ram(4);
        let frame = ram.alloc_frame().unwrap();
        assert_eq!(ram.frame_refs(frame), 1);
        ram.share_frame(frame);
        ram.share_frame(frame);
        assert_eq!(ram.frame_refs(frame), 3);
        ram.free_frame(frame);
        ram.free_frame(frame);
        assert_eq!(ram.allocated_frames(), 1, "still referenced");
        assert_eq!(ram.frame_refs(frame), 1);
        ram.free_frame(frame);
        assert_eq!(ram.allocated_frames(), 0);
        assert_eq!(ram.frame_refs(frame), 0);
        assert_eq!(ram.alloc_frame().unwrap(), frame);
        assert_eq!(
            ram.frame_refs(frame),
            1,
            "a reused frame starts again at one"
        );
    }

    #[test]
    #[should_panic(expected = "double free of frame 0x40000000")]
    fn double_free_panics() {
        let ram = ram(4);
        let frame = ram.alloc_frame().unwrap();
        ram.free_frame(frame);
        ram.free_frame(frame);
    }

    #[test]
    #[should_panic(expected = "sharing free frame")]
    fn sharing_a_free_frame_panics() {
        let ram = ram(4);
        let frame = ram.alloc_frame().unwrap();
        ram.free_frame(frame);
        ram.share_frame(frame);
    }

    #[test]
    #[should_panic(expected = "is not an allocated frame")]
    fn a_never_allocated_frame_has_no_count() {
        let ram = ram(4);
        let _ = ram.frame_refs(BASE);
    }

    #[test]
    #[should_panic(expected = "is not an allocated frame")]
    fn a_misaligned_frame_has_no_count() {
        let ram = ram(4);
        let frame = ram.alloc_frame().unwrap();
        let _ = ram.frame_refs(frame + 8);
    }

    #[test]
    fn read_write_round_trip() {
        let ram = ram(4);
        ram.write_u64(BASE + 0x1008, 0x0123_4567_89ab_cdef);
        assert_eq!(ram.read_u64(BASE + 0x1008), 0x0123_4567_89ab_cdef);
        let mut bytes = [0; 2];
        ram.read(BASE + 0x1008, &mut bytes);
        assert_eq!(bytes, [0xef, 0xcd], "little endian");
    }

    #[test]
    #[should_panic(expected = "outside guest RAM")]
    fn out_of_range_access_panics() {
        let ram = ram(4);
        let _ = ram.read_u64(BASE + 4 * PAGE_SIZE);
    }

    #[test]
    #[should_panic(expected = "outside guest RAM")]
    fn access_below_base_panics() {
        let ram = ram(4);
        let _ = ram.read_u64(BASE - 8);
    }
}
