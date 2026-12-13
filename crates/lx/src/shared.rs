//! Shared mappings: pages of a host file that the guest maps directly, so
//! every mapping of the file, `read` and `write` on it, and (later) other
//! processes see the same bytes, as with `MAP_SHARED` on Linux.
//!
//! A shared mapping maps its range of the file into host memory and puts
//! that host memory in a *window*: a range of guest physical addresses
//! below guest RAM, which the hypervisor maps to it. The page tables then
//! point the mapping's pages at the window. The hypervisor maps whole host
//! pages (16 KiB), so a window covers its range rounded out to those.
//!
//! A window lives as long as a VMA uses it, and then until the guest has
//! flushed the translations to it, like a freed frame.

use std::collections::BTreeMap;
use std::fmt;
use std::ptr::NonNull;
use std::sync::Arc;

use crate::errno::Errno;
use crate::layout::{WINDOW_IPA_BASE, WINDOW_IPA_END};

/// A file whose pages can be mapped shared.
pub trait SharedFile: fmt::Debug + Send + Sync {
    /// Maps `len` bytes of the file from `offset` (both host-page aligned)
    /// into host memory, shared, and writable if `writable`.
    fn map_host(&self, offset: u64, len: u64, writable: bool) -> Result<HostMapping, Errno>;

    /// The file's size now.
    fn size(&self) -> Result<u64, Errno>;

    /// Which file it is: its device and inode.
    fn identity(&self) -> (u64, u64);

    /// The path `/proc/self/maps` shows for the mapping.
    fn name(&self) -> &[u8];

    /// Flushes the file to stable storage, as `fsync`.
    fn sync(&self) -> Result<(), Errno>;
}

/// Host memory from `mmap`, unmapped when dropped.
#[derive(Debug)]
pub struct HostMapping {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: the mapping is plain memory, owned by this value alone; what is
// in it is shared through the file, not through this pointer.
unsafe impl Send for HostMapping {}
// SAFETY: as above; `&HostMapping` gives no access to the memory.
unsafe impl Sync for HostMapping {}

impl HostMapping {
    /// Takes ownership of a host mapping.
    ///
    /// # Safety
    ///
    /// `base..base + len` must be a mapping made by `mmap` that nothing else
    /// unmaps.
    pub unsafe fn from_raw(base: NonNull<u8>, len: usize) -> Self {
        Self { base, len }
    }

    /// Its first byte.
    pub fn base(&self) -> NonNull<u8> {
        self.base
    }

    /// Its length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether it is empty (never, for a real mapping).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for HostMapping {
    fn drop(&mut self) {
        // SAFETY: the mapping is owned by this value (see `from_raw`).
        let unmapped = unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
        debug_assert_eq!(unmapped, 0, "munmap failed");
    }
}

/// Puts host memory at guest physical addresses: the hypervisor's stage 2,
/// which the runtime provides.
pub trait IpaMapper: fmt::Debug + Send {
    /// Maps `host..host + len` at `ipa`, writable if `writable`.
    ///
    /// # Safety
    ///
    /// The host memory must stay mapped until [`IpaMapper::unmap`].
    unsafe fn map(
        &self,
        host: NonNull<u8>,
        ipa: u64,
        len: u64,
        writable: bool,
    ) -> Result<(), Errno>;

    /// Removes the mapping at `ipa..ipa + len`.
    fn unmap(&self, ipa: u64, len: u64);
}

/// A range of a file the guest can reach at guest physical addresses.
#[derive(Debug)]
pub struct Window {
    ipa: u64,
    /// The file offset at `ipa`.
    offset: u64,
    file: Arc<dyn SharedFile>,
    writable: bool,
    mapping: HostMapping,
}

impl PartialEq for Window {
    /// Windows are equal only to themselves.
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Window {}

impl Window {
    /// The file.
    pub fn file(&self) -> &Arc<dyn SharedFile> {
        &self.file
    }

    /// Whether it may be written: the file was open for writing.
    pub fn writable(&self) -> bool {
        self.writable
    }

    /// The guest physical address of the byte at `offset` in the file.
    pub fn ipa_of(&self, offset: u64) -> u64 {
        assert!(
            (self.offset..self.offset + self.len()).contains(&offset),
            "offset {offset:#x} outside the window"
        );
        self.ipa + (offset - self.offset)
    }

    /// Where the byte at guest physical address `ipa` is in host memory.
    pub fn host_at(&self, ipa: u64) -> NonNull<u8> {
        assert!(self.contains(ipa), "{ipa:#x} outside the window");
        let at = usize::try_from(ipa - self.ipa).expect("small");
        // SAFETY: `at` is inside the mapping.
        unsafe { self.mapping.base().add(at) }
    }

    /// Writes the file's pages in the window, as changed through it, to
    /// stable storage, as `msync(MS_SYNC)` does: the host pages back to
    /// the file, then the file to the disk. The whole window, as pages
    /// that are not dirty cost nothing to write back.
    pub fn sync(&self) -> Result<(), Errno> {
        // SAFETY: the mapping stays mapped while `self` lives; msync only
        // writes its pages back.
        let result = unsafe {
            libc::msync(
                self.mapping.base().as_ptr().cast(),
                self.mapping.len(),
                libc::MS_SYNC,
            )
        };
        if result != 0 {
            return Err(Errno::last_host());
        }
        self.file.sync()
    }

    /// Whether `ipa` lies in the window.
    pub fn contains(&self, ipa: u64) -> bool {
        (self.ipa..self.ipa + self.len()).contains(&ipa)
    }

    fn len(&self) -> u64 {
        self.mapping.len() as u64
    }
}

/// The windows of an address space: their guest physical addresses, and
/// the mapper that puts them there.
#[derive(Debug)]
pub struct Windows {
    mapper: Box<dyn IpaMapper>,
    /// Free guest physical ranges, by start, to their end.
    free: BTreeMap<u64, u64>,
}

impl Windows {
    /// Windows put in place by `mapper`.
    pub fn new(mapper: Box<dyn IpaMapper>) -> Self {
        Self {
            mapper,
            free: BTreeMap::from([(WINDOW_IPA_BASE, WINDOW_IPA_END)]),
        }
    }

    /// Opens a window on `len` bytes of `file` from `offset`, both host-page
    /// aligned.
    pub fn open(
        &mut self,
        file: Arc<dyn SharedFile>,
        offset: u64,
        len: u64,
        writable: bool,
    ) -> Result<Arc<Window>, Errno> {
        let mapping = file.map_host(offset, len, writable)?;
        let ipa = self.allocate(len).ok_or(Errno::ENOMEM)?;
        // SAFETY: the window owns the mapping, and closing it unmaps the
        // range first.
        if let Err(error) = unsafe { self.mapper.map(mapping.base(), ipa, len, writable) } {
            self.release(ipa, len);
            return Err(error);
        }
        Ok(Arc::new(Window {
            ipa,
            offset,
            file,
            writable,
            mapping,
        }))
    }

    /// Takes a window no translation refers to any more out of guest
    /// physical memory. Its host memory goes when the last reference does.
    pub fn close(&mut self, window: &Window) {
        self.mapper.unmap(window.ipa, window.len());
        self.release(window.ipa, window.len());
    }

    /// First fit.
    fn allocate(&mut self, len: u64) -> Option<u64> {
        let (&start, &end) = self.free.iter().find(|&(&s, &e)| e - s >= len)?;
        self.free.remove(&start);
        if start + len < end {
            self.free.insert(start + len, end);
        }
        Some(start)
    }

    fn release(&mut self, start: u64, len: u64) {
        let mut end = start + len;
        let mut start = start;
        if let Some(next_end) = self.free.remove(&end) {
            end = next_end;
        }
        if let Some((&prev, &prev_end)) = self.free.range(..start).next_back()
            && prev_end == start
        {
            start = prev;
        }
        self.free.insert(start, end);
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A mapper that refuses everything.
    #[derive(Debug)]
    pub(crate) struct Refuser;

    impl IpaMapper for Refuser {
        unsafe fn map(&self, _: NonNull<u8>, _: u64, _: u64, _: bool) -> Result<(), Errno> {
            Err(Errno::ENOMEM)
        }

        fn unmap(&self, _: u64, _: u64) {
            unreachable!("nothing was mapped");
        }
    }

    /// A mapper that records what is mapped, standing in for the
    /// hypervisor.
    #[derive(Debug, Default, Clone)]
    pub(crate) struct Recorder(pub(crate) Arc<Mutex<Vec<(u64, u64, bool)>>>);

    impl IpaMapper for Recorder {
        unsafe fn map(
            &self,
            _host: NonNull<u8>,
            ipa: u64,
            len: u64,
            writable: bool,
        ) -> Result<(), Errno> {
            self.0.lock().unwrap().push((ipa, len, writable));
            Ok(())
        }

        fn unmap(&self, ipa: u64, len: u64) {
            let mut mapped = self.0.lock().unwrap();
            let at = mapped
                .iter()
                .position(|&(i, l, _)| (i, l) == (ipa, len))
                .expect("unmapping what was mapped");
            mapped.remove(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Recorder, Refuser};
    use super::*;
    use crate::layout::HOST_PAGE_SIZE;

    #[test]
    fn a_refused_window_gives_its_addresses_back() {
        let mut windows = Windows::new(Box::new(Refuser));
        let file = Arc::new(crate::fs::OpenFile::memfd(b"m", 0o600, 0).unwrap());
        file.truncate(HOST_PAGE_SIZE).unwrap();
        let opened = windows.open(file, 0, HOST_PAGE_SIZE, true);
        assert_eq!(opened.unwrap_err(), Errno::ENOMEM);
        assert_eq!(
            windows.free,
            BTreeMap::from([(WINDOW_IPA_BASE, WINDOW_IPA_END)])
        );
    }

    #[test]
    fn window_addresses_are_reused_and_coalesce() {
        let recorder = Recorder::default();
        let mut windows = Windows::new(Box::new(recorder.clone()));
        let page = HOST_PAGE_SIZE;
        let a = windows.allocate(page).unwrap();
        let b = windows.allocate(2 * page).unwrap();
        let c = windows.allocate(page).unwrap();
        assert_eq!((a, b, c), (WINDOW_IPA_BASE, a + page, a + 3 * page));
        windows.release(a, page);
        windows.release(c, page);
        assert_eq!(windows.allocate(page), Some(a), "first fit");
        windows.release(a, page);
        windows.release(b, 2 * page);
        assert_eq!(
            windows.free,
            BTreeMap::from([(WINDOW_IPA_BASE, WINDOW_IPA_END)])
        );
        assert_eq!(windows.allocate(WINDOW_IPA_END), None, "too big");
    }
}
