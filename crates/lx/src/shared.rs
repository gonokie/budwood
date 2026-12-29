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
//! Every address space of a VM opens its windows in the VM's one
//! [`WindowSpace`], so that no two overlap. A window lives as long as any
//! address space uses it: as long as a VMA does, and then until the guest
//! has flushed the translations to it, like a freed frame. A forked child
//! shares its parent's windows.
//!
//! Private mappings of a file read its pages through a window too, one for
//! all programs, and have a copy of those they write
//! ([`WindowSpace::of_file`]). So programs that use the same library have it
//! in memory once, in the Mac's cache of files, which gives up what it can
//! read again when the Mac needs memory.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::errno::Errno;
use crate::layout::{
    HOST_PAGE_SIZE, KERNEL_BASE, RAM_IPA_BASE, WINDOW_IPA_BASE, WINDOW_IPA_END, align_down,
    align_up,
};

/// Tracks a live writable shared VMA backed by a file (such as a memfd),
/// decrementing the file's shared counter when the VMA is unmapped or dropped.
#[derive(Debug)]
pub struct WriteMapGuard(Arc<AtomicUsize>);

impl WriteMapGuard {
    /// Records one live writable mapping in `counter`.
    pub fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Clone for WriteMapGuard {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.0))
    }
}

impl Drop for WriteMapGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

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

    /// Makes `len` bytes at `offset` zeros, as punching a hole leaves them.
    /// What of them is past the file's end stays so.
    fn punch(&self, offset: u64, len: u64) -> Result<(), Errno>;

    /// Whether it is memory with no file of its own, as a memfd is.
    fn is_memory(&self) -> bool;

    /// Whether it is a file of a file system, which may be mapped for reading
    /// by any who have it open.
    fn is_stored(&self) -> bool {
        false
    }

    /// Records a live writable shared VMA on this file, if the file tracks
    /// them across processes (as a memfd does for `F_SEAL_WRITE`).
    fn track_writable_map(&self) -> Option<WriteMapGuard> {
        None
    }
}

/// Host memory from `mmap`, unmapped when dropped.
#[derive(Debug)]
pub struct HostMapping {
    base: NonNull<u8>,
    len: usize,
    /// Whether it shows what the file held when it was made, not what it
    /// does now.
    snapshot: bool,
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
        Self {
            base,
            len,
            snapshot: false,
        }
    }

    /// The same, of what the file held when it was made.
    pub fn as_snapshot(mut self) -> Self {
        self.snapshot = true;
        self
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

/// A range of a file the guest can reach at guest physical addresses. It
/// leaves them when its last reference goes.
#[derive(Debug)]
pub struct Window {
    ipa: u64,
    /// The file offset at `ipa`.
    offset: u64,
    file: Arc<dyn SharedFile>,
    writable: bool,
    /// Dropped after the window leaves guest physical memory.
    mapping: HostMapping,
    space: Arc<WindowSpace>,
}

impl Drop for Window {
    fn drop(&mut self) {
        self.space.close(self.ipa, self.len());
    }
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
        assert!(self.covers(offset), "offset {offset:#x} outside the window");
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

    /// Whether it has the page at `offset` in the file.
    pub fn covers(&self, offset: u64) -> bool {
        (self.offset..self.offset + self.len()).contains(&offset)
    }
}

/// The guest physical range windows go in, shared by every address space of
/// one VM, and the mapper that puts them there.
#[derive(Debug)]
pub struct WindowSpace {
    state: Mutex<SpaceState>,
    /// The windows on whole files that private mappings read, by the
    /// file's [identity](SharedFile::identity). An open one keeps its file,
    /// so no other file gets that.
    files: Mutex<HashMap<(u64, u64), Weak<Window>>>,
}

/// The largest file to have a window on all of it: of a larger one, each
/// mapping has a window on its part, to not run out of addresses.
const MAX_WHOLE: u64 = 512 << 20;

#[derive(Debug)]
struct SpaceState {
    /// `None` once shut down.
    mapper: Option<Box<dyn IpaMapper>>,
    /// Free guest physical ranges, by start, to their end.
    free: BTreeMap<u64, u64>,
    /// Open windows, by start, to their length.
    open: BTreeMap<u64, u64>,
}

impl WindowSpace {
    /// A window space whose windows `mapper` puts in place.
    pub fn new(mapper: Box<dyn IpaMapper>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SpaceState {
                mapper: Some(mapper),
                free: BTreeMap::from([(WINDOW_IPA_BASE, WINDOW_IPA_END)]),
                open: BTreeMap::new(),
            }),
            files: Mutex::default(),
        })
    }

    /// A read-only window on `file` for a private mapping of `len` bytes from
    /// `offset`: that of the last who asked, if it has as much of the file.
    /// `None` if the file cannot be read so, when the pages must be copied.
    pub fn of_file(
        self: &Arc<Self>,
        file: &Arc<impl SharedFile + 'static>,
        offset: u64,
        len: u64,
    ) -> Option<Arc<Window>> {
        if !file.is_stored() {
            return None;
        }
        let size = file.size().ok()?;
        let end = align_up(size.min(offset.checked_add(len)?), HOST_PAGE_SIZE)?;
        let first = align_down(offset, HOST_PAGE_SIZE);
        if first >= end {
            return None;
        }
        let open = |first, end| {
            let mapping = file.map_host(first, end - first, false).ok()?;
            if mapping.snapshot {
                return None;
            }
            let file: Arc<dyn SharedFile> = file.clone();
            self.place(mapping, file, first, false).ok()
        };
        if size > MAX_WHOLE {
            return open(first, end);
        }
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let identity = file.identity();
        let known = files.get(&identity).and_then(Weak::upgrade);
        if let Some(window) = known.filter(|window| window.len() >= end) {
            return Some(window);
        }
        let window = open(0, align_up(size, HOST_PAGE_SIZE)?)?;
        if files.len() == files.capacity() {
            files.retain(|_, window| window.strong_count() > 0);
        }
        files.insert(identity, Arc::downgrade(&window));
        Some(window)
    }

    /// Has windows go above guest RAM of `ram_size` bytes too, up to the
    /// runtime's own region, once there is no room below. Every process of a
    /// VM has its windows here: Android's take more than there is below.
    pub fn use_above_ram(&self, ram_size: u64) {
        let start = align_up(RAM_IPA_BASE + ram_size, HOST_PAGE_SIZE);
        if let Some(start) = start.filter(|&start| start < KERNEL_BASE) {
            self.state().free.insert(start, KERNEL_BASE);
        }
    }

    fn state(&self) -> MutexGuard<'_, SpaceState> {
        // Each operation leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a window on `len` bytes of `file` from `offset`, both host-page
    /// aligned.
    pub fn open(
        self: &Arc<Self>,
        file: Arc<dyn SharedFile>,
        offset: u64,
        len: u64,
        writable: bool,
    ) -> Result<Arc<Window>, Errno> {
        let mapping = file.map_host(offset, len, writable)?;
        self.place(mapping, file, offset, writable)
    }

    /// Makes `mapping`, of `file` from `offset`, a window.
    fn place(
        self: &Arc<Self>,
        mapping: HostMapping,
        file: Arc<dyn SharedFile>,
        offset: u64,
        writable: bool,
    ) -> Result<Arc<Window>, Errno> {
        let len = mapping.len() as u64;
        let mut state = self.state();
        if state.mapper.is_none() {
            return Err(Errno::ENODEV);
        }
        let ipa = state.allocate(len).ok_or(Errno::ENOMEM)?;
        let mapper = state.mapper.as_ref().expect("checked above");
        // SAFETY: the window owns the mapping, and closing it unmaps the
        // range first.
        if let Err(error) = unsafe { mapper.map(mapping.base(), ipa, len, writable) } {
            state.release(ipa, len);
            return Err(error);
        }
        state.open.insert(ipa, len);
        Ok(Arc::new(Window {
            ipa,
            offset,
            file,
            writable,
            mapping,
            space: Arc::clone(self),
        }))
    }

    /// Whether `ipa` is in an open window.
    pub fn has_open(&self, ipa: u64) -> bool {
        let state = self.state();
        let below = state.open.range(..=ipa).next_back();
        below.is_some_and(|(start, len)| ipa - start < *len)
    }

    /// Takes the window at `ipa` out of guest physical memory, unless the
    /// space has shut down.
    fn close(&self, ipa: u64, len: u64) {
        let mut state = self.state();
        if state.open.remove(&ipa).is_some() {
            if let Some(mapper) = &state.mapper {
                mapper.unmap(ipa, len);
            }
            state.release(ipa, len);
        }
    }

    /// Takes every open window out of guest physical memory and drops the
    /// mapper, for when the VM is about to go. Windows still referenced
    /// stay, but the guest can no longer reach them, and closing them later
    /// does nothing.
    pub fn shut_down(&self) {
        let mut state = self.state();
        if let Some(mapper) = state.mapper.take() {
            for (ipa, len) in core::mem::take(&mut state.open) {
                mapper.unmap(ipa, len);
            }
        }
    }
}

impl SpaceState {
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
    use crate::layout::RAM_MAX_SIZE;

    fn memfd() -> Arc<dyn SharedFile> {
        let file = Arc::new(crate::fs::OpenFile::memfd(b"m", 0o600, 0).unwrap());
        file.truncate(4 * HOST_PAGE_SIZE).unwrap();
        file
    }

    fn whole() -> BTreeMap<u64, u64> {
        BTreeMap::from([(WINDOW_IPA_BASE, WINDOW_IPA_END)])
    }

    #[test]
    fn a_refused_window_gives_its_addresses_back() {
        let space = WindowSpace::new(Box::new(Refuser));
        let opened = space.open(memfd(), 0, HOST_PAGE_SIZE, true);
        assert_eq!(opened.unwrap_err(), Errno::ENOMEM);
        assert_eq!(space.state().free, whole());
    }

    #[test]
    fn a_window_closes_when_its_last_reference_goes() {
        let recorder = Recorder::default();
        let space = WindowSpace::new(Box::new(recorder.clone()));
        let window = space.open(memfd(), 0, HOST_PAGE_SIZE, true).unwrap();
        let other = space.open(memfd(), 0, 2 * HOST_PAGE_SIZE, false).unwrap();
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [
                (WINDOW_IPA_BASE, HOST_PAGE_SIZE, true),
                (WINDOW_IPA_BASE + HOST_PAGE_SIZE, 2 * HOST_PAGE_SIZE, false)
            ],
            "windows never overlap"
        );
        let end = WINDOW_IPA_BASE + 3 * HOST_PAGE_SIZE;
        for ipa in [WINDOW_IPA_BASE, WINDOW_IPA_BASE + HOST_PAGE_SIZE, end - 1] {
            assert!(space.has_open(ipa), "{ipa:#x}");
        }
        assert!(!space.has_open(WINDOW_IPA_BASE - 1) && !space.has_open(end));
        let shared = Arc::clone(&window);
        drop(window);
        assert_eq!(recorder.0.lock().unwrap().len(), 2, "still in use");
        drop(shared);
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [(WINDOW_IPA_BASE + HOST_PAGE_SIZE, 2 * HOST_PAGE_SIZE, false)]
        );
        drop(other);
        assert!(recorder.0.lock().unwrap().is_empty());
        assert_eq!(space.state().free, whole());
    }

    #[test]
    fn who_maps_the_same_file_has_the_same_window() {
        use crate::fs::OpenFile;
        const KIB: u64 = 1024;
        let dir = crate::fs::testing::TempDir::new();
        let open = |name: &str, len: u64| {
            let path = dir.path().join(name);
            let options = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path);
            options.unwrap().set_len(len).unwrap();
            Arc::new(OpenFile::from_host_path(name.as_bytes(), &path).unwrap())
        };
        let recorder = Recorder::default();
        let space = WindowSpace::new(Box::new(recorder.clone()));
        let of = |file: &Arc<OpenFile>, offset, len| space.of_file(file, offset, len);

        let window = of(&open("a", 40 * KIB), 0, 4 * KIB).unwrap();
        assert!(!window.writable());
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [(WINDOW_IPA_BASE, 48 * KIB, false)],
            "all of it"
        );
        assert!(window.covers(0) && window.covers(48 * KIB - 1) && !window.covers(48 * KIB));
        let again = of(&open("a", 40 * KIB), 36 * KIB, 64 * KIB);
        assert_eq!(again.as_ref(), Some(&window));
        assert_ne!(of(&open("b", 40 * KIB), 0, 4 * KIB).unwrap(), window);
        // It has to have what is asked for of a file that grew.
        let grown = open("a", 60 * KIB);
        assert_eq!(of(&grown, 0, 48 * KIB).as_ref(), Some(&window));
        let larger = of(&grown, 0, 49 * KIB).unwrap();
        assert_ne!(larger, window);
        assert_eq!(of(&grown, 0, KIB), Some(larger));
        // Nothing is kept for a file that none has mapped.
        drop((window, again));
        assert_eq!(*recorder.0.lock().unwrap(), []);
        for n in 0..100 {
            of(&open(&n.to_string(), KIB), 0, KIB).unwrap();
        }
        assert!(space.files.lock().unwrap().len() < 50);

        // Past its end, there is nothing.
        assert_eq!(of(&grown, 64 * KIB, 4 * KIB), None);
        assert_eq!(of(&open("empty", 0), 0, 4 * KIB), None);
        assert_eq!(of(&grown, 4 * KIB, u64::MAX), None);
        // A large one is mapped in parts.
        let large = open("large", MAX_WHOLE + 1);
        let part = of(&large, 20 * KIB, 20 * KIB).unwrap();
        assert_eq!(part.offset, 16 * KIB);
        assert_eq!(part.len(), 32 * KIB);
        let most = of(&open("most", MAX_WHOLE), 0, 1).unwrap();
        assert_eq!(most.len(), MAX_WHOLE);
        // One that is only memory is not a file.
        let memory = Arc::new(OpenFile::memfd(b"m", 0o600, 0).unwrap());
        memory.truncate(4 * KIB).unwrap();
        assert_eq!(of(&memory, 0, 4 * KIB), None);
    }

    #[test]
    fn a_file_that_only_a_snapshot_shows_gets_no_window() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::fs::testing::TempDir::new();
        let path = dir.path().join("f");
        std::fs::write(&path, [1; 100]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let file = Arc::new(crate::fs::OpenFile::from_host_path(b"/f", &path).unwrap());
        let space = WindowSpace::new(Box::new(Recorder::default()));
        // Root may write it anyway.
        let writable = std::fs::OpenOptions::new().write(true).open(&path).is_ok();
        assert_eq!(space.of_file(&file, 0, 100).is_some(), writable);
    }

    #[test]
    fn shutting_down_takes_every_window_out() {
        let recorder = Recorder::default();
        let space = WindowSpace::new(Box::new(recorder.clone()));
        let window = space.open(memfd(), 0, HOST_PAGE_SIZE, true).unwrap();
        space.shut_down();
        assert!(recorder.0.lock().unwrap().is_empty());
        // Nothing more to unmap: the recorder would panic if asked to.
        drop(window);
        assert_eq!(
            space.open(memfd(), 0, HOST_PAGE_SIZE, true).unwrap_err(),
            Errno::ENODEV
        );
    }

    #[test]
    fn windows_go_above_ram_once_it_is_full_below() {
        let space = WindowSpace::new(Box::new(Recorder::default()));
        let below = WINDOW_IPA_END - WINDOW_IPA_BASE;
        space.use_above_ram(RAM_MAX_SIZE - 1);
        let above = RAM_IPA_BASE + RAM_MAX_SIZE;
        let mut windows = space.state();
        assert_eq!(
            windows.allocate(below),
            Some(WINDOW_IPA_BASE),
            "below first"
        );
        assert_eq!(windows.allocate(HOST_PAGE_SIZE), Some(above));
        let rest = KERNEL_BASE - above - HOST_PAGE_SIZE;
        assert_eq!(windows.allocate(rest + 1), None, "not over the runtime's");
        assert_eq!(windows.allocate(rest), Some(above + HOST_PAGE_SIZE));
        // Given back, it does not join what is on RAM's other side.
        windows.release(above, KERNEL_BASE - above);
        windows.release(WINDOW_IPA_BASE, below);
        assert_eq!(windows.free.len(), 2);
        drop(windows);
        // RAM up to the runtime's region leaves nothing above.
        let space = WindowSpace::new(Box::new(Recorder::default()));
        space.use_above_ram(KERNEL_BASE - RAM_IPA_BASE);
        assert_eq!(space.state().free, whole());
    }

    #[test]
    fn window_addresses_are_reused_and_coalesce() {
        let space = WindowSpace::new(Box::new(Recorder::default()));
        let mut windows = space.state();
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
        assert_eq!(windows.free, whole());
        assert_eq!(windows.allocate(WINDOW_IPA_END), None, "too big");
    }
}
