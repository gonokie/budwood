//! Android's property service, as init runs it: programs set system
//! properties through the stream socket `/dev/socket/property_service`, and
//! read them, and wait for them to change, in the property area that every
//! process maps shared from `/dev/__properties__`.
//!
//! The area is one host file. The service changes it in place, in Bionic's
//! order, so that readers never see a change half made, and then wakes the
//! futexes readers wait on: the record's serial and the area's.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use lx::errno::Errno;
use lx::fs::{Answers, StreamConnection, StreamService, Ucred};
use lx::kernel::Kernel;

use crate::android::{
    AREA_SERIAL, AREA_SIZE, Change, DIRTY_BACKUP, HEADER_SIZE, PROPERTY_AREA_PATH, PropertyArea,
    RECORD_SERIAL, RECORD_VALUE, VALUE_MAX,
};
use crate::init::{STARTED, Services};

/// Where init serves requests to set properties.
pub const SOCKET_PATH: &[u8] = b"/dev/socket/property_service";

/// Bionic's request to set a property: a name and a value, each a 32-bit
/// length and its bytes, answered with a 32-bit result.
const PROP_MSG_SETPROP2: u32 = 0x0002_0001;

/// Results, from Bionic's `system_properties.h`.
const PROP_SUCCESS: u32 = 0;
const PROP_ERROR_READ_ONLY_PROPERTY: u32 = 0x0b;
const PROP_ERROR_INVALID_NAME: u32 = 0x10;
const PROP_ERROR_INVALID_VALUE: u32 = 0x14;
const PROP_ERROR_INVALID_CMD: u32 = 0x1b;
const PROP_ERROR_HANDLE_CONTROL_MESSAGE: u32 = 0x20;
const PROP_ERROR_SET_FAILED: u32 = 0x24;

/// The longest name or value a request may carry.
const STRING_MAX: usize = 4096;

/// The property service, with the area it changes.
#[derive(Debug, Clone)]
pub struct PropertyService(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    area: Mutex<Live>,
    /// The kernel whose processes map the area, to wake them.
    kernel: OnceLock<Weak<Kernel>>,
    /// The services control messages start and stop, if any.
    services: OnceLock<Arc<Services>>,
}

impl PropertyService {
    /// Serves `area`, which it puts in a new host file in `dir`.
    ///
    /// # Errors
    ///
    /// The host file cannot be made or mapped.
    pub fn new(area: PropertyArea, dir: &Path) -> io::Result<Self> {
        Ok(Self(Arc::new(Shared {
            area: Mutex::new(Live::new(area, dir)?),
            kernel: OnceLock::new(),
            services: OnceLock::new(),
        })))
    }

    /// The host file holding the area.
    pub fn host_path(&self) -> PathBuf {
        self.0.lock().path.clone()
    }

    /// Serves the area and the socket in `kernel`.
    ///
    /// # Errors
    ///
    /// The area's host file cannot be opened.
    pub fn attach(&self, kernel: &Arc<Kernel>) -> Result<(), Errno> {
        kernel.provide_live_file(PROPERTY_AREA_PATH, self.host_path())?;
        kernel.serve_streams(SOCKET_PATH, Arc::new(self.clone()));
        let _ = self.0.kernel.set(Arc::downgrade(kernel));
        Ok(())
    }

    /// Has control messages (`ctl.start`, `ctl.interface_start` and the
    /// rest) start and stop `services`, as init's do.
    pub fn control(&self, services: Arc<Services>) {
        let _ = self.0.services.set(services);
    }

    /// Sets a property as init does for a request, and returns the result
    /// to answer with.
    pub fn set(&self, name: &str, value: &str) -> u32 {
        self.0.set(name, value)
    }
}

impl StreamService for PropertyService {
    fn connect(&self, _client: Ucred, _answers: Answers) -> Box<dyn StreamConnection> {
        Box::new(Connection {
            service: Arc::clone(&self.0),
            pending: Vec::new(),
        })
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Live> {
        self.area.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, name: &str, value: &str) -> u32 {
        if !legal_name(name) {
            return PROP_ERROR_INVALID_NAME;
        }
        // Control messages ask init to start and stop services: they go to
        // the services, if there are any to ask, and set nothing.
        if let Some(action) = name.strip_prefix("ctl.") {
            let taken = self
                .services
                .get()
                .is_some_and(|services| services.control(action, value));
            return if taken {
                PROP_SUCCESS
            } else {
                PROP_ERROR_HANDLE_CONTROL_MESSAGE
            };
        }
        let read_only = name.starts_with("ro.");
        if !read_only && value.len() >= VALUE_MAX {
            return PROP_ERROR_INVALID_VALUE;
        }
        let mut live = self.lock();
        if read_only && live.area.find(name).is_some() {
            return PROP_ERROR_READ_ONLY_PROPERTY;
        }
        let Ok(change) = live.area.set(name, value) else {
            return PROP_ERROR_SET_FAILED;
        };
        let woken = live.publish(&change);
        drop(live);
        if let Some(kernel) = self.kernel.get().and_then(Weak::upgrade) {
            for offset in woken {
                kernel.wake_live_file(PROPERTY_AREA_PATH, offset);
            }
        }
        if let (STARTED, "1", Some(services)) = (name, value, self.services.get()) {
            services.started_up();
        }
        PROP_SUCCESS
    }
}

/// Whether init takes `name` as a property name: segments of letters,
/// digits and `_-@:`, joined by single dots.
fn legal_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-@:".contains(&b))
        })
}

/// One client's requests, gathered until each is whole.
#[derive(Debug)]
struct Connection {
    service: Arc<Shared>,
    pending: Vec<u8>,
}

impl StreamConnection for Connection {
    fn receive(&mut self, data: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(data);
        let mut replies = Vec::new();
        while let Some((request, used)) = parse(&self.pending) {
            self.pending.drain(..used);
            let result = match request {
                Request::Set(name, value) => {
                    match (String::from_utf8(name), String::from_utf8(value)) {
                        (Ok(name), Ok(value)) => self.service.set(&name, &value),
                        (Err(_), _) => PROP_ERROR_INVALID_NAME,
                        (_, Err(_)) => PROP_ERROR_INVALID_VALUE,
                    }
                }
                // Init answers, and drops the connection.
                Request::Unknown => {
                    self.pending.clear();
                    PROP_ERROR_INVALID_CMD
                }
            };
            replies.extend_from_slice(&result.to_le_bytes());
        }
        replies
    }
}

/// A whole request.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// `PROP_MSG_SETPROP2`, with its name and value.
    Set(Vec<u8>, Vec<u8>),
    /// Any other command, or strings too long.
    Unknown,
}

/// The request at the start of `bytes` and how many bytes it takes, if it
/// is all there.
fn parse(bytes: &[u8]) -> Option<(Request, usize)> {
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at..at + 4)?.try_into().expect("4 bytes"),
        ))
    };
    if word(0)? != PROP_MSG_SETPROP2 {
        return Some((Request::Unknown, 4));
    }
    let string = |at: usize| -> Option<Result<(Vec<u8>, usize), ()>> {
        let len = word(at)? as usize;
        if len > STRING_MAX {
            return Some(Err(()));
        }
        let start = at + 4;
        Some(Ok((bytes.get(start..start + len)?.to_vec(), start + len)))
    };
    let Ok((name, at)) = string(4)? else {
        return Some((Request::Unknown, bytes.len()));
    };
    let Ok((value, end)) = string(at)? else {
        return Some((Request::Unknown, bytes.len()));
    };
    Some((Request::Set(name, value), end))
}

/// The area as programs map it: a host file, mapped here too, that changes
/// reach in the order readers need.
#[derive(Debug)]
struct Live {
    area: PropertyArea,
    path: PathBuf,
    map: Mapping,
}

impl Live {
    fn new(area: PropertyArea, dir: &Path) -> io::Result<Self> {
        let path = dir.join(format!("properties-{}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        io::Write::write_all(&mut &file, &area.to_bytes())?;
        let map = Mapping::new(&file, AREA_SIZE)?;
        Ok(Self { area, path, map })
    }

    /// Writes `change`, which the area has made, to the mapping, and
    /// returns the offsets of the futexes to wake.
    fn publish(&self, change: &Change) -> Vec<u64> {
        let data = self.area.data();
        let mut woken = Vec::new();
        match change {
            Change::Added { tail, links } => {
                // The new nodes, whole, before anything links to them.
                self.map
                    .write(HEADER_SIZE + tail.start, &data[tail.clone()]);
                for &link in links {
                    self.map.store(HEADER_SIZE + link, word(data, link));
                }
                let used = u32::try_from(data.len()).expect("bounded by the area");
                self.map.store(0, used);
            }
            &Change::Updated { record, dirty } => {
                // Readers meanwhile see the dirty bit and read the backup.
                let backup = DIRTY_BACKUP;
                self.map
                    .write(HEADER_SIZE + backup, &data[backup..backup + VALUE_MAX]);
                let serial = HEADER_SIZE + record + RECORD_SERIAL;
                self.map.store(serial, dirty);
                let value = record + RECORD_VALUE;
                self.map
                    .write(HEADER_SIZE + value, &data[value..value + VALUE_MAX]);
                self.map.store(serial, word(data, record + RECORD_SERIAL));
                woken.push(serial as u64);
            }
        }
        self.map.store(AREA_SERIAL, self.area.serial());
        woken.push(AREA_SERIAL as u64);
        woken
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The little-endian word at `offset` of `data`.
fn word(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("4 bytes"))
}

/// A shared, writable host mapping of a file.
#[derive(Debug)]
struct Mapping {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: the mapping is plain memory, written through `&self` only with
// the area's lock held, and with atomic stores where readers synchronize.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Mapping {
    fn new(file: &File, len: usize) -> io::Result<Self> {
        // SAFETY: a new shared mapping of an open file, anywhere.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = NonNull::new(base.cast()).expect("mmap never returns null here");
        Ok(Self { base, len })
    }

    /// Copies `bytes` to `offset`.
    fn write(&self, offset: usize, bytes: &[u8]) {
        assert!(offset + bytes.len() <= self.len, "within the mapping");
        // SAFETY: in bounds, as checked; the guest only reads it.
        let to = self.base.as_ptr().wrapping_add(offset);
        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len()) };
    }

    /// Stores the word `value` at `offset`, after every write before it.
    fn store(&self, offset: usize, value: u32) {
        assert!(
            offset + 4 <= self.len && offset.is_multiple_of(4),
            "an aligned word"
        );
        // SAFETY: in bounds and aligned, as checked (the mapping is
        // page-aligned), and only ever accessed atomically or by readers.
        let at = self.base.as_ptr().wrapping_add(offset).cast();
        // SAFETY: as above.
        let word = unsafe { AtomicU32::from_ptr(at) };
        word.store(value, Ordering::Release);
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, used by nothing else now.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::testing::lookup;

    /// A `PROP_MSG_SETPROP2` request.
    fn request(name: &str, value: &str) -> Vec<u8> {
        let mut out = PROP_MSG_SETPROP2.to_le_bytes().to_vec();
        for s in [name, value] {
            out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    fn service(properties: &[(&str, &str)]) -> (PropertyService, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "budwood-properties-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let area = PropertyArea::from_properties(properties.iter().copied()).unwrap();
        (PropertyService::new(area, &dir).unwrap(), dir)
    }

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// The area's host file, as programs read it.
    fn file(service: &PropertyService) -> Vec<u8> {
        std::fs::read(service.host_path()).unwrap()
    }

    #[test]
    fn requests_are_parsed_once_whole() {
        let whole = request("sys.a", "on");
        for cut in 0..whole.len() {
            assert_eq!(parse(&whole[..cut]), None, "{cut} bytes");
        }
        let set = Request::Set(b"sys.a".to_vec(), b"on".to_vec());
        assert_eq!(parse(&whole), Some((set, whole.len())));
        let mut two = whole.clone();
        two.extend_from_slice(&request("b", ""));
        let (_, used) = parse(&two).unwrap();
        assert_eq!(
            parse(&two[used..]),
            Some((Request::Set(b"b".to_vec(), Vec::new()), 13))
        );
        // Another command, or a string too long, is not.
        assert_eq!(parse(&1u32.to_le_bytes()), Some((Request::Unknown, 4)));
        let mut long = PROP_MSG_SETPROP2.to_le_bytes().to_vec();
        long.extend_from_slice(&u32::try_from(STRING_MAX + 1).unwrap().to_le_bytes());
        assert_eq!(parse(&long), Some((Request::Unknown, 8)));
        let mut long_value = PROP_MSG_SETPROP2.to_le_bytes().to_vec();
        long_value.extend_from_slice(&1u32.to_le_bytes());
        long_value.push(b'a');
        long_value.extend_from_slice(&u32::try_from(STRING_MAX + 1).unwrap().to_le_bytes());
        assert_eq!(parse(&long_value), Some((Request::Unknown, 13)));
        let mut longest = PROP_MSG_SETPROP2.to_le_bytes().to_vec();
        longest.extend_from_slice(&u32::try_from(STRING_MAX).unwrap().to_le_bytes());
        assert_eq!(parse(&longest), None, "the longest name, still to come");
    }

    #[test]
    fn names_are_dotted_segments() {
        for name in ["a", "sys.boot_completed", "vendor.x-y@1:2", "A.b9"] {
            assert!(legal_name(name), "{name}");
        }
        for name in ["", ".a", "a.", "a..b", "a b", "a/b", "a=b", "é"] {
            assert!(!legal_name(name), "{name}");
        }
    }

    #[test]
    fn setting_follows_inits_rules() {
        let (service, dir) = service(&[("ro.build.type", "user")]);
        assert_eq!(service.set("sys.x", "1"), PROP_SUCCESS);
        assert_eq!(service.set("sys.x", "2"), PROP_SUCCESS, "set again");
        assert_eq!(service.set("bad..name", "1"), PROP_ERROR_INVALID_NAME);
        assert_eq!(
            service.set("ctl.start", "adbd"),
            PROP_ERROR_HANDLE_CONTROL_MESSAGE
        );
        // With services to ask, those they have take control messages.
        let services = Arc::new(Services::new(&[
            "service adbd /system/bin/adbd\n    interface aidl adb\n".into(),
            crate::init::DEVICE_RC.into(),
        ]));
        service.control(Arc::clone(&services));
        assert_eq!(service.set("ctl.start", "adbd"), PROP_SUCCESS);
        assert_eq!(service.set("ctl.interface_stop", "aidl/adb"), PROP_SUCCESS);
        assert_eq!(
            service.set("ctl.start", "nothing"),
            PROP_ERROR_HANDLE_CONTROL_MESSAGE
        );
        let wait = std::time::Duration::from_millis(1);
        assert_eq!(services.next(wait), Some(crate::init::Request::Start(0)));
        assert_eq!(services.next(wait), Some(crate::init::Request::Stop(0)));
        assert_eq!(services.next(wait), None);
        // Once Android has started, so does what waits for that.
        for value in ["0", "1"] {
            assert_eq!(service.set("sys.boot_completed", value), PROP_SUCCESS);
        }
        for index in 1..=3 {
            let start = Some(crate::init::Request::Start(index));
            assert_eq!(services.next(wait), start);
        }
        assert_eq!(services.next(wait), None);
        assert!(
            !file(&service).windows(5).any(|w| w == b"adbd\0"),
            "nothing set"
        );
        let long = "v".repeat(VALUE_MAX);
        assert_eq!(service.set("sys.long", &long), PROP_ERROR_INVALID_VALUE);
        let short = "v".repeat(VALUE_MAX - 1);
        assert_eq!(service.set("sys.long", &short), PROP_SUCCESS);
        // Read-only properties are set once, at any length.
        assert_eq!(
            service.set("ro.build.type", "eng"),
            PROP_ERROR_READ_ONLY_PROPERTY
        );
        assert_eq!(service.set("ro.new", &long), PROP_SUCCESS);
        assert_eq!(
            service.set("ro.new", "again"),
            PROP_ERROR_READ_ONLY_PROPERTY
        );
        let area = file(&service);
        assert_eq!(lookup(&area, "sys.x").as_deref(), Some("2"));
        assert_eq!(lookup(&area, "sys.long"), Some(short));
        assert_eq!(lookup(&area, "ro.build.type").as_deref(), Some("user"));
        assert_eq!(lookup(&area, "ro.new"), Some(long));
        assert_eq!(lookup(&area, "bad..name"), None);
        drop(service);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the file goes");
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_full_area_refuses() {
        let (service, dir) = service(&[]);
        let value = "v".repeat(VALUE_MAX - 1);
        let mut n = 0;
        while service.set(&format!("p.n{n}"), &value) == PROP_SUCCESS {
            n += 1;
        }
        assert_eq!(
            service.set(&format!("p.n{n}"), &value),
            PROP_ERROR_SET_FAILED
        );
        assert!(n > 500, "{n} fit");
        drop(service);
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn the_file_matches_the_area_after_each_change() {
        let (service, dir) = service(&[("ro.a", "1")]);
        let words = |area: &[u8]| {
            let at = |o: usize| u32::from_le_bytes(area[o..o + 4].try_into().unwrap());
            (at(0), at(AREA_SERIAL))
        };
        for (name, value) in [
            ("sys.b", "x"),
            ("sys.b", "longer"),
            ("sys", "top"),
            ("sys.b", ""),
        ] {
            assert_eq!(service.set(name, value), PROP_SUCCESS);
            let live = service.0.lock();
            let expected = live.area.to_bytes();
            drop(live);
            assert_eq!(file(&service), expected, "after {name}={value}");
        }
        let area = file(&service);
        let (used, serial) = words(&area);
        assert_eq!(serial, 4);
        assert_eq!(used as usize, service.0.lock().area.data().len());
        drop(service);
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn connections_answer_each_whole_request() {
        let (service, dir) = service(&[]);
        let mut connection = service.connect(Ucred::default(), Answers::default());
        let whole = request("sys.c", "yes");
        assert_eq!(connection.receive(&whole[..5]), Vec::<u8>::new());
        let mut rest = whole[5..].to_vec();
        rest.extend_from_slice(&request("ctl.stop", "x"));
        let mut expected = PROP_SUCCESS.to_le_bytes().to_vec();
        expected.extend_from_slice(&PROP_ERROR_HANDLE_CONTROL_MESSAGE.to_le_bytes());
        assert_eq!(connection.receive(&rest), expected);
        assert_eq!(lookup(&file(&service), "sys.c").as_deref(), Some("yes"));
        // Strings that are not UTF-8.
        let mut bad = request("sys.d", "v");
        bad[8] = 0xff;
        assert_eq!(
            connection.receive(&bad),
            PROP_ERROR_INVALID_NAME.to_le_bytes()
        );
        let mut bad = request("sys.d", "v");
        let last = bad.len() - 1;
        bad[last] = 0xff;
        assert_eq!(
            connection.receive(&bad),
            PROP_ERROR_INVALID_VALUE.to_le_bytes()
        );
        // An unknown command drops what follows it.
        let mut unknown = 7u32.to_le_bytes().to_vec();
        unknown.extend_from_slice(&request("sys.e", "1"));
        assert_eq!(
            connection.receive(&unknown),
            PROP_ERROR_INVALID_CMD.to_le_bytes()
        );
        assert_eq!(lookup(&file(&service), "sys.e"), None);
        drop(connection);
        drop(service);
        std::fs::remove_dir(dir).unwrap();
    }
}
