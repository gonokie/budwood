//! Parcels as libbinder lays them out, for the calls the runtime makes and
//! answers itself: 32-bit words, little-endian, strings as UTF-16.

use std::sync::Arc;

use super::host::{HostService, Objects};
use super::objects::{BINDER_TYPE_BINDER, BINDER_TYPE_FD, BINDER_TYPE_HANDLE};
use crate::fs::Description;

/// `STRICT_MODE_PENALTY_GATHER`, which every interface token carries.
const STRICT_MODE_PENALTY_GATHER: i32 = i32::MIN;
/// `IPCThreadState::kUnsetWorkSource`.
const UNSET_WORK_SOURCE: i32 = -1;
/// The interface token header of system code, `'SYST'`, which system
/// processes' libbinder expects.
pub const SYSTEM_HEADER: i32 = 0x5359_5354;
/// `Stability::Level::SYSTEM`: a binder system processes may call.
pub const STABILITY_SYSTEM: i32 = 0b00_1100;
/// `EX_UNSUPPORTED_OPERATION`: the exception a call a service does not
/// offer gives.
pub const EX_UNSUPPORTED_OPERATION: i32 = -7;
/// `EX_SECURITY`: the caller may not do that.
pub const EX_SECURITY: i32 = -1;
/// `EX_ILLEGAL_ARGUMENT`: what the call was given makes no sense.
pub const EX_ILLEGAL_ARGUMENT: i32 = -3;
/// `EX_SERVICE_SPECIFIC`: an error of the interface's own.
pub const EX_SERVICE_SPECIFIC: i32 = -8;

/// A parcel being written.
#[derive(Debug, Default, Clone)]
pub struct Parcel {
    data: Vec<u8>,
    /// The offsets of the Binder objects in it.
    objects: Vec<u64>,
    /// The runtime's services in it, by the offset of their objects, whose
    /// nodes are filled in as it is sent.
    services: Vec<(u64, Arc<dyn HostService>)>,
    /// The files in it, by the number its objects give them.
    files: Vec<Arc<Description>>,
    /// The runtime's handles a reply asks it to keep.
    kept: Vec<u32>,
    /// The one-way calls a reply asks the runtime to send after it: to
    /// which handle, with which code and parcel.
    calls: Vec<(u32, u32, Parcel)>,
    /// What the runtime is to ask before this call is answered.
    first: Option<Box<First>>,
}

/// A call to make before another is answered: to which handle, with which code
/// and parcel, and what makes the answer of the reply.
#[derive(Clone)]
pub(super) struct First {
    pub(super) handle: u32,
    pub(super) code: u32,
    pub(super) parcel: Parcel,
    pub(super) then: Then,
}

impl std::fmt::Debug for First {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("First")
            .field("handle", &self.handle)
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

/// What makes a service's answer of the reply to what it asked first, or of
/// none if that failed. It runs as [`HostService::call`] does.
///
/// [`HostService::call`]: super::host::HostService::call
pub type Then = Arc<dyn Fn(Option<(&[u8], &Objects)>) -> Result<Parcel, i32> + Send + Sync>;

impl Parcel {
    /// An empty parcel.
    pub fn new() -> Self {
        Self::default()
    }

    /// Its data and the offsets of its objects.
    pub fn into_parts(self) -> (Vec<u8>, Vec<u64>) {
        (self.data, self.objects)
    }

    /// The runtime's services in it, by the offset of their objects.
    pub(super) fn take_services(&mut self) -> Vec<(u64, Arc<dyn HostService>)> {
        std::mem::take(&mut self.services)
    }

    /// The files in it, by the number its objects give them.
    pub(super) fn take_files(&mut self) -> Vec<Arc<Description>> {
        std::mem::take(&mut self.files)
    }

    /// The files in it, by the number its objects give them.
    pub fn files(&self) -> &[Arc<Description>] {
        &self.files
    }

    /// Asks the runtime, as this reply goes, to keep its handle `handle`
    /// (one a call sent it) for as long as it lives, to call later.
    pub fn keep(&mut self, handle: u32) -> &mut Self {
        self.kept.push(handle);
        self
    }

    /// Asks the runtime to send, once this reply has gone, the one-way
    /// call `code` with `data` to its handle `handle`: as a service calls
    /// back the callbacks it is given.
    pub fn then_call(&mut self, handle: u32, code: u32, data: Self) -> &mut Self {
        self.calls.push((handle, code, data));
        self
    }

    /// Has the runtime make call `code` with `parcel` to its handle `handle`,
    /// one the call sent it, and answer with what `then` makes of the reply: in
    /// place of this answer, which is dropped. The caller waits.
    pub fn ask_first(handle: u32, code: u32, parcel: Self, then: Then) -> Self {
        let first = First {
            handle,
            code,
            parcel,
            then,
        };
        Self {
            first: Some(Box::new(first)),
            ..Self::default()
        }
    }

    /// What is to be asked before this is answered.
    pub(super) fn take_first(&mut self) -> Option<Box<First>> {
        self.first.take()
    }

    /// The handles a reply asks the runtime to keep.
    pub fn kept(&self) -> &[u32] {
        &self.kept
    }

    /// The one-way calls a reply asks the runtime to send after it: to
    /// which handle, with which code and parcel.
    pub fn calls(&self) -> &[(u32, u32, Self)] {
        &self.calls
    }

    /// The handles a reply asks the runtime to keep.
    pub(super) fn take_kept(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.kept)
    }

    /// The one-way calls a reply asks the runtime to send after it.
    pub(super) fn take_calls(&mut self) -> Vec<(u32, u32, Self)> {
        std::mem::take(&mut self.calls)
    }

    /// Its data so far.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Its data.
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    /// A 32-bit integer (`writeInt32`), as booleans, bytes and enums are
    /// written too.
    pub fn i32(&mut self, value: i32) -> &mut Self {
        self.data.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// A 64-bit integer (`writeInt64`).
    pub fn i64(&mut self, value: i64) -> &mut Self {
        self.data.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// A 32-bit float (`writeFloat`).
    pub fn f32(&mut self, value: f32) -> &mut Self {
        self.data.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// A boolean, as a 32-bit integer.
    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.i32(i32::from(value))
    }

    /// A string (`writeString16`): its length in UTF-16 units, then the
    /// units and a NUL, padded to a word; `None` is length -1.
    pub fn string(&mut self, value: Option<&str>) -> &mut Self {
        let Some(value) = value else {
            return self.i32(-1);
        };
        let units: Vec<u16> = value.encode_utf16().collect();
        self.i32(i32::try_from(units.len()).expect("a short string"));
        for unit in units.iter().chain(&[0]) {
            self.data.extend_from_slice(&unit.to_le_bytes());
        }
        self.data.resize(self.data.len().next_multiple_of(4), 0);
        self
    }

    /// A string as UTF-8 (`writeString8`): its length in bytes, then those and
    /// a NUL, padded to a word; `None` is length -1.
    pub fn string8(&mut self, value: Option<&str>) -> &mut Self {
        let Some(value) = value else {
            return self.i32(-1);
        };
        self.i32(i32::try_from(value.len()).expect("a short string"));
        self.data.extend_from_slice(value.as_bytes());
        self.data.push(0);
        self.data.resize(self.data.len().next_multiple_of(4), 0);
        self
    }

    /// The token that starts a call to `interface` (`writeInterfaceToken`).
    pub fn interface_token(&mut self, interface: &str) -> &mut Self {
        self.i32(STRICT_MODE_PENALTY_GATHER)
            .i32(UNSET_WORK_SOURCE)
            .i32(SYSTEM_HEADER)
            .string(Some(interface))
    }

    /// A strong reference to the sender's own node at `ptr` with `cookie`
    /// (`writeStrongBinder`), callable by system processes.
    pub fn binder(&mut self, ptr: u64, cookie: u64) -> &mut Self {
        self.objects.push(self.data.len() as u64);
        self.data
            .extend_from_slice(&u64::from(BINDER_TYPE_BINDER).to_le_bytes());
        self.data.extend_from_slice(&ptr.to_le_bytes());
        self.data.extend_from_slice(&cookie.to_le_bytes());
        self.i32(STABILITY_SYSTEM)
    }

    /// A strong reference to the binder the sender has handle `handle` to.
    pub fn handle(&mut self, handle: u32) -> &mut Self {
        self.objects.push(self.data.len() as u64);
        for word in [BINDER_TYPE_HANDLE.into(), u64::from(handle), 0] {
            self.i64(u64::cast_signed(word));
        }
        self.i32(STABILITY_SYSTEM)
    }

    /// No binder, where there may be one.
    pub fn null_binder(&mut self) -> &mut Self {
        for word in [BINDER_TYPE_BINDER.into(), 0, 0] {
            self.i64(u64::cast_signed(word));
        }
        self.i32(0)
    }

    /// A parcelable, as AIDL writes one: its size in bytes, counting the
    /// size itself, then what `fields` writes.
    pub fn parcelable(&mut self, fields: impl FnOnce(&mut Self)) -> &mut Self {
        let start = self.data.len();
        self.i32(0);
        fields(self);
        let size = i32::try_from(self.data.len() - start).expect("a small parcelable");
        self.data[start..start + 4].copy_from_slice(&size.to_le_bytes());
        self
    }

    /// A strong reference to `service`, a service the runtime answers, as
    /// a reply sends it: the runtime gives it a node, the first time, as
    /// the reply goes.
    pub fn service(&mut self, service: Arc<dyn HostService>) -> &mut Self {
        self.services.push((self.data.len() as u64, service));
        self.binder(0, 0)
    }

    /// A file, as `writeDupFileDescriptor` sends one: the receiver gets a
    /// descriptor of its own for it, which it owns.
    pub fn file(&mut self, file: Arc<Description>) -> &mut Self {
        let number = self.files.len() as u64;
        self.files.push(file);
        self.objects.push(self.data.len() as u64);
        self.data
            .extend_from_slice(&u64::from(BINDER_TYPE_FD).to_le_bytes());
        self.data.extend_from_slice(&number.to_le_bytes());
        // Taken over: the receiver closes it.
        self.data.extend_from_slice(&1u64.to_le_bytes());
        self
    }

    /// A reply that succeeded, as a service answers it: no exception,
    /// then what `write` adds.
    pub fn ok(write: impl FnOnce(&mut Self)) -> Result<Self, i32> {
        let mut reply = Self::new();
        reply.no_exception();
        write(&mut reply);
        Ok(reply)
    }

    /// A reply refusing an operation the service does not support, for
    /// `reason`: `UnsupportedOperationException`, as the caller sees it.
    pub fn unsupported(reason: &str) -> Result<Self, i32> {
        let mut reply = Self::new();
        reply.exception(EX_UNSUPPORTED_OPERATION, reason);
        Ok(reply)
    }

    /// A reply that failed with `error`, one the service's own interface
    /// names, for `reason`: `ServiceSpecificException`.
    pub fn service_specific(error: i32, reason: &str) -> Result<Self, i32> {
        let mut reply = Self::new();
        reply.exception(EX_SERVICE_SPECIFIC, reason).i32(error);
        Ok(reply)
    }

    /// The header of an AIDL reply that succeeded: no exception.
    pub fn no_exception(&mut self) -> &mut Self {
        self.i32(0)
    }

    /// An AIDL reply that failed with exception `code` and `message`.
    pub fn exception(&mut self, code: i32, message: &str) -> &mut Self {
        // The message, then no stack trace.
        self.i32(code).string(Some(message)).i32(0)
    }
}

/// Reads a call's parcel, as a service takes its arguments: each read
/// gives `None` past the end, or where the data is not what was asked for.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Reads `data` from its start.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(bytes)
    }

    /// How much was read: the offset of what is next.
    pub fn at(&self) -> usize {
        self.at
    }

    /// Passes over `len` bytes, and what pads them to whole words.
    pub fn skip(&mut self, len: usize) -> Option<()> {
        self.take(len.checked_next_multiple_of(4)?).map(|_| ())
    }

    /// Passes over an AIDL parcelable ([`Parcel::parcelable`]) by its size.
    pub fn skip_parcelable(&mut self) -> Option<()> {
        let size = usize::try_from(self.i32()?).ok()?;
        self.skip(size.checked_sub(4)?)
    }

    /// A 32-bit integer.
    pub fn i32(&mut self) -> Option<i32> {
        let bytes = self.take(4)?;
        Some(i32::from_le_bytes(bytes.try_into().ok()?))
    }

    /// A 64-bit integer.
    pub fn i64(&mut self) -> Option<i64> {
        let bytes = self.take(8)?;
        Some(i64::from_le_bytes(bytes.try_into().ok()?))
    }

    /// An array of bytes (`readByteArray`), or `None` if null too.
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.i32()?).ok()?;
        let padded = self.take(len.checked_next_multiple_of(4)?)?;
        Some(&padded[..len])
    }

    /// A string (`readString16`), `Some(None)` if null.
    pub fn string(&mut self) -> Option<Option<String>> {
        let len = self.i32()?;
        if len == -1 {
            return Some(None);
        }
        let units = usize::try_from(len).ok()?;
        let bytes = self.take((units + 1).checked_mul(2)?.next_multiple_of(4))?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .take(units)
            .map(|&unit| u16::from_le_bytes(unit))
            .collect();
        String::from_utf16(&units).ok().map(Some)
    }

    /// A string as UTF-8 (`readString8`), `Some(None)` if null.
    pub fn string8(&mut self) -> Option<Option<String>> {
        let len = self.i32()?;
        if len == -1 {
            return Some(None);
        }
        let len = usize::try_from(len).ok()?;
        let bytes = self.take(len.checked_add(1)?.checked_next_multiple_of(4)?)?;
        std::str::from_utf8(&bytes[..len])
            .ok()
            .map(|text| Some(text.to_owned()))
    }

    /// The token that starts a call (`enforceInterface`): the interface it
    /// names.
    pub fn interface_token(&mut self) -> Option<String> {
        self.i32()?;
        self.i32()?;
        if self.i32()? != SYSTEM_HEADER {
            return None;
        }
        self.string()?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_of_bytes_are_read_as_written() {
        let mut parcel = Parcel::new();
        let texts = [Some("abc"), Some("four"), Some("é"), Some(""), None];
        for text in texts {
            parcel.string8(text);
        }
        let data = parcel.into_data();
        assert_eq!(data[..8], [3, 0, 0, 0, b'a', b'b', b'c', 0]);
        assert_eq!(data[8..20], *b"\x04\0\0\0four\0\0\0\0");
        let mut r = Reader::new(&data);
        for text in texts {
            assert_eq!(r.string8(), Some(text.map(str::to_owned)));
        }
        assert_eq!((r.at(), r.string8()), (data.len(), None));
        let bad = [[2, 0, 0, 0], [0xff, 0xff, 0, 0]].concat();
        assert_eq!(Reader::new(&bad).string8(), None, "not UTF-8");
        assert_eq!(Reader::new(&[0xfe, 0xff, 0xff, 0xff]).string8(), None);
    }

    #[test]
    fn what_is_not_wanted_is_passed_over() {
        let mut p = Parcel::new();
        p.i32(1).parcelable(|p| {
            p.i64(2);
        });
        p.i32(3).i64(4).i32(0).i32(3);
        let data = p.into_data();
        let mut r = Reader::new(&data);
        assert_eq!((r.at(), r.i32()), (0, Some(1)));
        assert_eq!((r.skip_parcelable(), r.at()), (Some(()), 16));
        assert_eq!((r.i32(), r.skip(5)), (Some(3), Some(())));
        // Sizes that are too small, or more than there is.
        assert_eq!(r.at(), 28);
        assert_eq!((r.skip_parcelable(), r.i32()), (None, Some(3)));
        assert_eq!((r.skip(1), r.skip(usize::MAX)), (None, None));
        assert_eq!((r.skip(0), r.at()), (Some(()), 36));
    }

    #[test]
    fn a_handle_is_an_object_and_no_binder_is_none() {
        let mut p = Parcel::new();
        p.i32(1).handle(7).null_binder();
        let (data, objects) = p.into_parts();
        assert_eq!(objects, [4], "only the handle");
        let word = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
        assert_eq!(
            [word(4), word(12), word(20)],
            [BINDER_TYPE_HANDLE.into(), 7, 0]
        );
        assert_eq!(data[28..32], STABILITY_SYSTEM.to_le_bytes());
        assert_eq!(
            [word(32), word(40), word(48)],
            [BINDER_TYPE_BINDER.into(), 0, 0]
        );
        assert_eq!((data[56..].len(), &data[56..]), (4, &[0; 4][..]));
    }

    #[test]
    fn values_are_words() {
        let mut p = Parcel::new();
        p.i32(-2).i64(0x1_0000_0002).bool(true).bool(false);
        assert_eq!(&p.data()[..4], &(-2i32).to_le_bytes(), "so far");
        assert_eq!(p.data().len(), 20);
        assert_eq!(
            p.into_data(),
            [
                &(-2i32).to_le_bytes()[..],
                &0x1_0000_0002i64.to_le_bytes(),
                &1i32.to_le_bytes(),
                &0i32.to_le_bytes(),
            ]
            .concat()
        );
    }

    #[test]
    fn strings_are_utf16_padded_to_a_word() {
        let mut p = Parcel::new();
        p.string(Some("ab"));
        assert_eq!(p.into_data(), [2, 0, 0, 0, b'a', 0, b'b', 0, 0, 0, 0, 0]);
        let mut p = Parcel::new();
        p.string(Some("abc"));
        assert_eq!(p.into_data(), [3, 0, 0, 0, b'a', 0, b'b', 0, b'c', 0, 0, 0]);
        let mut p = Parcel::new();
        p.string(Some("é"));
        assert_eq!(p.into_data(), [1, 0, 0, 0, 0xe9, 0, 0, 0]);
        let mut p = Parcel::new();
        p.string(None).string(Some(""));
        assert_eq!(
            p.into_data(),
            [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn long_and_byte_arrays_are_read() {
        let mut p = Parcel::new();
        p.i64(-(1 << 40)).i32(5).i64(0x7f06_0504_0302_0100).i32(-1);
        let data = p.into_data();
        let mut r = Reader::new(&data);
        assert_eq!(r.i64(), Some(-(1 << 40)));
        // Padded to a word.
        assert_eq!(r.bytes(), Some(&[0, 1, 2, 3, 4][..]));
        assert_eq!(r.bytes(), None, "null");
        assert_eq!(Reader::new(&[9, 0, 0, 0, 1]).bytes(), None);
        assert_eq!(Reader::new(&[0; 7]).i64(), None);
    }

    #[test]
    fn an_interfaces_own_error_follows_the_message() {
        let data = Parcel::service_specific(2, "").unwrap().into_data();
        let mut r = Reader::new(&data);
        assert_eq!(r.i32(), Some(-8));
        assert_eq!(r.string(), Some(Some(String::new())));
        assert_eq!((r.i32(), r.i32()), (Some(0), Some(2)));
        assert_eq!(r.i32(), None);
    }

    #[test]
    fn a_call_starts_with_its_interface() {
        let mut p = Parcel::new();
        p.interface_token("a.I");
        let data = p.into_data();
        assert_eq!(&data[..4], &i32::MIN.to_le_bytes());
        assert_eq!(&data[4..8], &(-1i32).to_le_bytes());
        assert_eq!(&data[8..12], b"TSYS", "'SYST', little-endian");
        assert_eq!(&data[12..16], &3i32.to_le_bytes());
        assert_eq!(data.len(), 16 + 8);
    }

    #[test]
    fn binders_are_objects_with_their_stability() {
        let mut p = Parcel::new();
        p.i32(7).binder(0x10, 0x20);
        let (data, objects) = p.into_parts();
        assert_eq!(objects, [4]);
        assert_eq!(&data[4..12], &u64::from(BINDER_TYPE_BINDER).to_le_bytes());
        assert_eq!(&data[12..20], &0x10u64.to_le_bytes());
        assert_eq!(&data[20..28], &0x20u64.to_le_bytes());
        assert_eq!(&data[28..], &12i32.to_le_bytes());
    }

    #[test]
    fn parcelables_start_with_their_size() {
        let mut p = Parcel::new();
        p.i32(9).parcelable(|p| {
            p.i64(1).string(Some("a"));
        });
        let data = p.into_data();
        assert_eq!(&data[4..8], &20i32.to_le_bytes(), "4 + 8 + 8");
        assert_eq!(data.len(), 24);
    }

    #[test]
    fn files_are_objects_numbered_in_order() {
        use crate::fs::{SocketType, UnixSocket};
        let (a, b) = UnixSocket::pair(SocketType::Stream, crate::fs::Ucred::default());
        let (a, b) = (
            Arc::new(Description::socket(a, 0)),
            Arc::new(Description::socket(b, 0)),
        );
        let mut p = Parcel::new();
        p.i32(1).file(Arc::clone(&a)).file(Arc::clone(&b));
        assert_eq!(p.files().len(), 2);
        assert!(Arc::ptr_eq(&p.files()[0], &a) && Arc::ptr_eq(&p.files()[1], &b));
        let files = p.take_files();
        assert_eq!(files.len(), 2);
        assert!(p.files().is_empty(), "taken");
        let (data, objects) = p.into_parts();
        assert_eq!(objects, [4, 28]);
        let word = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
        for (at, number) in [(4, 0), (28, 1)] {
            assert_eq!(word(at), u64::from(BINDER_TYPE_FD));
            assert_eq!(word(at + 8), number, "its number");
            assert_eq!(word(at + 16), 1, "the receiver owns it");
        }
    }

    #[test]
    fn replies_ask_to_keep_handles_and_call_after() {
        let mut news = Parcel::new();
        news.i32(5);
        let mut p = Parcel::new();
        p.keep(3)
            .keep(4)
            .then_call(3, 1, news.clone())
            .then_call(4, 2, Parcel::new());
        assert_eq!(p.kept(), [3, 4]);
        let calls: Vec<_> = p
            .calls()
            .iter()
            .map(|(h, c, d)| (*h, *c, d.data().to_vec()))
            .collect();
        assert_eq!(calls, [(3, 1, news.data().to_vec()), (4, 2, Vec::new())]);
        assert_eq!(p.take_kept(), [3, 4]);
        assert_eq!(p.take_calls().len(), 2);
        assert!(p.kept().is_empty() && p.calls().is_empty(), "taken");
        assert!(p.data().is_empty(), "none of it is data");
    }

    #[test]
    fn replies_say_whether_they_failed() {
        let mut p = Parcel::new();
        p.no_exception();
        assert_eq!(p.into_data(), [0; 4]);
        let ok = Parcel::ok(|p| {
            p.f32(1.5);
        });
        assert_eq!(
            ok.unwrap().into_data(),
            [[0; 4], 1.5f32.to_le_bytes()].concat()
        );
        let mut p = Parcel::new();
        p.exception(EX_UNSUPPORTED_OPERATION, "no");
        let data = p.into_data();
        assert_eq!(&data[..4], &(-7i32).to_le_bytes());
        assert_eq!(&data[4..8], &2i32.to_le_bytes());
        assert_eq!(&data[data.len() - 4..], &[0; 4], "no stack trace");
        assert_eq!(Parcel::unsupported("no").map(Parcel::into_data), Ok(data));
    }

    #[test]
    fn readers_take_what_parcels_hold() {
        let mut parcel = Parcel::new();
        parcel
            .interface_token("android.gui.ISurfaceComposerClient")
            .string(Some("Display Root"))
            .string(None)
            .string(Some(""))
            .i32(-5);
        let data = parcel.into_data();
        let mut reader = Reader::new(&data);
        assert_eq!(
            reader.interface_token().as_deref(),
            Some("android.gui.ISurfaceComposerClient")
        );
        assert_eq!(reader.string(), Some(Some("Display Root".to_owned())));
        assert_eq!(reader.string(), Some(None));
        assert_eq!(reader.string(), Some(Some(String::new())));
        assert_eq!(reader.i32(), Some(-5));
        assert_eq!(reader.i32(), None, "past the end");
        // A string longer than what is left, and a token without its header.
        assert_eq!(Reader::new(&9i32.to_le_bytes()).string(), None);
        assert_eq!(Reader::new(&[0; 12]).interface_token(), None);
        let unpaired = [1, 0, 0, 0, 0x00, 0xd8, 0, 0];
        assert_eq!(Reader::new(&unpaired).string(), None, "not UTF-16");
    }

    #[test]
    fn exceptions_have_androids_codes() {
        // As `binder/Status.h` has them.
        for (code, wire) in [
            (EX_SECURITY, [0xff, 0xff, 0xff, 0xff]),
            (EX_ILLEGAL_ARGUMENT, [0xfd, 0xff, 0xff, 0xff]),
        ] {
            let mut p = Parcel::new();
            p.exception(code, "no");
            assert_eq!(p.data()[..4], wire);
        }
    }
}
