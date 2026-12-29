//! Raw DNS questions, answered by macOS.
//!
//! Most programs want a name's addresses (see [`names`](crate::names)). Some
//! send a whole DNS message instead, to ask for other records or to read the
//! answer themselves, as Android's own check of a network does. macOS's
//! `dns_sd` library is asked for the records, so the Mac's name servers and
//! VPN apply here too, and what it finds is made a message again.

use std::ffi::{CStr, CString, c_char, c_void};
use std::io::ErrorKind;
use std::time::{Duration, Instant};

/// A message's header.
const HEADER: usize = 12;
/// The most a name takes in a message.
const NAME_MAX: usize = 255;
/// The header's flags: a response, recursion as the question desired it, and
/// recursion available.
const RESPONSE: u16 = 0x8000;
const RECURSION_DESIRED: u16 = 0x0100;
const RECURSION_AVAILABLE: u16 = 0x0080;
/// The flag of an answer that has not all there is.
const TRUNCATED: u16 = 0x0200;
/// The type that asks for records of every type.
const ANY: u16 = 255;
/// The largest answer: what Android's library makes room for.
const ANSWER_MAX: usize = 8192;
/// How long macOS may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long to wait for records of other types once macOS said that there are
/// none of one, when every type is asked for.
const OTHERS: Duration = Duration::from_secs(1);
/// Linux's `EINVAL`, `EIO` and `ETIMEDOUT`.
const EINVAL: i32 = 22;
const EIO: i32 = 5;
const ETIMEDOUT: i32 = 110;

/// What a message asks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Question {
    id: [u8; 2],
    flags: u16,
    /// The question as it came: a name, a type and a class.
    raw: Vec<u8>,
    /// The name as text.
    name: CString,
    kind: u16,
    class: u16,
}

/// A record macOS found.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    /// Its name, in a message's form.
    name: Vec<u8>,
    kind: u16,
    class: u16,
    seconds: u32,
    data: Vec<u8>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

impl Question {
    /// The question in `message`, which must be the only one.
    fn parse(message: &[u8]) -> Option<Self> {
        let flags = u16_at(message, 2)?;
        if flags & RESPONSE != 0 || u16_at(message, 4)? != 1 {
            return None;
        }
        let mut at = HEADER;
        let mut name = Vec::new();
        loop {
            let size = usize::from(*message.get(at)?);
            // Larger ones point elsewhere, which a first name cannot.
            if size > 63 || at - HEADER + size + 1 > NAME_MAX {
                return None;
            }
            let label = message.get(at + 1..at + 1 + size)?;
            at += 1 + size;
            if size == 0 {
                break;
            }
            for &byte in label {
                match byte {
                    b'.' | b'\\' => name.extend([b'\\', byte]),
                    0x21..=0x7e => name.push(byte),
                    _ => name.extend(format!("\\{byte:03}").bytes()),
                }
            }
            name.push(b'.');
        }
        if name.is_empty() {
            name.push(b'.');
        }
        Some(Self {
            id: [message[0], message[1]],
            flags,
            raw: message.get(HEADER..at + 4)?.to_vec(),
            name: CString::new(name).ok()?,
            kind: u16_at(message, at)?,
            class: u16_at(message, at + 2)?,
        })
    }

    /// The message that answers it with `records`, as many as fit.
    fn answered(&self, records: &[Record]) -> Vec<u8> {
        let mut flags = RESPONSE + (self.flags & RECURSION_DESIRED) + RECURSION_AVAILABLE;
        let mut message = self.id.to_vec();
        message.extend(flags.to_be_bytes());
        message.extend([0, 1, 0, 0, 0, 0, 0, 0]);
        message.extend(&self.raw);
        let mut count: u16 = 0;
        for record in records {
            let size = record.name.len() + 10 + record.data.len();
            let Ok(data_size) = u16::try_from(record.data.len()) else {
                continue;
            };
            if message.len() + size > ANSWER_MAX {
                flags += TRUNCATED;
                break;
            }
            message.extend(&record.name);
            message.extend(record.kind.to_be_bytes());
            message.extend(record.class.to_be_bytes());
            message.extend(record.seconds.to_be_bytes());
            message.extend(data_size.to_be_bytes());
            message.extend(&record.data);
            count += 1;
        }
        message[2..4].copy_from_slice(&flags.to_be_bytes());
        message[6..8].copy_from_slice(&count.to_be_bytes());
        message
    }
}

/// `name`, as `dns_sd` writes names, in a message's form.
fn labels(name: &[u8]) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    let mut label = Vec::new();
    let mut end = |label: &mut Vec<u8>| {
        let size = u8::try_from(label.len()).ok().filter(|size| *size < 64)?;
        all.push(size);
        all.append(label);
        Some(())
    };
    let mut left = name;
    while let Some((&byte, rest)) = left.split_first() {
        left = rest;
        match byte {
            b'.' if label.is_empty() => {}
            b'.' => end(&mut label)?,
            b'\\' => {
                let digits = rest.get(..3).filter(|d| d.iter().all(u8::is_ascii_digit));
                if let Some(digits) = digits {
                    label.push(std::str::from_utf8(digits).ok()?.parse().ok()?);
                    left = &rest[3..];
                } else {
                    let (&byte, rest) = rest.split_first()?;
                    label.push(byte);
                    left = rest;
                }
            }
            _ => label.push(byte),
        }
    }
    if !label.is_empty() {
        end(&mut label)?;
    }
    all.push(0);
    (all.len() <= NAME_MAX).then_some(all)
}

/// Answers `message`, which holds one question: a whole message, or a Linux
/// error number.
pub(crate) fn answer(message: &[u8]) -> Result<Vec<u8>, i32> {
    let question = Question::parse(message).ok_or(EINVAL)?;
    let records = look_up(&question)?;
    Ok(question.answered(&records))
}

type ServiceRef = *mut c_void;
type OnRecord = extern "C" fn(
    ServiceRef,
    u32,
    u32,
    i32,
    *const c_char,
    u16,
    u16,
    u16,
    *const c_void,
    u32,
    *mut c_void,
);

unsafe extern "C" {
    fn DNSServiceQueryRecord(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: u16,
        class: u16,
        on_record: OnRecord,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service: ServiceRef) -> i32;
    fn DNSServiceProcessResult(service: ServiceRef) -> i32;
    fn DNSServiceRefDeallocate(service: ServiceRef);
}

/// `kDNSServiceFlagsMoreComing`, `kDNSServiceFlagsAdd`,
/// `kDNSServiceFlagsReturnIntermediates` (aliases on the way too, and word
/// that there is nothing) and `kDNSServiceFlagsTimeout`.
const MORE_COMING: u32 = 0x1;
const ADD: u32 = 0x2;
const INTERMEDIATES: u32 = 0x1000;
const TIMEOUT: u32 = 0x1_0000;
/// `kDNSServiceErr_NoSuchName`, `kDNSServiceErr_NoSuchRecord` and
/// `kDNSServiceErr_Timeout`.
const NO_SUCH_NAME: i32 = -65538;
const NO_SUCH_RECORD: i32 = -65554;
const TIMED_OUT: i32 = -65568;

/// What was found so far.
#[derive(Debug, Default)]
struct Found {
    kind: u16,
    records: Vec<Record>,
    /// Whether there are none of some type, of every one that is asked for.
    lacks: bool,
    /// How it ended, once it has.
    ended: Option<Result<(), i32>>,
}

extern "C" fn on_record(
    _: ServiceRef,
    flags: u32,
    _: u32,
    error: i32,
    name: *const c_char,
    kind: u16,
    class: u16,
    size: u16,
    data: *const c_void,
    seconds: u32,
    context: *mut c_void,
) {
    // SAFETY: `look_up` gives its own `Found`, which nothing else uses while
    // it has a result processed.
    let found = unsafe { &mut *context.cast::<Found>() };
    match error {
        0 => {}
        // It tells of a type at a time. Records of others may follow.
        NO_SUCH_NAME | NO_SUCH_RECORD if found.kind == ANY && kind != ANY => {
            found.lacks = true;
            return;
        }
        // macOS says the same whether there is no such name or no such record
        // of it, so that is not known here either.
        NO_SUCH_NAME | NO_SUCH_RECORD => {
            found.ended = Some(Ok(()));
            return;
        }
        TIMED_OUT => {
            found.ended = Some(Err(ETIMEDOUT));
            return;
        }
        _ => {
            found.ended = Some(Err(EIO));
            return;
        }
    }
    if flags & ADD == 0 || name.is_null() {
        return;
    }
    // SAFETY: a record's name is a string that ends with a zero byte.
    let name = unsafe { CStr::from_ptr(name) };
    let data = if data.is_null() {
        Vec::new()
    } else {
        // SAFETY: a record's data is `size` bytes.
        unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size.into()) }.to_vec()
    };
    found
        .records
        .extend(labels(name.to_bytes()).map(|name| Record {
            name,
            kind,
            class,
            seconds,
            data,
        }));
    // An alias is followed until there is what was asked for.
    if flags & MORE_COMING == 0 && (kind == found.kind || found.kind == ANY) {
        found.ended = Some(Ok(()));
    }
}

/// Asks macOS. No records, if there are none.
fn look_up(question: &Question) -> Result<Vec<Record>, i32> {
    /// Ends a lookup.
    struct Service(ServiceRef);
    impl Drop for Service {
        fn drop(&mut self) {
            // SAFETY: started once, and not used again.
            unsafe { DNSServiceRefDeallocate(self.0) };
        }
    }

    let mut found = Found {
        kind: question.kind,
        ..Found::default()
    };
    let context = &raw mut found;
    let mut service: ServiceRef = std::ptr::null_mut();
    // SAFETY: `service` is a valid place for the lookup, the name ends with a
    // zero byte, and `found` outlives the lookup.
    let error = unsafe {
        DNSServiceQueryRecord(
            &raw mut service,
            INTERMEDIATES + TIMEOUT,
            0,
            question.name.as_ptr(),
            question.kind,
            question.class,
            on_record,
            context.cast(),
        )
    };
    if error != 0 {
        return Err(EIO);
    }
    let service = Service(service);
    // SAFETY: the lookup is live.
    let fd = unsafe { DNSServiceRefSockFD(service.0) };
    let mut until = Instant::now() + PATIENCE;
    let mut lacks = false;
    loop {
        // SAFETY: only the callback writes it, and only while a result is
        // processed.
        if let Some(ended) = unsafe { (*context).ended } {
            drop(service);
            return ended.map(|()| found.records);
        }
        // SAFETY: as above.
        if !lacks && unsafe { (*context).lacks } {
            lacks = true;
            until = until.min(Instant::now() + OTHERS);
        }
        let left = until.saturating_duration_since(Instant::now());
        let mut entry = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let left = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `entry` is one valid entry.
        match unsafe { libc::poll(&raw mut entry, 1, left) } {
            0 if lacks => {
                drop(service);
                return Ok(found.records);
            }
            0 => return Err(ETIMEDOUT),
            -1 if std::io::Error::last_os_error().kind() != ErrorKind::Interrupted => {
                return Err(EIO);
            }
            // SAFETY: the lookup is live, and has something to read.
            1 if unsafe { DNSServiceProcessResult(service.0) } != 0 => return Err(EIO),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A question for records of type `kind` of `name`, in message form.
    fn question(name: &[u8], kind: u16) -> Vec<u8> {
        let mut message = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend(name);
        message.extend(kind.to_be_bytes());
        message.extend([0, 1]);
        message
    }

    #[test]
    fn a_question_is_read() {
        let mut message = question(b"\x03a.\\\x02\x07b\x00", 28);
        let read = Question::parse(&message).unwrap();
        assert_eq!(read.id, [0xab, 0xcd]);
        assert_eq!(read.name.as_c_str(), c"a\\.\\\\.\\007b.");
        assert_eq!((read.kind, read.class), (28, 1));
        assert_eq!(read.raw, message[12..]);
        assert_eq!(labels(read.name.as_bytes()).unwrap(), message[12..20]);
        for end in 0..message.len() {
            assert_eq!(Question::parse(&message[..end]), None, "{end}");
        }
        // More after it is let be.
        message.extend([0; 11]);
        assert_eq!(Question::parse(&message), Some(read));
        message[2] = 0x81;
        assert_eq!(Question::parse(&message), None, "an answer");
        assert_eq!(Question::parse(&question(b"\xc0\x0c", 1)), None);
        let root = Question::parse(&question(b"\0", 2)).unwrap();
        assert_eq!(root.name.as_c_str(), c".");
        let long = [&[63][..], &[b'x'; 63]].concat().repeat(4);
        let long = [&long[..], &[0]].concat();
        assert_eq!(Question::parse(&question(&long, 1)), None);
    }

    #[test]
    fn names_become_labels() {
        for (name, expected) in [
            (&b"."[..], Some(&b"\0"[..])),
            (b"a.bc.", Some(b"\x01a\x02bc\0")),
            (b"a.bc", Some(b"\x01a\x02bc\0")),
            (b"a\\032b\\.c.", Some(b"\x05a b.c\0")),
            (b"a\\999.", None),
            (b"a\\", None),
        ] {
            assert_eq!(labels(name).as_deref(), expected, "{name:?}");
        }
        assert_eq!(labels(&[b'x'; 64]), None);
        assert_eq!(labels(&b"abcdefg.".repeat(32)), None);
    }

    #[test]
    fn records_become_an_answer() {
        let asked = question(b"\x01a\0", 1);
        let question = Question::parse(&asked).unwrap();
        let record = Record {
            name: b"\x01b\0".to_vec(),
            kind: 1,
            class: 1,
            seconds: 300,
            data: vec![192, 0, 2, 1],
        };
        let answer = question.answered(&[record.clone(), record.clone()]);
        let mut expected = asked.clone();
        expected[2..4].copy_from_slice(&[0x81, 0x80]);
        expected[7] = 2;
        for _ in 0..2 {
            expected.extend(b"\x01b\0\0\x01\0\x01\0\0\x01\x2c\0\x04\xc0\0\x02\x01");
        }
        assert_eq!(answer, expected);
        // As many as there is room for.
        let answer = question.answered(&vec![record; 1000]);
        assert!(answer.len() <= ANSWER_MAX);
        assert_eq!(u16_at(&answer, 6), Some(480));
        assert_eq!(u16_at(&answer, 2), Some(0x8380), "it says that some lack");
    }

    /// Has `found` hear of an address, or with an `error` that there is none
    /// of type `kind`.
    fn hear(found: &mut Found, flags: u32, error: i32, kind: u16) {
        let data = [192, 0, 2, 1];
        let size = if error == 0 { 4 } else { 0 };
        on_record(
            std::ptr::null_mut(),
            flags,
            0,
            error,
            c"a.".as_ptr(),
            kind,
            1,
            size,
            data.as_ptr().cast(),
            300,
            std::ptr::from_mut(found).cast(),
        );
    }

    #[test]
    fn a_lookup_of_every_type_ends() {
        let every = || Found {
            kind: ANY,
            ..Found::default()
        };
        // One type has none, another two.
        let mut found = every();
        hear(&mut found, ADD, NO_SUCH_RECORD, 33);
        assert!(found.lacks && found.ended.is_none());
        hear(&mut found, ADD + MORE_COMING, 0, 1);
        assert_eq!(found.ended, None);
        hear(&mut found, ADD, 0, 1);
        assert_eq!((found.records.len(), found.ended), (2, Some(Ok(()))));
        // There are none at all.
        let mut found = every();
        hear(&mut found, ADD, NO_SUCH_RECORD, ANY);
        assert_eq!(found.ended, Some(Ok(())));
        // One type is asked for: its alias is not all, and none is the end.
        let mut found = Found {
            kind: 1,
            ..Found::default()
        };
        hear(&mut found, ADD, 0, 5);
        assert_eq!(found.ended, None);
        hear(&mut found, ADD, NO_SUCH_RECORD, 28);
        assert_eq!((found.lacks, found.ended), (false, Some(Ok(()))));
    }

    #[test]
    fn macos_is_asked() {
        // It knows this one without a network.
        let name = b"\x09localhost\0";
        let asked = question(name, 1);
        let answer = answer(&asked).unwrap();
        assert_eq!(answer[..2], asked[..2]);
        assert_eq!(answer[6..8], [0, 1], "one record");
        assert_eq!(answer[12..asked.len()], asked[12..]);
        assert_eq!(answer[answer.len() - 4..], [127, 0, 0, 1]);
        assert_eq!(super::answer(b"what?"), Err(EINVAL));
    }
}
