//! Names of the internet, looked up by macOS.
//!
//! Android's C library does not ask a name server itself. It sends a line of
//! text to `/dev/socket/dnsproxyd`, where `netd` listens on a device.
//! budwood answers there with what macOS says, so the Mac's name servers,
//! VPN and `/etc/hosts` apply.
//!
//! A request ends with a zero byte. The answer to one that worked is the
//! code 222 and what was found, and to another the code 401. Numbers are
//! 32 bits, big-endian, and strings follow their length.
//!
//! `resnsend` is another matter: a whole DNS message, in base64 (see
//! [`dns`](crate::dns)). Its answer has no code, but the DNS status, or a
//! negative error number, and then the message that answers.

use std::ffi::{CStr, CString};
use std::net::{IpAddr, SocketAddr};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use lx::fs::{Answers, StreamConnection, StreamService, Ucred};
use lx::network::{address_at, to_host, to_linux};

use crate::dns;

/// Where programs ask.
pub const SOCKET_PATH: &[u8] = b"/dev/socket/dnsproxyd";

/// The codes answers start with (netd's `ResponseCode.h`).
const FOUND: &[u8] = b"222\0";
const FAILED: &[u8] = b"401\0";
/// The longest request, as netd has it.
const REQUEST_MAX: usize = 4096;
/// Linux's `EIO`.
const EIO: i32 = 5;
/// The most lookups at once, for all programs. Each has a thread, as macOS
/// may take seconds for one.
const LOOKUPS_MAX: usize = 128;
/// A request's word for nothing.
const NOTHING: &str = "^";
/// Linux's `AF_INET` and `AF_INET6`.
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
/// The flags of `getaddrinfo` that matter here, as Android numbers them, and
/// the host's: `AI_PASSIVE`, `AI_CANONNAME`, `AI_NUMERICHOST`,
/// `AI_NUMERICSERV` and `AI_ADDRCONFIG`.
const FLAGS: [(i32, i32); 5] = [
    (0x1, libc::AI_PASSIVE),
    (AI_CANONNAME, libc::AI_CANONNAME),
    (0x4, libc::AI_NUMERICHOST),
    (0x8, libc::AI_NUMERICSERV),
    (0x400, libc::AI_ADDRCONFIG),
];
const AI_CANONNAME: i32 = 0x2;
/// The longest name an address may have, and its zero byte.
const NAME_MAX: usize = 1025;

/// The service at [`SOCKET_PATH`].
#[derive(Debug, Clone, Default)]
pub struct Names {
    /// How many lookups go on.
    lookups: Arc<AtomicUsize>,
}

impl StreamService for Names {
    fn connect(&self, _client: Ucred, answers: Answers) -> Box<dyn StreamConnection> {
        Box::new(Client {
            names: self.clone(),
            answers,
            asked: Vec::new(),
        })
    }
}

/// A program that asks.
#[derive(Debug)]
struct Client {
    names: Names,
    answers: Answers,
    /// What came of its next request.
    asked: Vec<u8>,
}

impl StreamConnection for Client {
    fn receive(&mut self, data: &[u8]) -> Vec<u8> {
        self.asked.extend_from_slice(data);
        let mut refused = Vec::new();
        while let Some(end) = self.asked.iter().position(|&byte| byte == 0) {
            let line: Vec<u8> = self.asked.drain(..=end).collect();
            let request = std::str::from_utf8(&line[..end]).ok();
            let started = request
                .and_then(Request::parse)
                .is_some_and(|request| self.names.start(request, self.answers.clone()));
            if !started {
                refused.extend(if line.starts_with(b"resnsend ") {
                    (-EIO).to_be_bytes().to_vec()
                } else {
                    failed()
                });
            }
        }
        if self.asked.len() > REQUEST_MAX {
            self.asked.clear();
            refused.extend(failed());
        }
        refused
    }
}

impl Names {
    /// Looks `request` up on a thread of its own, which sends the answer.
    /// Returns whether it could start.
    fn start(&self, request: Request, answers: Answers) -> bool {
        let lookup = Lookup::new(&self.lookups);
        lookup.is_some_and(|lookup| {
            std::thread::Builder::new()
                .name("names".into())
                .spawn(move || {
                    let answer = request.answer().unwrap_or_else(failed);
                    drop(lookup);
                    answers.send(answer);
                })
                .is_ok()
        })
    }
}

/// Counts one lookup while it goes on.
struct Lookup(Arc<AtomicUsize>);

impl Lookup {
    /// `None` if there are too many.
    fn new(lookups: &Arc<AtomicUsize>) -> Option<Self> {
        let lookup = Self(Arc::clone(lookups));
        (lookups.fetch_add(1, Ordering::Relaxed) < LOOKUPS_MAX).then_some(lookup)
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What to say of a lookup that failed. Its size and reason follow the code,
/// and Android's library only looks at that.
fn failed() -> Vec<u8> {
    [FAILED, &4u32.to_be_bytes(), &0u32.to_be_bytes()].concat()
}

/// What a program asks.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// `getaddrinfo`: a name and a service, either of which may be missing,
    /// and its hints: the flags, family, type and protocol.
    Addresses {
        name: Option<CString>,
        service: Option<CString>,
        hints: [i32; 4],
    },
    /// `gethostbyname`: a name, and the family of address wanted.
    Host { name: CString, ipv6: bool },
    /// `gethostbyaddr`: whose address this is.
    Owner(IpAddr),
    /// `resnsend`: a DNS message.
    Message(Vec<u8>),
    /// `getdnsnetid`: the network whose names are used for one.
    Network(u32),
}

impl Request {
    fn parse(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.split(' ').collect();
        let word = |word: &str| (word != NOTHING).then(|| CString::new(word).ok()).flatten();
        // The last word of the first and third is the network to ask on, of
        // which there is one.
        match words[..] {
            [
                "getaddrinfo",
                name,
                service,
                flags,
                family,
                kind,
                protocol,
                _,
            ] => {
                let mut hints = [0; 4];
                for (hint, given) in hints.iter_mut().zip([flags, family, kind, protocol]) {
                    *hint = given.parse().ok()?;
                }
                Some(Self::Addresses {
                    name: word(name),
                    service: word(service),
                    hints,
                })
            }
            ["gethostbyname", _, name, family] => Some(Self::Host {
                name: word(name)?,
                ipv6: match family.parse().ok()? {
                    AF_INET => false,
                    AF_INET6 => true,
                    _ => return None,
                },
            }),
            ["gethostbyaddr", address, _, _, _] => address.parse().ok().map(Self::Owner),
            ["resnsend", _, _, message] => from_base64(message.as_bytes()).map(Self::Message),
            ["getdnsnetid", network] => network.parse().ok().map(Self::Network),
            _ => None,
        }
    }

    /// The answer, once macOS has one; `None` if nothing is found.
    fn answer(&self) -> Option<Vec<u8>> {
        let mut answer = FOUND.to_vec();
        match self {
            Self::Addresses {
                name,
                service,
                hints,
            } => {
                for found in look_up(name.as_deref(), service.as_deref(), *hints)? {
                    put_number(&mut answer, 1);
                    let family = if found.address.is_ipv4() {
                        AF_INET
                    } else {
                        AF_INET6
                    };
                    for number in [hints[0], family, found.kind, found.protocol] {
                        put_number(&mut answer, number.cast_unsigned());
                    }
                    put(&mut answer, &to_linux(found.address));
                    let canonical = found.canonical.as_deref();
                    put(&mut answer, canonical.map_or(&[], CStr::to_bytes_with_nul));
                }
                put_number(&mut answer, 0);
            }
            Self::Host { name, ipv6 } => {
                let family = if *ipv6 { AF_INET6 } else { AF_INET };
                let hints = [AI_CANONNAME, family, libc::SOCK_STREAM, 0];
                let found = look_up(Some(name), None, hints)?;
                let canonical = found[0].canonical.as_deref();
                let addresses: Vec<IpAddr> = found.iter().map(|found| found.address.ip()).collect();
                put_host(&mut answer, canonical.unwrap_or(name), &addresses);
            }
            Self::Owner(address) => {
                let name = owner(*address)?;
                put_host(&mut answer, &name, &[*address]);
            }
            Self::Message(message) => {
                answer.clear();
                match dns::answer(message) {
                    Ok(message) => {
                        // `NOERROR`.
                        put_number(&mut answer, 0);
                        put(&mut answer, &message);
                    }
                    Err(errno) => put_number(&mut answer, (-errno).cast_unsigned()),
                }
            }
            // Every network's names are the Mac's.
            Self::Network(network) => put_number(&mut answer, *network),
        }
        Some(answer)
    }
}

/// What `text` says in base64, with or without its `=`s.
fn from_base64(text: &[u8]) -> Option<Vec<u8>> {
    let end = text.iter().rposition(|&byte| byte != b'=')? + 1;
    let mut bytes = Vec::with_capacity(end / 4 * 3 + 2);
    for group in text[..end].chunks(4) {
        let mut bits = 0;
        for &byte in group {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            bits = bits << 6 | u32::from(value);
        }
        bits <<= 6 * (4 - group.len());
        // One digit alone is less than a byte.
        if group.len() == 1 {
            return None;
        }
        bytes.extend(&bits.to_be_bytes()[1..group.len()]);
    }
    Some(bytes)
}

fn put_number(answer: &mut Vec<u8>, number: u32) {
    answer.extend_from_slice(&number.to_be_bytes());
}

/// Adds `bytes` after their length.
fn put(answer: &mut Vec<u8>, bytes: &[u8]) {
    put_number(answer, u32::try_from(bytes.len()).expect("small"));
    answer.extend_from_slice(bytes);
}

/// Adds a `struct hostent`: a name, no other names, and `addresses`, which
/// are of one family.
fn put_host(answer: &mut Vec<u8>, name: &CStr, addresses: &[IpAddr]) {
    put(answer, name.to_bytes_with_nul());
    put(answer, &[]);
    let (family, size) = if addresses[0].is_ipv4() {
        (AF_INET, 4)
    } else {
        (AF_INET6, 16)
    };
    put_number(answer, family.cast_unsigned());
    put_number(answer, size);
    for address in addresses {
        // An IPv4 address has the room of an IPv6 one.
        let mut raw = [0; 16];
        match address {
            IpAddr::V4(v4) => raw[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => raw = v6.octets(),
        }
        put(answer, &raw);
    }
    put(answer, &[]);
}

/// One address `getaddrinfo` found.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    address: SocketAddr,
    kind: i32,
    protocol: i32,
    canonical: Option<CString>,
}

/// Asks macOS with `getaddrinfo`, for Android's `hints`: `None` if it finds
/// nothing.
fn look_up(name: Option<&CStr>, service: Option<&CStr>, hints: [i32; 4]) -> Option<Vec<Found>> {
    let [flags, family, kind, protocol] = hints;
    // SAFETY: an all-zero `addrinfo` is a valid value.
    let mut wanted: libc::addrinfo = unsafe { std::mem::zeroed() };
    for (theirs, host) in FLAGS {
        if flags & theirs != 0 {
            wanted.ai_flags |= host;
        }
    }
    wanted.ai_family = match family {
        0 => libc::AF_UNSPEC,
        AF_INET => libc::AF_INET,
        AF_INET6 => libc::AF_INET6,
        _ => return None,
    };
    wanted.ai_socktype = kind;
    wanted.ai_protocol = protocol;
    let text = |text: Option<&CStr>| text.map_or(std::ptr::null(), CStr::as_ptr);
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: the strings are null or end with a zero byte, `wanted` is
    // valid, and `list` is a valid place for the list's address.
    let failed =
        unsafe { libc::getaddrinfo(text(name), text(service), &raw const wanted, &raw mut list) };
    if failed != 0 {
        return None;
    }
    let mut found = Vec::new();
    let mut at = list;
    // SAFETY: the list is valid until freed, and ends with a null pointer.
    while let Some(entry) = unsafe { at.as_ref() } {
        let address = NonNull::new(entry.ai_addr);
        // SAFETY: an entry's address is a valid one of its family.
        if let Some(address) = address.and_then(|address| unsafe { address_at(address) }) {
            found.push(Found {
                address,
                kind: entry.ai_socktype,
                protocol: entry.ai_protocol,
                canonical: (!entry.ai_canonname.is_null()).then(|| {
                    // SAFETY: it is not null, and ends with a zero byte.
                    unsafe { CStr::from_ptr(entry.ai_canonname) }.to_owned()
                }),
            });
        }
        at = entry.ai_next;
    }
    // SAFETY: from `getaddrinfo`, and not used again.
    unsafe { libc::freeaddrinfo(list) };
    // macOS has none for an address written as a name, where Linux repeats it.
    let first = found.first_mut()?;
    if flags & AI_CANONNAME != 0 && first.canonical.is_none() {
        first.canonical = name.map(CStr::to_owned);
    }
    Some(found)
}

/// The name macOS has for `address`, if any.
fn owner(address: IpAddr) -> Option<CString> {
    let (address, size) = to_host(SocketAddr::new(address, 0));
    let mut name = [0u8; NAME_MAX];
    let room = libc::socklen_t::try_from(name.len()).expect("small");
    // SAFETY: `address` is a valid address of `size` bytes, `name` has room
    // for `room` bytes, and no service is asked for.
    let failed = unsafe {
        libc::getnameinfo(
            (&raw const address).cast(),
            size,
            name.as_mut_ptr().cast(),
            room,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if failed != 0 {
        return None;
    }
    CStr::from_bytes_until_nul(&name).ok().map(CStr::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Option<CString> {
        Some(CString::new(text).unwrap())
    }

    #[test]
    fn base64_is_read() {
        for (text, bytes) in [
            ("AQID", Some(&[1, 2, 3][..])),
            ("AQI=", Some(&[1, 2])),
            ("AQ==", Some(&[1])),
            ("AQ", Some(&[1])),
            ("+/+/az09", Some(&[251, 255, 191, 107, 61, 61])),
            ("AQIDA", None),
            ("A-==", None),
            ("", None),
        ] {
            assert_eq!(from_base64(text.as_bytes()).as_deref(), bytes, "{text}");
        }
    }

    #[test]
    fn a_whole_message_is_answered() {
        // `localhost`'s IPv4 address.
        let message = b"\xab\xcd\x01\0\0\x01\0\0\0\0\0\0\x09localhost\0\0\x01\0\x01";
        let answer = Request::Message(message.to_vec()).answer().unwrap();
        assert_eq!(answer[..4], [0; 4], "no error");
        let size = u32::from_be_bytes(answer[4..8].try_into().unwrap());
        assert_eq!(answer.len(), 8 + usize::try_from(size).unwrap());
        assert_eq!(answer[8..10], message[..2]);
        assert_eq!(answer[answer.len() - 4..], [127, 0, 0, 1]);
        let answer = Request::Message(vec![1]).answer().unwrap();
        assert_eq!(answer, (-22i32).to_be_bytes());
        let answer = Request::Network(100).answer().unwrap();
        assert_eq!(answer, b"222\0\0\0\0\x64");
    }

    #[test]
    fn requests_as_androids_library_writes_them() {
        for (line, request) in [
            (
                "getaddrinfo example.com 443 1024 0 1 6 0",
                Some(Request::Addresses {
                    name: text("example.com"),
                    service: text("443"),
                    hints: [0x400, 0, 1, 6],
                }),
            ),
            (
                "getaddrinfo ^ ^ 1 10 2 0 100",
                Some(Request::Addresses {
                    name: None,
                    service: None,
                    hints: [1, 10, 2, 0],
                }),
            ),
            (
                "gethostbyname 0 localhost 2",
                Some(Request::Host {
                    name: text("localhost").unwrap(),
                    ipv6: false,
                }),
            ),
            (
                "gethostbyname 0 localhost 10",
                Some(Request::Host {
                    name: text("localhost").unwrap(),
                    ipv6: true,
                }),
            ),
            (
                "gethostbyaddr ::1 16 10 0",
                Some(Request::Owner("::1".parse().unwrap())),
            ),
            ("gethostbyaddr nobody 16 10 0", None),
            ("gethostbyname 0 ^ 2", None),
            ("gethostbyname 0 localhost 3", None),
            ("getaddrinfo a b c 0 0 0 0", None),
            ("getaddrinfo a", None),
            ("resnsend 0 0 AAA=", Some(Request::Message(vec![0, 0]))),
            ("resnsend 0 0 A?==", None),
            ("getdnsnetid 100", Some(Request::Network(100))),
            ("getdnsnetid x", None),
            ("", None),
        ] {
            assert_eq!(Request::parse(line), request, "{line}");
        }
    }

    /// What is left of an answer.
    struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        fn take(&mut self, size: usize) -> &'a [u8] {
            let (taken, left) = self.0.split_at(size);
            self.0 = left;
            taken
        }

        fn number(&mut self) -> i32 {
            i32::from_be_bytes(self.take(4).try_into().unwrap())
        }

        fn sized(&mut self) -> &'a [u8] {
            let size = self.number();
            self.take(size.try_into().unwrap())
        }
    }

    fn answer(line: &str) -> Option<Vec<u8>> {
        Request::parse(line).unwrap().answer()
    }

    #[test]
    fn addresses_with_all_that_getaddrinfo_gives() {
        for (line, family, kind, name) in [
            ("getaddrinfo 192.0.2.1 80 6 0 1 0 0", 2, 1, "192.0.2.1\0"),
            (
                "getaddrinfo 2001:db8::1 80 6 10 2 0 0",
                10,
                2,
                "2001:db8::1\0",
            ),
            ("getaddrinfo 192.0.2.1 80 12 2 1 6 0", 2, 1, ""),
        ] {
            let answer = answer(line).unwrap();
            let mut answer = Reader(&answer);
            assert_eq!(answer.take(4), b"222\0", "{line}");
            assert_eq!(answer.number(), 1, "one more");
            assert_eq!(
                answer.number(),
                line.split(' ').nth(3).unwrap().parse().unwrap()
            );
            assert_eq!(answer.number(), family);
            assert_eq!(answer.number(), kind);
            assert_eq!(answer.number(), if kind == 1 { 6 } else { 17 });
            let ip: IpAddr = line.split(' ').nth(1).unwrap().parse().unwrap();
            assert_eq!(answer.sized(), to_linux(SocketAddr::new(ip, 80)));
            assert_eq!(answer.sized(), name.as_bytes());
            assert_eq!(answer.number(), 0, "no more");
            assert_eq!(answer.0, b"");
        }
        // A service by its name, any address to listen on, and no such name.
        let http = look_up(None, Some(c"http"), [1, AF_INET, 1, 0]).unwrap();
        let any: SocketAddr = "0.0.0.0:80".parse().unwrap();
        assert_eq!(http[0].address, any);
        assert_eq!(look_up(None, Some(c"http"), [8, 0, 1, 0]), None);
        assert_eq!(look_up(Some(c"localhost"), None, [4, 0, 1, 0]), None);
        assert_eq!(look_up(Some(c"localhost"), None, [0, 1, 1, 0]), None);
    }

    #[test]
    fn hosts_by_name_and_by_address() {
        for (line, family, address) in [
            ("gethostbyname 0 localhost 2", 2, "127.0.0.1"),
            ("gethostbyaddr 127.0.0.1 4 2 0", 2, "127.0.0.1"),
            ("gethostbyaddr ::1 16 10 0", 10, "::1"),
            ("gethostbyname 0 ::1 10", 10, "::1"),
        ] {
            let answer = answer(line).unwrap();
            let mut answer = Reader(&answer);
            assert_eq!(answer.take(4), b"222\0", "{line}");
            let name = answer.sized();
            assert!(name.ends_with(b"\0"));
            if !line.contains("::1 10") {
                assert!(name.windows(9).any(|part| part == b"localhost"), "{line}");
            }
            assert_eq!(answer.sized(), b"", "no other names");
            assert_eq!(answer.number(), family);
            assert_eq!(answer.number(), if family == 2 { 4 } else { 16 });
            let raw = answer.sized();
            assert_eq!(raw.len(), 16);
            match address.parse().unwrap() {
                IpAddr::V4(v4) => {
                    assert_eq!(raw[..4], v4.octets());
                    assert_eq!(raw[4..], [0; 12]);
                }
                IpAddr::V6(v6) => assert_eq!(raw, v6.octets()),
            }
            assert_eq!(answer.sized(), b"");
            assert_eq!(answer.0, b"");
        }
    }

    #[test]
    fn there_is_a_limit_to_lookups_at_once() {
        let lookups = Arc::default();
        let mut some: Vec<_> = (0..LOOKUPS_MAX).map(|_| Lookup::new(&lookups)).collect();
        assert!(some.iter().all(Option::is_some));
        assert!(Lookup::new(&lookups).is_none());
        some.pop();
        assert!(Lookup::new(&lookups).is_some());
    }
}
