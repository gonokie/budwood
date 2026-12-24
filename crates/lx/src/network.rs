//! Which addresses programs may reach on the Mac's network, and the
//! addresses' forms for Linux programs and for the host.
//!
//! A program's internet sockets are the Mac's (see
//! [`InternetSocket`](crate::fs::InternetSocket)), so whatever the Mac can
//! reach, a program could. The exception is the Mac itself: what listens
//! there, such as a developer's database, often trusts whoever can connect.
//! So every address of the Mac's own is refused, not only `127.0.0.1`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::errno::Errno;
use crate::platform::{HostAddress, socklen};

/// `AF_INET` and `AF_INET6`, as Linux numbers them.
pub(crate) const AF_INET: u16 = 2;
pub(crate) const AF_INET6: u16 = 10;
/// The size of a `struct sockaddr_in`.
const SOCKADDR_IN: usize = 16;
/// The size of a `struct sockaddr_in6` without its scope, which Linux takes
/// too, and with it.
const SOCKADDR_IN6_SHORT: usize = 24;
const SOCKADDR_IN6: usize = 28;
/// How long the Mac's own addresses are remembered while sending datagrams.
/// Asking for them takes longer than sending one.
const REMEMBERED: Duration = Duration::from_secs(1);

/// The Mac's own addresses, as of some moment.
#[derive(Debug)]
struct Own {
    read: Instant,
    addresses: Vec<IpAddr>,
}

impl Own {
    fn now() -> Result<Self, Errno> {
        Ok(Self {
            read: Instant::now(),
            addresses: own_addresses()?,
        })
    }

    /// Whether they are still good enough at `now`.
    fn is_recent(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.read) < REMEMBERED
    }
}

/// The Mac's network, for programs to use.
#[derive(Debug, Default)]
pub struct Network {
    reachable: Vec<SocketAddr>,
    own: Mutex<Option<Own>>,
}

impl Network {
    /// The network without the Mac itself, but for the addresses in
    /// `reachable`.
    pub fn new(reachable: Vec<SocketAddr>) -> Self {
        Self {
            reachable: reachable.into_iter().map(plain).collect(),
            own: Mutex::default(),
        }
    }

    /// Whether a program may connect to `to`: `ECONNREFUSED`, as if nothing
    /// listened there, if it is the Mac's own.
    pub(crate) fn check_connect(&self, to: SocketAddr) -> Result<(), Errno> {
        *self.lock() = Some(Own::now()?);
        self.check_send(to)
    }

    /// Whether a program may send a datagram to `to`, as
    /// [`Network::check_connect`], but with the Mac's addresses as they were
    /// up to a second ago.
    pub(crate) fn check_send(&self, to: SocketAddr) -> Result<(), Errno> {
        let to = plain(to);
        if self.reachable.contains(&to) {
            return Ok(());
        }
        let mut own = self.lock();
        let own = match own.take_if(|own| own.is_recent(Instant::now())) {
            Some(recent) => own.insert(recent),
            None => own.insert(Own::now()?),
        };
        let address = to.ip();
        if address.is_loopback() || address.is_unspecified() || own.addresses.contains(&address) {
            Err(Errno::ECONNREFUSED)
        } else {
            Ok(())
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Own>> {
        self.own.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `address` as an IPv4 one if it only carries one, and without what a
/// link-local one says of its interface.
fn plain(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(plain_ip(address.ip()), address.port())
}

fn plain_ip(address: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = address else {
        return address;
    };
    let mut segments = v6.segments();
    // `::1` and `::` have the form of `::a.b.c.d` but are not.
    let embedded = segments[..6] == [0; 6] && segments[6] != 0;
    if let Some(v4) = v6.to_ipv4_mapped() {
        return v4.into();
    }
    if embedded {
        return v6.to_ipv4().map_or(address, IpAddr::from);
    }
    if v6.is_unicast_link_local() {
        // macOS keeps the interface's number here.
        segments[1] = 0;
    }
    Ipv6Addr::from(segments).into()
}

/// The addresses of the Mac's interfaces, in [`plain_ip`] form.
fn own_addresses() -> Result<Vec<IpAddr>, Errno> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid place for the list's address.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(Errno::last_host());
    }
    let mut addresses = Vec::new();
    let mut at = list;
    // SAFETY: the list is valid until freed, and ends with a null pointer.
    while let Some(interface) = unsafe { at.as_ref() } {
        addresses.extend(address_of(interface).map(|a| plain_ip(a.ip())));
        at = interface.ifa_next;
    }
    // SAFETY: from `getifaddrs`, and not used again.
    unsafe { libc::freeifaddrs(list) };
    Ok(addresses)
}

/// The internet address the host left in `address`, if it is one.
pub(crate) fn from_host(address: &libc::sockaddr_storage) -> Option<SocketAddr> {
    let at = std::ptr::from_ref(address);
    match i32::from(address.ss_family) {
        libc::AF_INET => {
            // SAFETY: the storage has room and alignment for any address,
            // and any bytes are a valid `sockaddr_in`.
            let v4 = unsafe { &*at.cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(v4.sin_port)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: as above, for a `sockaddr_in6`.
            let v6 = unsafe { &*at.cast::<libc::sockaddr_in6>() };
            Some(
                SocketAddrV6::new(
                    Ipv6Addr::from(v6.sin6_addr.s6_addr),
                    u16::from_be(v6.sin6_port),
                    u32::from_be(v6.sin6_flowinfo),
                    v6.sin6_scope_id,
                )
                .into(),
            )
        }
        _ => None,
    }
}

/// The address of `interface`, if it has one of the internet's.
fn address_of(interface: &libc::ifaddrs) -> Option<SocketAddr> {
    let address = std::ptr::NonNull::new(interface.ifa_addr)?;
    // SAFETY: an interface's address is a valid one of its family.
    let family = unsafe { address.as_ref() }.sa_family;
    let size = match i32::from(family) {
        libc::AF_INET => size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
        _ => return None,
    };
    // SAFETY: an all-zero `sockaddr_storage` is a valid value.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let to = (&raw mut storage).cast::<u8>();
    // SAFETY: an address of that family is `size` bytes, for which the
    // storage has room.
    unsafe { to.copy_from_nonoverlapping(address.as_ptr().cast(), size) };
    from_host(&storage)
}

fn family(value: i32) -> libc::sa_family_t {
    libc::sa_family_t::try_from(value).expect("small")
}

/// `address` for the host, and its size.
pub(crate) fn to_host(address: SocketAddr) -> HostAddress {
    // SAFETY: an all-zero `sockaddr_storage` is a valid value.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let at = &raw mut storage;
    let len = match address {
        SocketAddr::V4(address) => {
            // SAFETY: an all-zero `sockaddr_in` is a valid value.
            let mut v4: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            v4.sin_family = family(libc::AF_INET);
            v4.sin_port = address.port().to_be();
            v4.sin_addr.s_addr = u32::from(*address.ip()).to_be();
            // SAFETY: the storage has room and alignment for any address.
            unsafe { at.cast::<libc::sockaddr_in>().write(v4) };
            socklen(&v4)
        }
        SocketAddr::V6(address) => {
            // SAFETY: an all-zero `sockaddr_in6` is a valid value.
            let mut v6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            v6.sin6_family = family(libc::AF_INET6);
            v6.sin6_port = address.port().to_be();
            v6.sin6_flowinfo = address.flowinfo().to_be();
            v6.sin6_addr.s6_addr = address.ip().octets();
            v6.sin6_scope_id = address.scope_id();
            // SAFETY: as above.
            unsafe { at.cast::<libc::sockaddr_in6>().write(v6) };
            socklen(&v6)
        }
    };
    (storage, len)
}

/// `address` as a Linux program sees it: a `struct sockaddr_in` or
/// `sockaddr_in6`.
pub(crate) fn to_linux(address: SocketAddr) -> Vec<u8> {
    let port = address.port().to_be_bytes();
    match address {
        SocketAddr::V4(address) => {
            let mut raw = [&AF_INET.to_le_bytes()[..], &port, &address.ip().octets()].concat();
            raw.resize(SOCKADDR_IN, 0);
            raw
        }
        SocketAddr::V6(address) => [
            &AF_INET6.to_le_bytes()[..],
            &port,
            &address.flowinfo().to_be_bytes(),
            &address.ip().octets(),
            &address.scope_id().to_le_bytes(),
        ]
        .concat(),
    }
}

/// The address in `raw`, a program's `struct sockaddr_in` or, for a socket
/// that is `ipv6`, `sockaddr_in6`. An IPv6 socket for datagrams, which
/// `either` says, takes IPv4 addresses too.
pub(crate) fn from_linux(raw: &[u8], ipv6: bool, either: bool) -> Result<SocketAddr, Errno> {
    let family = u16::from_le_bytes(raw.get(..2).ok_or(Errno::EINVAL)?.try_into().expect("2"));
    let mapped = ipv6 && either && family == AF_INET;
    let least = if ipv6 && !mapped {
        SOCKADDR_IN6_SHORT
    } else {
        SOCKADDR_IN
    };
    if raw.len() < least {
        return Err(Errno::EINVAL);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let v4 = || Ipv4Addr::from(<[u8; 4]>::try_from(&raw[4..8]).expect("4 bytes"));
    let word = |at: usize| <[u8; 4]>::try_from(&raw[at..at + 4]).expect("4 bytes");
    if mapped {
        return Ok(SocketAddr::new(v4().to_ipv6_mapped().into(), port));
    }
    match (family, ipv6) {
        (AF_INET, false) => Ok(SocketAddr::new(v4().into(), port)),
        (AF_INET6, true) => {
            let ip = <[u8; 16]>::try_from(&raw[8..24]).expect("16 bytes");
            let scope = if raw.len() < SOCKADDR_IN6 {
                0
            } else {
                u32::from_le_bytes(word(24))
            };
            let flow = u32::from_be_bytes(word(4));
            Ok(SocketAddrV6::new(ip.into(), port, flow, scope).into())
        }
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    #[test]
    fn the_macs_own_addresses_are_refused_in_every_form() {
        let network = Network::default();
        for own in [
            "127.0.0.1:80",
            "127.1.2.3:80",
            "0.0.0.0:80",
            "[::1]:80",
            "[::]:80",
            "[::ffff:127.0.0.1]:80",
            "[::ffff:0.0.0.0]:80",
            "[::127.0.0.1]:80",
        ] {
            assert_eq!(network.check_connect(at(own)), Err(Errno::ECONNREFUSED));
            assert_eq!(network.check_send(at(own)), Err(Errno::ECONNREFUSED));
        }
        let own = own_addresses().unwrap();
        for loopback in ["127.0.0.1:0", "[::1]:0"] {
            assert!(own.contains(&at(loopback).ip()), "{loopback}");
        }
        for own in own {
            let own = SocketAddr::new(own, 80);
            assert_eq!(network.check_connect(own), Err(Errno::ECONNREFUSED));
        }
        // Addresses for documentation, which no machine has.
        for other in ["192.0.2.1:80", "[2001:db8::1]:80", "[::ffff:192.0.2.1]:80"] {
            assert_eq!(network.check_connect(at(other)), Ok(()));
            assert_eq!(network.check_send(at(other)), Ok(()));
        }
    }

    #[test]
    fn an_address_let_through_is_let_through_by_its_port() {
        let network = Network::new(vec![at("127.0.0.1:80"), at("[::ffff:127.0.0.1]:81")]);
        for through in ["127.0.0.1:80", "127.0.0.1:81", "[::ffff:127.0.0.1]:80"] {
            assert_eq!(network.check_connect(at(through)), Ok(()));
        }
        for refused in ["127.0.0.1:82", "127.0.0.2:80", "[::1]:80"] {
            let refused = network.check_connect(at(refused));
            assert_eq!(refused, Err(Errno::ECONNREFUSED));
        }
    }

    #[test]
    fn datagrams_use_the_addresses_of_a_moment_ago_and_connections_do_not() {
        let network = Network::default();
        let (was_own, port) = (at("192.0.2.1:80"), 80);
        let plant = |read| {
            *network.lock() = Some(Own {
                read,
                addresses: vec![was_own.ip()],
            });
        };
        let now = Instant::now();
        // Far enough ahead that the test's own speed does not matter.
        plant(now + Duration::from_secs(60));
        assert_eq!(network.check_send(was_own), Err(Errno::ECONNREFUSED));
        assert_eq!(network.check_send(was_own), Err(Errno::ECONNREFUSED));
        assert_eq!(network.check_connect(was_own), Ok(()));
        assert_eq!(network.check_send(was_own), Ok(()), "and remembered");
        plant(now.checked_sub(REMEMBERED).unwrap());
        assert_eq!(network.check_send(was_own), Ok(()), "too old");

        let own = Own {
            read: now,
            addresses: Vec::new(),
        };
        assert!(own.is_recent(now + REMEMBERED / 2));
        assert!(!own.is_recent(now + REMEMBERED));
        assert_eq!(was_own.port(), port);
    }

    #[test]
    fn link_local_addresses_compare_without_their_interface() {
        let ip = |s: &str| plain_ip(s.parse().unwrap());
        assert_eq!(ip("fe80:4::1"), ip("fe80::1"));
        assert_ne!(ip("fe80::2"), ip("fe80::1"));
        assert_ne!(ip("2001:db8::1"), ip("2001::1"));
        assert_eq!(ip("::1"), "::1".parse::<IpAddr>().unwrap());
        assert_eq!(ip("::"), "::".parse::<IpAddr>().unwrap());
        assert_eq!(ip("::9:1:2"), "::9:1:2".parse::<IpAddr>().unwrap());
        assert_eq!(ip("::1.2.3.4"), "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn addresses_keep_their_parts_both_ways() {
        let v4 = at("192.0.2.1:258");
        let raw = [2, 0, 1, 2, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(to_linux(v4), raw);
        assert_eq!(from_linux(&raw, false, false), Ok(v4));
        let v6 = SocketAddrV6::new("2001:db8::7".parse().unwrap(), 258, 0x0102_0304, 5);
        let mut raw = vec![10, 0, 1, 2, 1, 2, 3, 4];
        raw.extend(v6.ip().octets());
        raw.extend([5, 0, 0, 0]);
        assert_eq!(to_linux(v6.into()), raw);
        assert_eq!(from_linux(&raw, true, false), Ok(v6.into()));
        for address in [v4, v6.into()] {
            let (host, size) = to_host(address);
            assert!(size as usize <= size_of_val(&host));
            assert_eq!(from_host(&host), Some(address));
        }
        // SAFETY: an all-zero `sockaddr_storage` is a valid value.
        assert_eq!(from_host(&unsafe { std::mem::zeroed() }), None);
        // Without its scope, as old programs have it.
        let short = SocketAddrV6::new(*v6.ip(), 258, 0x0102_0304, 0);
        assert_eq!(from_linux(&raw[..24], true, false), Ok(short.into()));
        assert_eq!(from_linux(&raw[..27], true, false), Ok(short.into()));
    }

    #[test]
    fn addresses_of_the_wrong_size_or_family() {
        let v4 = to_linux(at("192.0.2.1:7"));
        let v6 = to_linux(at("[2001:db8::1]:7"));
        let cases = [
            (&v4[..1], false, Errno::EINVAL),
            (&v4[..15], false, Errno::EINVAL),
            (&v6[..23], true, Errno::EINVAL),
            (&v4[..], true, Errno::EINVAL),
            (&v6[..], false, Errno::EAFNOSUPPORT),
        ];
        for (raw, ipv6, errno) in cases {
            assert_eq!(from_linux(raw, ipv6, false), Err(errno), "{raw:?}");
        }
        let mut long = v4.clone();
        long.resize(28, 0);
        assert_eq!(from_linux(&long, true, false), Err(Errno::EAFNOSUPPORT));
        // An IPv6 socket for datagrams takes an IPv4 address.
        let mapped = at("[::ffff:192.0.2.1]:7");
        assert_eq!(from_linux(&v4, true, true), Ok(mapped));
        assert_eq!(from_linux(&v4[..15], true, true), Err(Errno::EINVAL));
        assert_eq!(from_linux(&v4, false, true), Ok(at("192.0.2.1:7")));
    }
}
