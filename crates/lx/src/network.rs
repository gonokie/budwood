//! Which addresses programs may reach on the Mac's network, and the
//! addresses' forms for Linux programs and for the host.
//!
//! A program's internet sockets are the Mac's (see
//! [`InternetSocket`](crate::fs::InternetSocket)), so whatever the Mac can
//! reach, a program could. The exception is the Mac itself: what listens
//! there, such as a developer's database, often trusts whoever can connect.
//! So every address of the Mac's own is refused. `127.0.0.1` leads to other
//! programs instead (see [`Loopback`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::bpf::Map;
use crate::errno::Errno;
use crate::fs::{Loopback, among_programs};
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
/// How many user IDs each user of the device has (`AID_USER_OFFSET`).
const PER_USER: u32 = 100_000;
/// `BPF_PERMISSION_INTERNET`.
const INTERNET: u8 = 4;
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

/// Where an address leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Outside, through the Mac.
    Mac(SocketAddr),
    /// To another program, at this address in plain form.
    Program(SocketAddr),
}

/// The Mac's network, for programs to use.
#[derive(Debug, Default)]
pub struct Network {
    reachable: Vec<SocketAddr>,
    /// What Android lets each of its users do, by user ID.
    permissions: Option<Arc<Map>>,
    own: Mutex<Option<Own>>,
    loopback: Arc<Loopback>,
}

impl Network {
    /// The network without the Mac itself, but for the addresses in
    /// `reachable`.
    pub fn new(reachable: Vec<SocketAddr>) -> Self {
        Self {
            reachable: reachable.into_iter().map(plain).collect(),
            permissions: None,
            own: Mutex::default(),
            loopback: Arc::default(),
        }
    }

    /// The network for those whom `permissions` lets have it, which is
    /// Android's `map_netd_uid_permission_map`.
    #[must_use]
    pub fn with_permissions(mut self, permissions: Arc<Map>) -> Self {
        self.permissions = Some(permissions);
        self
    }

    /// Whether user `uid` may have internet sockets, as the program in
    /// Android's kernel decides: an app has the same permissions for each of
    /// the device's users, and who is not in the map may.
    pub(crate) fn lets(&self, uid: u32) -> bool {
        let app = (uid % PER_USER).to_le_bytes();
        let map = self.permissions.as_ref();
        let permissions = map.and_then(|map| map.lookup(&app).ok());
        permissions.is_none_or(|bits| bits[0] & INTERNET != 0)
    }

    /// What programs send each other.
    pub(crate) fn loopback(&self) -> &Arc<Loopback> {
        &self.loopback
    }

    /// Where a connection to `to` leads: `ECONNREFUSED`, as if nothing
    /// listened there, if that is the Mac itself.
    pub(crate) fn route(&self, to: SocketAddr) -> Result<Route, Errno> {
        *self.lock() = None;
        self.route_datagram(to)
    }

    /// Where a datagram to `to` leads, as [`Network::route`], but with the
    /// Mac's addresses as they were up to a second ago.
    pub(crate) fn route_datagram(&self, to: SocketAddr) -> Result<Route, Errno> {
        let at = plain(to);
        if self.reachable.contains(&at) {
            return Ok(Route::Mac(to));
        }
        if let Some(address) = among_programs(at.ip()) {
            return Ok(Route::Program(SocketAddr::new(address, at.port())));
        }
        let mut own = self.lock();
        let own = match own.take_if(|own| own.is_recent(Instant::now())) {
            Some(recent) => own.insert(recent),
            None => own.insert(Own::now()?),
        };
        if own.addresses.contains(&at.ip()) {
            Err(Errno::ECONNREFUSED)
        } else {
            Ok(Route::Mac(to))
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

pub(crate) fn plain_ip(address: IpAddr) -> IpAddr {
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

/// Whether a machine with addresses `own` has IPv6 on its network, as one
/// that is not only for the machine or the link says.
pub(crate) fn has_ipv6(own: &[IpAddr]) -> bool {
    own.iter().any(|address| match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local(),
    })
}

/// The addresses of the Mac's interfaces, in [`plain_ip`] form.
pub(crate) fn own_addresses() -> Result<Vec<IpAddr>, Errno> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid place for the list's address.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(Errno::last_host());
    }
    let mut addresses = Vec::new();
    let mut at = list;
    // SAFETY: the list is valid until freed, and ends with a null pointer.
    while let Some(interface) = unsafe { at.as_ref() } {
        if let Some(address) = NonNull::new(interface.ifa_addr) {
            // SAFETY: an interface's address is a valid one of its family.
            let address = unsafe { address_at(address) };
            addresses.extend(address.map(|address| plain_ip(address.ip())));
        }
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

/// The address at `address`, if it is one of the internet's.
///
/// # Safety
///
/// `address` must be a valid address of its family.
pub unsafe fn address_at(address: NonNull<libc::sockaddr>) -> Option<SocketAddr> {
    // SAFETY: as the caller promises.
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
pub fn to_host(address: SocketAddr) -> HostAddress {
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
pub fn to_linux(address: SocketAddr) -> Vec<u8> {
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
    fn loopback_leads_to_programs_and_the_macs_own_addresses_nowhere() {
        let network = Network::default();
        for (to, led) in [
            ("127.0.0.1:80", "127.0.0.1:80"),
            ("127.1.2.3:80", "127.1.2.3:80"),
            ("0.0.0.0:80", "127.0.0.1:80"),
            ("10.0.2.15:80", "10.0.2.15:80"),
            ("[::1]:80", "[::1]:80"),
            ("[::]:80", "[::1]:80"),
            ("[fd00::15]:80", "[fd00::15]:80"),
            ("[::ffff:127.0.0.1]:80", "127.0.0.1:80"),
            ("[::ffff:0.0.0.0]:80", "127.0.0.1:80"),
            ("[::127.0.0.1]:80", "127.0.0.1:80"),
        ] {
            let led = Ok(Route::Program(at(led)));
            assert_eq!(network.route(at(to)), led);
            assert_eq!(network.route_datagram(at(to)), led);
        }
        let own = own_addresses().unwrap();
        for loopback in ["127.0.0.1:0", "[::1]:0"] {
            assert!(own.contains(&at(loopback).ip()), "{loopback}");
        }
        for own in own.into_iter().filter(|own| !own.is_loopback()) {
            let own = SocketAddr::new(own, 80);
            assert_eq!(network.route(own), Err(Errno::ECONNREFUSED));
            assert_eq!(network.route_datagram(own), Err(Errno::ECONNREFUSED));
        }
        // Addresses for documentation, which no machine has.
        for other in ["192.0.2.1:80", "[2001:db8::1]:80", "[::ffff:192.0.2.1]:80"] {
            let led = Ok(Route::Mac(at(other)));
            assert_eq!(network.route(at(other)), led);
            assert_eq!(network.route_datagram(at(other)), led);
        }
    }

    #[test]
    fn ipv6_on_the_network_shows_in_the_addresses() {
        let has = |own: &[&str]| {
            let own: Vec<IpAddr> = own.iter().map(|own| own.parse().unwrap()).collect();
            has_ipv6(&own)
        };
        assert!(!has(&["127.0.0.1", "192.0.2.1", "::1", "fe80::1"]));
        assert!(has(&["::1", "2001:db8::1"]));
    }

    #[test]
    fn an_address_let_through_is_let_through_by_its_port() {
        let network = Network::new(vec![at("127.0.0.1:80"), at("[::ffff:127.0.0.1]:81")]);
        for through in ["127.0.0.1:80", "127.0.0.1:81", "[::ffff:127.0.0.1]:80"] {
            let through = at(through);
            assert_eq!(network.route(through), Ok(Route::Mac(through)));
        }
        for not in ["127.0.0.1:82", "127.0.0.2:80", "[::1]:80"] {
            let led = network.route(at(not));
            assert_eq!(led, Ok(Route::Program(at(not))));
        }
    }

    #[test]
    fn datagrams_use_the_addresses_of_a_moment_ago_and_connections_do_not() {
        let network = Network::default();
        let (was_own, port) = (at("192.0.2.1:80"), 80);
        let led = Ok(Route::Mac(was_own));
        let plant = |read| {
            *network.lock() = Some(Own {
                read,
                addresses: vec![was_own.ip()],
            });
        };
        let now = Instant::now();
        // Far enough ahead that the test's own speed does not matter.
        plant(now + Duration::from_secs(60));
        assert_eq!(network.route_datagram(was_own), Err(Errno::ECONNREFUSED));
        assert_eq!(network.route_datagram(was_own), Err(Errno::ECONNREFUSED));
        assert_eq!(network.route(was_own), led);
        assert_eq!(network.route_datagram(was_own), led, "and remembered");
        plant(now.checked_sub(REMEMBERED).unwrap());
        assert_eq!(network.route_datagram(was_own), led, "too old");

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
