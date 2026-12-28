//! Netlink's route sockets, for what `getifaddrs` asks them: which network
//! interfaces there are, and their addresses.
//!
//! Programs are told of two, which are made up: loopback, and one network.
//! The Mac's own say too much about it, and come and go. Whatever else a
//! program asks, or wants changed, is refused.
//!
//! A request is answered at once, within the send: the answers wait to be
//! received, all to one request in one datagram.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::loopback::{OWN_V4, OWN_V6, lock};
use super::socket::{Received, Timeouts, next_ino};
use crate::errno::Errno;
use crate::network::{has_ipv6, to_linux};
use crate::wait::{WaitQueue, Waiter, events};

/// `AF_NETLINK`.
pub const AF_NETLINK: u16 = 16;
/// A message's header (`struct nlmsghdr`): its length with the header, its
/// type, flags, sequence number and the port of who asked.
const HEADER: usize = 16;
/// Types of message.
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
/// The size of a `struct ifinfomsg`, and its interface's name after it.
const IFINFOMSG: usize = 16;
const IFLA_IFNAME: u16 = 3;
/// Flags of a message.
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
/// What an interface is and does (`IFF_*`): up, running and with a carrier,
/// and that it is loopback, or can broadcast and multicast.
const UP: u32 = 0x1_0041;
const LOOPBACK: u32 = 0x8;
const BROADCAST: u32 = 0x1002;
/// How far an address reaches: everywhere, or this machine.
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_HOST: u8 = 254;
/// `IFA_F_PERMANENT`.
const PERMANENT: u8 = 0x80;
/// `IF_OPER_UNKNOWN`, which loopback says, and `IF_OPER_UP`.
const OPER_UNKNOWN: u8 = 0;
const OPER_UP: u8 = 6;

/// The size of a `struct ifreq`: an interface's name, and what is asked.
pub const IFREQ: usize = 40;
const IFNAMSIZ: usize = 16;
/// What an `ioctl` on any socket asks of an interface.
const SIOCGIFNAME: u64 = 0x8910;
/// Lists IPv4 interfaces (`SIOCGIFCONF`).
pub const SIOCGIFCONF: u64 = 0x8912;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFBRDADDR: u64 = 0x8919;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFMTU: u64 = 0x8921;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGIFTXQLEN: u64 = 0x8942;
/// The wireless protocol, which only a Wi-Fi interface has.
const SIOCGIWNAME: u64 = 0x8b01;
/// How many packets wait to be sent, at most, as Linux has it.
const QUEUE: u32 = 1000;

/// A network interface.
#[derive(Debug, Clone, Copy)]
struct Interface {
    index: u32,
    name: &'static str,
    /// `ARPHRD_*`.
    kind: u16,
    flags: u32,
    mtu: u32,
    operation: u8,
    hardware: [u8; 6],
    broadcast: [u8; 6],
}

/// The interfaces there are.
const INTERFACES: [Interface; 2] = [
    Interface {
        index: 1,
        name: "lo",
        kind: 772,
        flags: UP + LOOPBACK,
        mtu: 65536,
        operation: OPER_UNKNOWN,
        hardware: [0; 6],
        broadcast: [0; 6],
    },
    Interface {
        index: 2,
        name: "eth0",
        kind: 1,
        flags: UP + BROADCAST,
        mtu: 1500,
        operation: OPER_UP,
        // What Android tells apps that ask for a device's own.
        hardware: [2, 0, 0, 0, 0, 0],
        broadcast: [0xff; 6],
    },
];

/// The interfaces' addresses, each with its interface's index and the size of
/// its network's prefix. There is an IPv6 one on the network if `ipv6`.
fn addresses(ipv6: bool) -> Vec<(u32, IpAddr, u8)> {
    let mut all = vec![
        (1, Ipv4Addr::LOCALHOST.into(), 8),
        (1, Ipv6Addr::LOCALHOST.into(), 128),
        (2, OWN_V4.into(), 24),
    ];
    if ipv6 {
        all.push((2, OWN_V6.into(), 64));
    }
    all
}

/// Adds attribute `kind` to a message.
fn put(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let size = u16::try_from(4 + value.len()).expect("small");
    message.extend_from_slice(&size.to_le_bytes());
    message.extend_from_slice(&kind.to_le_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

impl Interface {
    /// It as the body of an `RTM_NEWLINK` message.
    fn describe(&self) -> Vec<u8> {
        // `struct ifinfomsg`, whose last field says that all flags count.
        let mut message = vec![0, 0];
        message.extend_from_slice(&self.kind.to_le_bytes());
        for word in [self.index, self.flags, u32::MAX] {
            message.extend_from_slice(&word.to_le_bytes());
        }
        put(&mut message, 1, &self.hardware); // IFLA_ADDRESS
        put(&mut message, 2, &self.broadcast); // IFLA_BROADCAST
        put(&mut message, IFLA_IFNAME, &c_string(self.name));
        put(&mut message, 4, &self.mtu.to_le_bytes()); // IFLA_MTU
        put(&mut message, 16, &[self.operation]); // IFLA_OPERSTATE
        message
    }
}

/// Whether `ioctl` request `request` is one of those about an interface.
pub fn asks_of_interface(request: u64) -> bool {
    matches!(
        request,
        SIOCGIFNAME
            | SIOCGIFFLAGS
            | SIOCGIFADDR
            | SIOCGIFBRDADDR
            | SIOCGIFNETMASK
            | SIOCGIFMTU
            | SIOCGIFHWADDR
            | SIOCGIFINDEX
            | SIOCGIFTXQLEN
            | SIOCGIWNAME
    )
}

/// Answers `request`, one of those, in `ifreq`: `ENODEV` if there is no
/// interface of that name, or of that index for `SIOCGIFNAME`.
pub fn ask_interface(request: u64, ifreq: &mut [u8; IFREQ]) -> Result<(), Errno> {
    let (name, value) = ifreq.split_at_mut(IFNAMSIZ);
    let index = u32::from_le_bytes(value[..4].try_into().expect("4 bytes"));
    let interface = INTERFACES.iter().find(|interface| {
        if request == SIOCGIFNAME {
            interface.index == index
        } else {
            name.starts_with(&c_string(interface.name))
        }
    });
    let interface = interface.ok_or(Errno::ENODEV)?;
    if request == SIOCGIWNAME {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut addresses = addresses(false).into_iter();
    let v4 = addresses.find_map(|(index, address, prefix)| match address {
        IpAddr::V4(v4) if index == interface.index => Some((v4, prefix)),
        _ => None,
    });
    let (own, prefix) = v4.expect("each has one");
    let internet = |address: Ipv4Addr| to_linux(SocketAddr::new(address.into(), 0));
    let answer = match request {
        SIOCGIFNAME => {
            let own = c_string(interface.name);
            name.fill(0);
            name[..own.len()].copy_from_slice(&own);
            return Ok(());
        }
        // Only the low half, which is all there was at first.
        SIOCGIFFLAGS => interface.flags.to_le_bytes()[..2].to_vec(),
        SIOCGIFADDR => internet(own),
        SIOCGIFBRDADDR if own.is_loopback() => internet(Ipv4Addr::UNSPECIFIED),
        SIOCGIFBRDADDR => internet(broadcast(own, prefix)),
        SIOCGIFNETMASK => internet(Ipv4Addr::from(!host_bits(prefix))),
        SIOCGIFMTU => interface.mtu.to_le_bytes().to_vec(),
        SIOCGIFHWADDR => [&interface.kind.to_le_bytes()[..], &interface.hardware].concat(),
        SIOCGIFINDEX => interface.index.to_le_bytes().to_vec(),
        _ => QUEUE.to_le_bytes().to_vec(),
    };
    value[..answer.len()].copy_from_slice(&answer);
    Ok(())
}

/// Every IPv4 interface entry as a `struct ifreq` for `SIOCGIFCONF`.
pub fn interface_addresses() -> Vec<[u8; IFREQ]> {
    INTERFACES
        .iter()
        .map(|interface| {
            let mut ifreq = [0u8; IFREQ];
            let name = c_string(interface.name);
            ifreq[..name.len()].copy_from_slice(&name);
            ask_interface(SIOCGIFADDR, &mut ifreq).expect("known interface");
            ifreq
        })
        .collect()
}

/// The bits of an IPv4 address after its network's prefix.
fn host_bits(prefix: u8) -> u32 {
    u32::MAX.checked_shr(prefix.into()).unwrap_or(0)
}

/// The address of everyone on the network of `address`.
fn broadcast(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(address) | host_bits(prefix))
}

fn c_string(text: &str) -> Vec<u8> {
    [text.as_bytes(), &[0]].concat()
}

/// `address` of interface `index` as the body of an `RTM_NEWADDR` message.
fn describe_address((index, address, prefix): (u32, IpAddr, u8)) -> Vec<u8> {
    let scope = if address.is_loopback() {
        RT_SCOPE_HOST
    } else {
        RT_SCOPE_UNIVERSE
    };
    let family = if address.is_ipv4() { 2 } else { 10 };
    // `struct ifaddrmsg`.
    let mut message = vec![family, prefix, PERMANENT, scope];
    message.extend_from_slice(&index.to_le_bytes());
    match address {
        IpAddr::V4(v4) => {
            put(&mut message, 1, &v4.octets()); // IFA_ADDRESS
            put(&mut message, 2, &v4.octets()); // IFA_LOCAL
            if !address.is_loopback() {
                put(&mut message, 4, &broadcast(v4, prefix).octets()); // IFA_BROADCAST
            }
            let interface = INTERFACES.iter().find(|one| one.index == index);
            let name = interface.expect("an address has one").name;
            put(&mut message, 3, &c_string(name)); // IFA_LABEL
        }
        IpAddr::V6(v6) => put(&mut message, 1, &v6.octets()),
    }
    message
}

/// A request in what a program sent.
#[derive(Debug, Clone, Copy)]
struct Request<'a> {
    header: &'a [u8],
    kind: u16,
    flags: u16,
    sequence: [u8; 4],
    body: &'a [u8],
}

impl<'a> Request<'a> {
    /// The first request in `data`, and what follows it.
    fn first(data: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let header = data.get(..HEADER)?;
        let half = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
        let size = u32::from_le_bytes(header[..4].try_into().expect("4 bytes")) as usize;
        let body = data.get(HEADER..size)?;
        let request = Self {
            header,
            kind: half(4),
            flags: half(6),
            sequence: header[8..12].try_into().expect("4 bytes"),
            body,
        };
        let next = size.next_multiple_of(4).min(data.len());
        Some((request, &data[next..]))
    }

    /// The family asked for, or 0 for all.
    fn family(&self) -> u8 {
        self.body.first().copied().unwrap_or(0)
    }

    /// The one interface asked for, by its index or else by its name.
    fn interface(&self) -> Option<&'static Interface> {
        let index = self.body.get(4..8)?;
        let mut left = self.body.get(IFINFOMSG..)?;
        let mut name = None;
        while let Some(&[a, b, c, d]) = left.first_chunk() {
            let size = usize::from(u16::from_le_bytes([a, b]));
            let value = left.get(4..size)?;
            if u16::from_le_bytes([c, d]) == IFLA_IFNAME {
                name = Some(value);
            }
            left = left.get(size.next_multiple_of(4)..).unwrap_or(&[]);
        }
        INTERFACES.iter().find(|interface| {
            interface.index.to_le_bytes() == index
                || name.is_some_and(|name| name.starts_with(&c_string(interface.name)))
        })
    }

    /// The answer, for the program at `port`.
    fn answer(&self, port: u32, ipv6: bool) -> Vec<u8> {
        let mut answer = Vec::new();
        let mut add = |kind: u16, flags: u16, body: &[u8]| {
            let size = u32::try_from(HEADER + body.len()).expect("small");
            answer.extend_from_slice(&size.to_le_bytes());
            answer.extend_from_slice(&kind.to_le_bytes());
            answer.extend_from_slice(&flags.to_le_bytes());
            answer.extend_from_slice(&self.sequence);
            answer.extend_from_slice(&port.to_le_bytes());
            answer.extend_from_slice(body);
        };
        let everything = self.flags & NLM_F_DUMP == NLM_F_DUMP;
        match (self.kind, self.interface()) {
            (RTM_GETLINK, _) if everything => {
                for interface in INTERFACES {
                    add(RTM_NEWLINK, NLM_F_MULTI, &interface.describe());
                }
            }
            (RTM_GETLINK, Some(interface)) => {
                add(RTM_NEWLINK, 0, &interface.describe());
                return answer;
            }
            (RTM_GETADDR, _) if everything => {
                for address in addresses(ipv6) {
                    let body = describe_address(address);
                    if [0, body[0]].contains(&self.family()) {
                        add(RTM_NEWADDR, NLM_F_MULTI, &body);
                    }
                }
            }
            (kind, _) => {
                // Types come in fours: new, delete, get and set.
                let errno = if kind == RTM_GETLINK {
                    Errno::ENODEV
                } else if kind % 4 == 2 {
                    Errno::EOPNOTSUPP
                } else {
                    Errno::EPERM
                };
                let body = [&(-errno.get()).to_le_bytes(), self.header].concat();
                add(NLMSG_ERROR, 0, &body);
                return answer;
            }
        }
        add(NLMSG_DONE, NLM_F_MULTI, &[0; 4]);
        answer
    }
}

/// `struct sockaddr_nl` for `port`: 0 is the kernel.
fn address(port: u32) -> Vec<u8> {
    let mut raw = AF_NETLINK.to_le_bytes().to_vec();
    raw.extend_from_slice(&[0; 2]);
    raw.extend_from_slice(&port.to_le_bytes());
    raw.extend_from_slice(&[0; 4]);
    raw
}

/// A `NETLINK_ROUTE` socket.
#[derive(Debug)]
pub struct RouteSocket {
    ino: u64,
    /// Its own address, which is its process's ID unless it chose another.
    port: Mutex<u32>,
    timeouts: Timeouts,
    answers: Mutex<VecDeque<Vec<u8>>>,
    queue: Mutex<WaitQueue>,
}

impl RouteSocket {
    /// A new socket, of process `pid`.
    pub fn new(pid: u32) -> Self {
        Self {
            ino: next_ino(),
            port: Mutex::new(pid),
            timeouts: Timeouts::default(),
            answers: Mutex::default(),
            queue: Mutex::default(),
        }
    }

    /// Its inode number, from the same count as other sockets'.
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// Its own address, or the kernel's if `peer`.
    pub fn address(&self, peer: bool) -> Vec<u8> {
        address(if peer { 0 } else { *lock(&self.port) })
    }

    /// Gives it the address `raw`, a `struct sockaddr_nl`. The groups of
    /// changes it may ask for have nothing to tell.
    pub fn bind(&self, raw: &[u8]) -> Result<(), Errno> {
        if raw.len() < address(0).len() || raw[..2] != AF_NETLINK.to_le_bytes() {
            return Err(Errno::EINVAL);
        }
        let port = u32::from_le_bytes(raw[4..8].try_into().expect("4 bytes"));
        if port != 0 {
            *lock(&self.port) = port;
        }
        Ok(())
    }

    /// How long receiving and sending may wait, if not forever.
    pub fn timeouts(&self) -> (Option<Duration>, Option<Duration>) {
        self.timeouts.get()
    }

    /// Changes one of them: receiving's if `receive`.
    pub fn set_timeout(&self, receive: bool, timeout: Option<Duration>) {
        self.timeouts.set(receive, timeout);
    }

    /// Takes the requests in `data` and answers them, on a Mac with
    /// addresses `own`.
    pub fn send(&self, data: &[u8], own: &[IpAddr]) -> usize {
        let ipv6 = has_ipv6(own);
        let port = *lock(&self.port);
        let mut left = data;
        while let Some((request, next)) = Request::first(left) {
            left = next;
            if request.flags & NLM_F_REQUEST != 0 {
                let answer = request.answer(port, ipv6);
                lock(&self.answers).push_back(answer);
                lock(&self.queue).notify(events::IN + events::RDNORM);
            }
        }
        data.len()
    }

    /// Receives the next datagram, cut to `room` bytes, leaving it there if
    /// `peek`.
    pub fn recv(&self, room: usize, peek: bool) -> Result<Received, Errno> {
        let mut answers = lock(&self.answers);
        let mut data = answers.front().ok_or(Errno::EAGAIN)?.clone();
        if !peek {
            answers.pop_front();
        }
        let size = data.len();
        data.truncate(room);
        Ok(Received {
            data,
            size,
            address: address(0),
            ..Received::default()
        })
    }

    /// Its readiness.
    pub fn poll(&self) -> u32 {
        let writable = events::OUT + events::WRNORM;
        if lock(&self.answers).is_empty() {
            writable
        } else {
            writable + events::IN + events::RDNORM
        }
    }

    /// Wakes `waiter` when any of `wanted` happens, or at once if one
    /// already has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.watch(waiter, wanted);
        if self.poll() & events::watched(wanted) != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` happens from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        lock(&self.queue).add(waiter, events::watched(wanted));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    const ASKS: u16 = NLM_F_REQUEST + NLM_F_DUMP;

    /// A request with sequence number 7.
    fn request(kind: u16, flags: u16, family: u8) -> Vec<u8> {
        let mut raw = 17u32.to_le_bytes().to_vec();
        raw.extend_from_slice(&kind.to_le_bytes());
        raw.extend_from_slice(&flags.to_le_bytes());
        raw.extend_from_slice(&7u32.to_le_bytes());
        raw.extend_from_slice(&[0; 4]);
        raw.push(family);
        raw
    }

    /// The messages in `raw`: their types, flags and bodies.
    fn messages(mut raw: &[u8], port: u32) -> Vec<(u16, u16, Vec<u8>)> {
        let mut all = Vec::new();
        while !raw.is_empty() {
            let half = |at: usize| u16::from_le_bytes([raw[at], raw[at + 1]]);
            let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
            assert_eq!((word(8), word(12)), (7, port), "sequence and port");
            let size = word(0) as usize;
            assert_eq!(size % 4, 0);
            all.push((half(4), half(6), raw[HEADER..size].to_vec()));
            raw = &raw[size..];
        }
        all
    }

    /// The attributes after the `fixed` first bytes of a message.
    fn attributes(body: &[u8], fixed: usize) -> Vec<(u16, Vec<u8>)> {
        let (mut left, mut all) = (&body[fixed..], Vec::new());
        while !left.is_empty() {
            let half = |at: usize| u16::from_le_bytes([left[at], left[at + 1]]);
            let size = usize::from(half(0));
            all.push((half(2), left[4..size].to_vec()));
            left = &left[size.next_multiple_of(4)..];
        }
        all
    }

    fn ask(data: &[u8], ipv6: bool) -> Vec<(u16, u16, Vec<u8>)> {
        let socket = RouteSocket::new(42);
        let own: &[IpAddr] = if ipv6 {
            &["2001:db8::1".parse().unwrap()]
        } else {
            &[]
        };
        assert_eq!(socket.send(data, own), data.len());
        messages(&socket.recv(8192, false).unwrap().data, 42)
    }

    #[test]
    fn there_are_two_interfaces() {
        let answer = ask(&request(RTM_GETLINK, ASKS, 0), false);
        let kinds: Vec<_> = answer.iter().map(|one| (one.0, one.1)).collect();
        let link = (RTM_NEWLINK, NLM_F_MULTI);
        assert_eq!(kinds, [link, link, (NLMSG_DONE, NLM_F_MULTI)]);
        // Up, running, with a carrier, and loopback or broadcast and
        // multicast.
        let expected = [
            (772u16, 1u32, 0x1_0049u32, "lo\0", 65536u32, 0, [0; 6]),
            (1, 2, 0x1_1043, "eth0\0", 1500, 6, [2, 0, 0, 0, 0, 0]),
        ];
        for ((_, _, body), interface) in answer.iter().zip(expected) {
            let (kind, index, flags, name, mtu, operation, hardware) = interface;
            let mut fixed = vec![0, 0];
            fixed.extend_from_slice(&kind.to_le_bytes());
            fixed.extend_from_slice(&index.to_le_bytes());
            fixed.extend_from_slice(&flags.to_le_bytes());
            fixed.extend_from_slice(&[0xff; 4]);
            assert_eq!(body[..16], fixed);
            let broadcast = if index == 1 { [0; 6] } else { [0xff; 6] };
            let attributes = attributes(body, 16);
            assert_eq!(
                attributes,
                [
                    (1, hardware.to_vec()),
                    (2, broadcast.to_vec()),
                    (3, name.as_bytes().to_vec()),
                    (4, mtu.to_le_bytes().to_vec()),
                    (16, vec![operation]),
                ]
            );
        }
    }

    #[test]
    fn their_addresses_are_made_up() {
        let told = |family, ipv6| -> Vec<String> {
            let answer = ask(&request(RTM_GETADDR, ASKS, family), ipv6);
            let (done, all) = answer.split_last().unwrap();
            assert_eq!(done.0, NLMSG_DONE);
            all.iter()
                .map(|(kind, flags, body)| {
                    assert_eq!((*kind, *flags), (RTM_NEWADDR, NLM_F_MULTI));
                    assert_eq!(body[2], 0x80, "permanent");
                    let index = u32::from_le_bytes(body[4..8].try_into().unwrap());
                    let attributes = attributes(body, 8);
                    let ip = |kind| {
                        let found = attributes.iter().find(|one| one.0 == kind);
                        found.map(|(_, raw)| match raw.len() {
                            4 => IpAddr::from(<[u8; 4]>::try_from(&raw[..]).unwrap()),
                            _ => IpAddr::from(<[u8; 16]>::try_from(&raw[..]).unwrap()),
                        })
                    };
                    let address = ip(1).unwrap();
                    if address.is_ipv4() {
                        assert_eq!(ip(2), Some(address), "the local one");
                        let name = if index == 1 { "lo\0" } else { "eth0\0" };
                        let label = (3, name.as_bytes().to_vec());
                        assert!(attributes.contains(&label));
                    }
                    let broadcast = ip(4).map(|to| format!(" to {to}"));
                    let broadcast = broadcast.unwrap_or_default();
                    format!("{index} {address}/{} {}{broadcast}", body[1], body[3])
                })
                .collect()
        };
        let v4 = ["1 127.0.0.1/8 254", "2 10.0.2.15/24 0 to 10.0.2.255"];
        let v6 = ["1 ::1/128 254", "2 fd00::15/64 0"];
        assert_eq!(told(2, true), v4);
        assert_eq!(told(10, true), v6);
        assert_eq!(told(10, false), v6[..1]);
        assert_eq!(told(0, true), [v4[0], v6[0], v4[1], v6[1]]);
        assert_eq!(told(7, true), [""; 0]);
    }

    #[test]
    fn nothing_else_is_answered_or_changed() {
        // RTM_NEWLINK, RTM_DELADDR, RTM_SETLINK, and RTM_GETROUTE; and one
        // interface alone.
        for (kind, flags, errno) in [
            (16, NLM_F_REQUEST, -1),
            (21, NLM_F_REQUEST, -1),
            (19, NLM_F_REQUEST, -1),
            (26, ASKS, -95),
            (RTM_GETLINK, NLM_F_REQUEST, -19),
            (RTM_GETADDR, NLM_F_REQUEST + 0x100, -95),
        ] {
            let request = request(kind, flags, 0);
            let answer = ask(&request, true);
            let mut body = i32::to_le_bytes(errno).to_vec();
            body.extend_from_slice(&request[..HEADER]);
            assert_eq!(answer, [(NLMSG_ERROR, 0, body)], "{kind}");
        }
    }

    #[test]
    fn one_interface_by_index_or_name() {
        let ask = |index: u32, attributes: &[(u16, &str)]| {
            let mut raw = request(RTM_GETLINK, NLM_F_REQUEST, 0);
            raw.resize(HEADER + 4, 0);
            raw.extend_from_slice(&index.to_le_bytes());
            raw.resize(HEADER + IFINFOMSG, 0);
            for (kind, name) in attributes {
                put(&mut raw, *kind, &c_string(name));
            }
            let size = u32::try_from(raw.len()).unwrap();
            raw[..4].copy_from_slice(&size.to_le_bytes());
            let answer = ask(&raw, false);
            assert_eq!(answer.len(), 1);
            let (kind, flags, body) = &answer[0];
            assert_eq!(*flags, 0);
            (*kind == RTM_NEWLINK).then(|| body[4])
        };
        assert_eq!(ask(1, &[]), Some(1));
        assert_eq!(ask(2, &[]), Some(2));
        assert_eq!(ask(3, &[]), None);
        assert_eq!(ask(0, &[(IFLA_IFNAME, "eth0")]), Some(2));
        // After another attribute, whose size is not a multiple of 4.
        assert_eq!(ask(0, &[(29, "ab"), (IFLA_IFNAME, "lo")]), Some(1));
        assert_eq!(ask(0, &[(29, "lo")]), None);
        assert_eq!(ask(0, &[(IFLA_IFNAME, "wlan0")]), None);
    }

    #[test]
    fn requests_that_are_none() {
        let socket = RouteSocket::new(42);
        let not_a_request = request(RTM_GETLINK, NLM_F_DUMP, 0);
        let whole = request(RTM_GETLINK, ASKS, 0);
        let mut short = whole.clone();
        short[0] = 15;
        let mut long = whole.clone();
        long[0] = 18;
        for data in [&[][..], &whole[..15], &short, &long, &not_a_request] {
            assert_eq!(socket.send(data, &[]), data.len());
            assert_eq!(socket.recv(9, false).unwrap_err(), Errno::EAGAIN);
        }
        // Two at once, the second at the next multiple of 4.
        let mut two = whole.clone();
        two.resize(20, 0);
        two.extend_from_slice(&whole);
        socket.send(&two, &[]);
        assert_eq!(lock(&socket.answers).len(), 2);
    }

    #[test]
    fn answers_wait_to_be_received() {
        let socket = RouteSocket::new(42);
        let out = events::OUT | events::WRNORM;
        assert_eq!(socket.poll(), out);
        let waiter = Arc::new(Waiter::new());
        socket.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None);
        socket.send(&request(RTM_GETLINK, ASKS, 0), &[]);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        let late = Arc::new(Waiter::new());
        socket.wait(&late, events::IN);
        assert_eq!(late.ended(), Some(WaitEnd::Woken), "already there");
        assert_eq!(socket.poll(), out | events::IN | events::RDNORM);
        let peeked = socket.recv(10, true).unwrap();
        assert_eq!(peeked.data.len(), 10);
        let got = socket.recv(8192, false).unwrap();
        assert_eq!(got.size, got.data.len());
        assert_eq!(got.size, peeked.size);
        // From the kernel.
        assert_eq!(got.address, [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(socket.poll(), out);
    }

    #[test]
    fn an_interface_can_be_asked_about_by_name() {
        let ask = |request, name: &str, value: u32| {
            assert!(asks_of_interface(request));
            let mut ifreq = [0; IFREQ];
            ifreq[..name.len()].copy_from_slice(name.as_bytes());
            ifreq[16..20].copy_from_slice(&value.to_le_bytes());
            ask_interface(request, &mut ifreq).map(|()| ifreq)
        };
        let value = |request, name| ask(request, name, 0).unwrap()[16..24].to_vec();
        for (request, lo, eth0) in [
            (
                SIOCGIFFLAGS,
                [0x49, 0, 0, 0, 0, 0, 0, 0],
                [0x43, 0x10, 0, 0, 0, 0, 0, 0],
            ),
            (
                SIOCGIFADDR,
                [2, 0, 0, 0, 127, 0, 0, 1],
                [2, 0, 0, 0, 10, 0, 2, 15],
            ),
            (
                SIOCGIFBRDADDR,
                [2, 0, 0, 0, 0, 0, 0, 0],
                [2, 0, 0, 0, 10, 0, 2, 255],
            ),
            (
                SIOCGIFNETMASK,
                [2, 0, 0, 0, 255, 0, 0, 0],
                [2, 0, 0, 0, 255, 255, 255, 0],
            ),
            (
                SIOCGIFMTU,
                [0, 0, 1, 0, 0, 0, 0, 0],
                [0xdc, 5, 0, 0, 0, 0, 0, 0],
            ),
            (
                SIOCGIFHWADDR,
                [4, 3, 0, 0, 0, 0, 0, 0],
                [1, 0, 2, 0, 0, 0, 0, 0],
            ),
            (
                SIOCGIFINDEX,
                [1, 0, 0, 0, 0, 0, 0, 0],
                [2, 0, 0, 0, 0, 0, 0, 0],
            ),
            (
                SIOCGIFTXQLEN,
                [0xe8, 3, 0, 0, 0, 0, 0, 0],
                [0xe8, 3, 0, 0, 0, 0, 0, 0],
            ),
        ] {
            assert_eq!(value(request, "lo"), lo, "{request:#x}");
            assert_eq!(value(request, "eth0"), eth0, "{request:#x}");
            for other in ["", "l", "lo0", "eth01", "wlan0"] {
                assert_eq!(ask(request, other, 1), Err(Errno::ENODEV));
            }
        }
        let name = |index| ask(SIOCGIFNAME, "before", index).map(|ifreq| ifreq[..16].to_vec());
        assert_eq!(name(1).unwrap(), *b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(name(2).unwrap(), *b"eth0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(name(3), Err(Errno::ENODEV));
        // Neither is Wi-Fi.
        for name in ["lo", "eth0"] {
            assert_eq!(ask(SIOCGIWNAME, name, 0), Err(Errno::EOPNOTSUPP));
        }
        assert_eq!(ask(SIOCGIWNAME, "wlan0", 0), Err(Errno::ENODEV));
        // `SIOCSIFFLAGS` and `FIONREAD`.
        assert!(!asks_of_interface(0x8914) && !asks_of_interface(0x541b));
        let listed = interface_addresses();
        assert_eq!(listed.len(), 2);
        assert!(listed[0].starts_with(b"lo\0"));
        assert_eq!(
            &listed[0][IFNAMSIZ..IFNAMSIZ + 8],
            value(SIOCGIFADDR, "lo").as_slice()
        );
        assert!(listed[1].starts_with(b"eth0\0"));
        assert_eq!(
            &listed[1][IFNAMSIZ..IFNAMSIZ + 8],
            value(SIOCGIFADDR, "eth0").as_slice()
        );
    }

    #[test]
    fn it_may_choose_its_address() {
        let socket = RouteSocket::new(42);
        let own = |port| [16, 0, 0, 0, port, 0, 0, 0, 0, 0, 0, 0].to_vec();
        assert_eq!(socket.address(false), own(42));
        assert_eq!(socket.address(true), own(0));
        assert_eq!(socket.bind(&own(0)), Ok(()));
        assert_eq!(socket.address(false), own(42), "any");
        assert_eq!(socket.bind(&own(9)), Ok(()));
        assert_eq!(socket.address(false), own(9));
        assert_eq!(socket.bind(&own(9)[..11]), Err(Errno::EINVAL));
        let mut other = own(9);
        other[0] = 2;
        assert_eq!(socket.bind(&other), Err(Errno::EINVAL));
        assert_eq!(socket.timeouts(), (None, None));
        let second = Some(Duration::from_secs(1));
        socket.set_timeout(true, second);
        assert_eq!(socket.timeouts(), (second, None));
        socket.set_timeout(false, second);
        assert_eq!(socket.timeouts(), (second, second));
    }
}
