//! What programs send each other over the internet's protocols: loopback,
//! and the ports they are bound to.
//!
//! None of it reaches the Mac, whose own `localhost` is another. A stream is
//! two [`UnixSocket`]s joined to each other; datagrams wait in the
//! receiver's [`Door`].

use std::collections::{BTreeMap, VecDeque};
use std::hash::{BuildHasher as _, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use super::socket::{SocketHandle, SocketType, Ucred, UnixSocket};
use crate::errno::Errno;
use crate::wait::{WaitQueue, events};

/// The IPv4 address programs have on the network they are told of. It is
/// made up, as the IPv6 one is: the Mac's are not theirs to know.
pub const OWN_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// Their IPv6 address there.
pub const OWN_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x15);

/// The ports given to sockets that ask for none in particular
/// (`net.ipv4.ip_local_port_range`).
const FIRST_FREE: u16 = 32768;
const FREE_PORTS: u16 = 28232;
/// The most connections that wait to be accepted (`net.core.somaxconn`). A
/// listener's own limit is not kept: past it Linux only slows them down.
const SOMAXCONN: usize = 4096;
/// The most bytes of datagrams that wait (`net.core.rmem_default`). More are
/// lost, as datagrams may be.
const DATAGRAM_BYTES: usize = 212_992;
/// What a datagram takes besides its data.
const OVERHEAD: usize = 256;

pub(super) type Queue = Arc<Mutex<WaitQueue>>;

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the values here consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `address`, in plain form, as the address it means among programs, if it
/// is one of theirs.
pub(crate) fn among_programs(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED) => Some(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED) => Some(Ipv6Addr::LOCALHOST.into()),
        _ if address.is_loopback() || address == OWN_V4 || address == OWN_V6 => Some(address),
        _ => None,
    }
}

/// The address a program sends from, to reach `to`.
pub(super) fn source_for(to: IpAddr) -> IpAddr {
    if to.is_ipv4() && to.is_loopback() {
        Ipv4Addr::LOCALHOST.into()
    } else {
        to
    }
}

/// The address of the Mac's that a socket has, as programs are told it: their
/// own on the network, for one that is not loopback.
pub(super) fn told(host: IpAddr) -> IpAddr {
    if host.is_loopback() || host.is_unspecified() {
        host
    } else if host.is_ipv4() {
        OWN_V4.into()
    } else {
        OWN_V6.into()
    }
}

/// A connection that waits to be accepted.
#[derive(Debug)]
pub(super) struct Connection {
    pub(super) pipe: SocketHandle,
    /// The addresses of its two ends, the listener's first.
    pub(super) local: SocketAddr,
    pub(super) peer: SocketAddr,
}

/// A datagram that arrived.
#[derive(Debug, Clone)]
pub(super) struct Datagram {
    pub(super) from: SocketAddr,
    pub(super) data: Vec<u8>,
}

/// Whose datagrams a socket takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Senders {
    #[default]
    Anyone,
    /// The one it is connected to.
    Only(SocketAddr),
    /// None of the programs: it is connected to the outside.
    Outside,
}

#[derive(Debug, Default)]
struct Waiting {
    listening: bool,
    connections: VecDeque<Connection>,
    senders: Senders,
    datagrams: VecDeque<Datagram>,
    bytes: usize,
}

/// Where a socket is reached by other programs.
#[derive(Debug, Default)]
pub(super) struct Door {
    /// Who waits on the socket.
    pub(super) queue: Queue,
    waiting: Mutex<Waiting>,
}

impl Door {
    fn arrived(&self) {
        lock(&self.queue).notify(events::IN + events::RDNORM);
    }

    pub(super) fn is_listening(&self) -> bool {
        lock(&self.waiting).listening
    }

    /// Stops listening. Connections nobody accepted end.
    pub(super) fn stop_listening(&self) {
        let mut waiting = lock(&self.waiting);
        waiting.listening = false;
        let connections = std::mem::take(&mut waiting.connections);
        drop(waiting);
        drop(connections);
    }

    /// A connection that waits, if any.
    pub(super) fn accept(&self) -> Option<Connection> {
        lock(&self.waiting).connections.pop_front()
    }

    /// Connects `client`, which is `from`, to the listener here, as `to`.
    fn connect(
        &self,
        client: &Arc<UnixSocket>,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), Errno> {
        let mut waiting = lock(&self.waiting);
        if !waiting.listening {
            return Err(Errno::ECONNREFUSED);
        }
        if waiting.connections.len() >= SOMAXCONN {
            return Err(Errno::ETIMEDOUT);
        }
        let server = UnixSocket::new(SocketType::Stream, Ucred::default());
        UnixSocket::join(client, &server);
        waiting.connections.push_back(Connection {
            pipe: SocketHandle::new(server),
            local: to,
            peer: from,
        });
        drop(waiting);
        self.arrived();
        Ok(())
    }

    /// Takes datagrams only from `senders` from now on.
    pub(super) fn take_from(&self, senders: Senders) {
        lock(&self.waiting).senders = senders;
    }

    fn takes_from(&self, from: SocketAddr) -> bool {
        match lock(&self.waiting).senders {
            Senders::Anyone => true,
            Senders::Only(only) => only == from,
            Senders::Outside => false,
        }
    }

    fn deliver(&self, from: SocketAddr, data: &[u8]) {
        let mut waiting = lock(&self.waiting);
        let size = data.len() + OVERHEAD;
        if waiting.bytes + size > DATAGRAM_BYTES {
            return;
        }
        waiting.bytes += size;
        let data = data.to_vec();
        waiting.datagrams.push_back(Datagram { from, data });
        drop(waiting);
        self.arrived();
    }

    /// The next datagram, left there if `peek`.
    pub(super) fn datagram(&self, peek: bool) -> Option<Datagram> {
        let mut waiting = lock(&self.waiting);
        if peek {
            return waiting.datagrams.front().cloned();
        }
        let datagram = waiting.datagrams.pop_front()?;
        waiting.bytes -= datagram.data.len() + OVERHEAD;
        Some(datagram)
    }

    /// The size of the next datagram, if there is one.
    pub(super) fn next_size(&self) -> Option<usize> {
        let waiting = lock(&self.waiting);
        waiting.datagrams.front().map(|next| next.data.len())
    }

    /// Its readiness: whether anything waits.
    pub(super) fn poll(&self) -> u32 {
        let waiting = lock(&self.waiting);
        if waiting.connections.is_empty() && waiting.datagrams.is_empty() {
            0
        } else {
            events::IN + events::RDNORM
        }
    }
}

/// How a socket asks for a port.
#[derive(Debug, Clone, Copy)]
pub(super) struct Claim {
    /// The address, in plain form.
    pub(super) address: IpAddr,
    /// Whether, as an IPv6 socket with no address, it takes IPv4 too.
    pub(super) dual: bool,
    /// `SO_REUSEADDR` and `SO_REUSEPORT`.
    pub(super) reuse_address: bool,
    pub(super) reuse_port: bool,
}

impl Claim {
    /// Whether what is sent to `address` is for it.
    fn covers(&self, address: IpAddr) -> bool {
        match self.address {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED) => address.is_ipv4(),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED) => address.is_ipv6() || self.dual,
            own => own == address,
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.covers(other.address) || other.covers(self.address)
    }
}

/// A socket at a port.
#[derive(Debug)]
struct Holder {
    claim: Claim,
    door: Weak<Door>,
}

impl Holder {
    fn is(&self, door: &Arc<Door>) -> bool {
        std::ptr::eq(self.door.as_ptr(), Arc::as_ptr(door))
    }

    fn is_listening(&self) -> bool {
        self.door.upgrade().is_some_and(|door| door.is_listening())
    }
}

/// Who is at each port, of TCP or of UDP.
type Ports = BTreeMap<u16, Vec<Holder>>;

/// The ports programs are bound to.
#[derive(Debug, Default)]
pub struct Loopback {
    tcp: Mutex<Ports>,
    udp: Mutex<Ports>,
}

impl Loopback {
    fn ports(&self, stream: bool) -> MutexGuard<'_, Ports> {
        lock(if stream { &self.tcp } else { &self.udp })
    }

    /// Gives `door` a port, `port` unless that is 0: `EADDRINUSE` if
    /// another socket has it and they do not both share it.
    pub(super) fn claim(
        &self,
        stream: bool,
        door: &Arc<Door>,
        port: u16,
        claim: Claim,
    ) -> Result<u16, Errno> {
        let mut ports = self.ports(stream);
        let port = if port == 0 { free(&ports)? } else { port };
        let holders = ports.entry(port).or_default();
        let taken = holders.iter().any(|holder| {
            let shared = (claim.reuse_address
                && holder.claim.reuse_address
                && !(stream && holder.is_listening()))
                || (claim.reuse_port && holder.claim.reuse_port);
            holder.claim.overlaps(&claim) && !shared
        });
        if taken {
            return Err(Errno::EADDRINUSE);
        }
        let door = Arc::downgrade(door);
        holders.push(Holder { claim, door });
        Ok(port)
    }

    /// Takes `door` from `port`.
    pub(super) fn leave(&self, stream: bool, door: &Arc<Door>, port: u16) {
        let mut ports = self.ports(stream);
        if let Some(holders) = ports.get_mut(&port) {
            holders.retain(|holder| !holder.is(door));
            if holders.is_empty() {
                ports.remove(&port);
            }
        }
    }

    /// Has `door` listen at `port`, which it has: `EADDRINUSE` if another
    /// does already.
    pub(super) fn listen(&self, door: &Arc<Door>, port: u16) -> Result<(), Errno> {
        let ports = self.ports(true);
        let holders = ports.get(&port).ok_or(Errno::EINVAL)?;
        let own = holders.iter().find(|holder| holder.is(door));
        let own = own.ok_or(Errno::EINVAL)?.claim;
        let taken = holders.iter().any(|other| {
            !other.is(door)
                && other.is_listening()
                && other.claim.overlaps(&own)
                && !(other.claim.reuse_port && own.reuse_port)
        });
        if taken {
            return Err(Errno::EADDRINUSE);
        }
        lock(&door.waiting).listening = true;
        Ok(())
    }

    /// A port nobody has, for a connection's own end.
    pub(super) fn free_port(&self) -> Result<u16, Errno> {
        free(&self.ports(true))
    }

    /// The latest socket at `to` that `wanted` accepts, one bound to that
    /// very address before others.
    fn find(
        &self,
        stream: bool,
        to: SocketAddr,
        wanted: impl Fn(&Door) -> bool,
    ) -> Option<Arc<Door>> {
        let ports = self.ports(stream);
        let holders = ports.get(&to.port())?;
        let at = |exact: bool| {
            holders
                .iter()
                .rev()
                .filter(|holder| holder.claim.covers(to.ip()))
                .filter(|holder| !exact || holder.claim.address == to.ip())
                .filter_map(|holder| holder.door.upgrade())
                .find(|door| wanted(door))
        };
        at(true).or_else(|| at(false))
    }

    /// Connects `client`, which is `from`, to whoever listens at `to`:
    /// `ECONNREFUSED` if nobody does.
    pub(super) fn connect(
        &self,
        client: &Arc<UnixSocket>,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), Errno> {
        let door = self.find(true, to, Door::is_listening);
        door.ok_or(Errno::ECONNREFUSED)?.connect(client, from, to)
    }

    /// Sends a datagram. Returns whether anybody is there to take it.
    pub(super) fn send(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> bool {
        let door = self.find(false, to, |door| door.takes_from(from));
        if let Some(door) = &door {
            door.deliver(from, data);
        }
        door.is_some()
    }
}

/// A port nobody in `ports` has, which nobody can guess.
fn free(ports: &Ports) -> Result<u16, Errno> {
    let start = RandomState::new().hash_one(0) % u64::from(FREE_PORTS);
    let start = u16::try_from(start).expect("less than FREE_PORTS");
    (0..FREE_PORTS)
        .map(|n| FIRST_FREE + (start + n) % FREE_PORTS)
        .find(|port| !ports.contains_key(port))
        .ok_or(Errno::EADDRINUSE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_macs_addresses_are_not_told() {
        for (host, told_as) in [
            ("127.0.0.1", "127.0.0.1"),
            ("0.0.0.0", "0.0.0.0"),
            ("::1", "::1"),
            ("::", "::"),
            ("192.0.2.1", "10.0.2.15"),
            ("2001:db8::1", "fd00::15"),
        ] {
            let host = host.parse().unwrap();
            assert_eq!(told(host).to_string(), told_as);
        }
    }

    fn at(address: &str, port: u16) -> SocketAddr {
        SocketAddr::new(address.parse().unwrap(), port)
    }

    fn claim(address: &str, reuse_address: bool, reuse_port: bool) -> Claim {
        Claim {
            address: address.parse().unwrap(),
            dual: true,
            reuse_address,
            reuse_port,
        }
    }

    #[test]
    fn a_door_holds_so_many_bytes_of_datagrams() {
        let door = Door::default();
        let from = at("127.0.0.1", 9);
        // Four take all the room there is.
        let data = vec![7; DATAGRAM_BYTES / 4 - OVERHEAD];
        for _ in 0..2 {
            for _ in 0..5 {
                door.deliver(from, &data);
            }
            for left in (0..4).rev() {
                assert_eq!(door.next_size(), Some(data.len()));
                assert_eq!(door.datagram(false).unwrap().data, data);
                assert_eq!(lock(&door.waiting).bytes, DATAGRAM_BYTES / 4 * left);
            }
            assert!(door.datagram(false).is_none());
        }
    }

    #[test]
    fn a_port_is_free_when_its_holder_leaves() {
        let loopback = Loopback::default();
        let [one, other] = [(); 2].map(|()| Arc::new(Door::default()));
        let alone = claim("127.0.0.1", false, false);
        for stream in [true, false] {
            let port = loopback.claim(stream, &one, 0, alone).unwrap();
            let taken = loopback.claim(stream, &other, port, alone);
            assert_eq!(taken, Err(Errno::EADDRINUSE));
            loopback.leave(stream, &other, port);
            let taken = loopback.claim(stream, &other, port, alone);
            assert_eq!(taken, Err(Errno::EADDRINUSE), "it was not the holder");
            loopback.leave(stream, &one, port);
            assert_eq!(loopback.claim(stream, &other, port, alone), Ok(port));
        }
    }

    #[test]
    fn both_must_agree_to_share_a_port() {
        for (first, second) in [
            ((true, false), (false, true)),
            ((false, false), (true, true)),
        ] {
            for (one, other) in [(first, second), (second, first)] {
                let loopback = Loopback::default();
                let doors = [(); 2].map(|()| Arc::new(Door::default()));
                let one = claim("127.0.0.1", one.0, one.1);
                assert_eq!(loopback.claim(true, &doors[0], 80, one), Ok(80));
                let other = claim("127.0.0.1", other.0, other.1);
                let taken = loopback.claim(true, &doors[1], 80, other);
                assert_eq!(taken, Err(Errno::EADDRINUSE));
            }
        }
        // To listen, both must share it as `SO_REUSEPORT` does.
        for (one, other, listens) in [
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let loopback = Loopback::default();
            let doors = [(); 2].map(|()| Arc::new(Door::default()));
            for (door, reuse_port) in doors.iter().zip([one, other]) {
                let claim = claim("127.0.0.1", true, reuse_port);
                assert_eq!(loopback.claim(true, door, 80, claim), Ok(80));
            }
            assert_eq!(loopback.listen(&doors[0], 80), Ok(()));
            let expected = if listens {
                Ok(())
            } else {
                Err(Errno::EADDRINUSE)
            };
            assert_eq!(loopback.listen(&doors[1], 80), expected);
        }
    }

    #[test]
    fn who_has_the_very_address_is_found_first() {
        let loopback = Loopback::default();
        let [exact, any] = [(); 2].map(|()| Arc::new(Door::default()));
        for (door, address) in [(&exact, "127.0.0.1"), (&any, "0.0.0.0")] {
            let claim = claim(address, true, false);
            assert_eq!(loopback.claim(false, door, 53, claim), Ok(53));
        }
        for (to, found) in [("127.0.0.1", &exact), ("127.0.0.2", &any)] {
            assert!(loopback.send(at("127.0.0.1", 9), at(to, 53), to.as_bytes()));
            assert_eq!(found.datagram(false).unwrap().data, to.as_bytes());
        }
        assert!(!loopback.send(at("::1", 9), at("::1", 53), b"x"));
        assert!(!loopback.send(at("127.0.0.1", 9), at("127.0.0.1", 54), b"x"));
    }

    #[test]
    fn free_ports_are_looked_for_until_none_is_left() {
        let all = FIRST_FREE..FIRST_FREE + FREE_PORTS;
        assert_eq!(all, 32768..61000, "as Linux has them");
        let mut ports: Ports = all.clone().map(|port| (port, Vec::new())).collect();
        assert_eq!(free(&ports), Err(Errno::EADDRINUSE));
        for port in [all.start, 40_000, all.end - 1] {
            ports.remove(&port);
            assert_eq!(free(&ports), Ok(port));
            ports.insert(port, Vec::new());
        }
        let loopback = Loopback::default();
        assert!(all.contains(&loopback.free_port().unwrap()));
    }
}
