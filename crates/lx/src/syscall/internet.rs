//! Socket calls for TCP and UDP sockets, where they differ from those for
//! Unix domain sockets (`socket.rs`, which also sends and receives).

use std::sync::Arc;
use std::time::Instant;

use super::socket::{SO_LINGER, SOCK_CLOEXEC, SOCK_NONBLOCK, deadline, linger_bytes, two_ints};
use super::{SysError, SysResult, SyscallResult};
use crate::creds::cap;
use crate::errno::Errno;
use crate::fs::{Description, InternetSocket, SocketType};
use crate::layout::to_usize;
use crate::network::{self, Route, from_linux, to_linux};
use crate::process::Process;
use crate::wait::events;

/// `SOCK_STREAM`, `SOCK_DGRAM` and `SOCK_RAW`.
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
/// `IPPROTO_*`.
const ICMP: u64 = 1;
const TCP: u64 = 6;
const UDP: u64 = 17;
const ICMPV6: u64 = 58;
/// `AF_UNSPEC`, which disconnects a UDP socket.
const AF_UNSPEC: u16 = 0;
/// The largest address (`struct sockaddr_storage`).
const SOCKADDR_MAX: u64 = 128;
/// Ports from here on are for any program to bind.
const UNPRIVILEGED_PORT: u16 = 1024;

/// Options, by level and name.
const SOL_SOCKET: u64 = 1;
const SOL_IP: u64 = 0;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
/// Of `TCP`'s level.
const TCP_INFO: u64 = 11;
const SO_PEERCRED: u64 = 17;
const SO_ACCEPTCONN: u64 = 30;
const SO_SNDBUFFORCE: u64 = 32;
const SO_RCVBUFFORCE: u64 = 33;
const SO_MARK: u64 = 36;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;

/// The internet socket `file` is.
pub(super) fn internet(file: &Description) -> &InternetSocket {
    file.as_internet().expect("an internet socket")
}

impl Process {
    /// `socket(AF_INET or AF_INET6, kind, protocol)`.
    pub(super) fn internet_socket(&mut self, ipv6: bool, kind: u64, protocol: u64) -> SysResult {
        let flags = kind & 0xffff_fff0;
        if flags & !(SOCK_NONBLOCK + SOCK_CLOEXEC) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let stream = match (kind & 0xf, protocol & 0xffff_ffff) {
            (SOCK_STREAM, 0 | TCP) => true,
            (SOCK_DGRAM, 0 | UDP) => false,
            // Pings, which Linux leaves to the groups an administrator says.
            (SOCK_DGRAM, ICMP | ICMPV6) => return Err(Errno::EACCES.into()),
            (SOCK_STREAM | SOCK_DGRAM, _) => return Err(Errno::EPROTONOSUPPORT.into()),
            // These need root on the Mac, which no program here has.
            (SOCK_RAW, _) => return Err(Errno::EPERM.into()),
            _ => return Err(Errno::ESOCKTNOSUPPORT.into()),
        };
        let uid = self.credentials().uid.real;
        let network = self.network()?;
        if !network.lets(uid) {
            return Err(Errno::EPERM.into());
        }
        let loopback = network.loopback();
        let socket = InternetSocket::new(ipv6, stream, loopback)?;
        Ok(self.install(|status| Description::internet(socket, status), flags)?)
    }

    /// The bytes of the address of `len` bytes at `addr`.
    pub(super) fn read_address_bytes(&mut self, addr: u64, len: u64) -> Result<Vec<u8>, Errno> {
        let len = len & 0xffff_ffff;
        if len > SOCKADDR_MAX {
            return Err(Errno::EINVAL);
        }
        let mut raw = vec![0u8; to_usize(len)];
        self.mm.read_user(addr, &mut raw)?;
        Ok(raw)
    }

    /// `bind` on an internet socket.
    pub(super) fn internet_bind(&mut self, file: &Description, addr: u64, len: u64) -> SysResult {
        let socket = internet(file);
        let raw = self.read_address_bytes(addr, len)?;
        let address = from_linux(&raw, socket.is_ipv6(), false)?;
        if (1..UNPRIVILEGED_PORT).contains(&address.port())
            && !self.credentials().capable(cap::NET_BIND_SERVICE)
        {
            return Err(Errno::EACCES.into());
        }
        socket.bind(address)?;
        Ok(0)
    }

    /// `connect` on an internet socket.
    pub(super) fn internet_connect(
        &mut self,
        file: Arc<Description>,
        addr: u64,
        len: u64,
    ) -> Result<SyscallResult, SysError> {
        let socket = internet(&file);
        let raw = self.read_address_bytes(addr, len)?;
        if raw.get(..2) == Some(&AF_UNSPEC.to_le_bytes()[..]) {
            socket.disconnect()?;
            return Ok(SyscallResult::Return(0));
        }
        let datagrams = socket.kind() == SocketType::Datagram;
        let to = from_linux(&raw, socket.is_ipv6(), datagrams)?;
        let to = self.network()?.route(to)?;
        let until = deadline(socket.timeouts().1);
        self.try_internet_connect(file, to, until)
    }

    fn try_internet_connect(
        &mut self,
        file: Arc<Description>,
        to: Route,
        until: Option<Instant>,
    ) -> Result<SyscallResult, SysError> {
        match internet(&file).connect(to) {
            Ok(()) => Ok(SyscallResult::Return(0)),
            Err(Errno::EINPROGRESS | Errno::EALREADY) if !file.is_nonblocking() => {
                let connecting = Arc::clone(&file);
                Ok(self.sleep_then(
                    until,
                    0,
                    Errno::EINPROGRESS,
                    |waiter| connecting.wait(waiter, events::OUT),
                    move |p| p.try_internet_connect(file, to, until),
                ))
            }
            Err(errno) => Err(errno.into()),
        }
    }

    /// `accept4` on an internet socket, with where the address goes, its
    /// size, and the flags.
    pub(super) fn internet_accept(
        &mut self,
        file: Arc<Description>,
        (addr, addrlen, flags): (u64, u64, u64),
        until: Option<Instant>,
    ) -> Result<SyscallResult, SysError> {
        match internet(&file).accept() {
            Ok(socket) => {
                let peer = to_linux(socket.peer_address()?);
                if addr != 0 {
                    self.write_sockaddr(addr, addrlen, &peer)?;
                }
                let fd = self.install(|status| Description::internet(socket, status), flags)?;
                Ok(SyscallResult::Return(fd))
            }
            Err(Errno::EAGAIN) if !file.is_nonblocking() => {
                let listener = Arc::clone(&file);
                Ok(self.sleep_then(
                    until,
                    0,
                    Errno::EAGAIN,
                    |waiter| listener.wait(waiter, events::IN),
                    move |p| p.internet_accept(file, (addr, addrlen, flags), until),
                ))
            }
            Err(errno) => Err(errno.into()),
        }
    }

    /// Where a send on `socket` to the address of `len` bytes at `addr`
    /// goes, once checked. TCP ignores one.
    pub(super) fn internet_destination(
        &mut self,
        socket: &InternetSocket,
        addr: u64,
        len: u64,
    ) -> Result<Option<Route>, Errno> {
        if socket.kind() == SocketType::Stream {
            return Ok(None);
        }
        let raw = self.read_address_bytes(addr, len)?;
        let to = from_linux(&raw, socket.is_ipv6(), true)?;
        if to.port() == 0 {
            return Err(Errno::EINVAL);
        }
        self.network()?.route_datagram(to).map(Some)
    }

    fn network(&self) -> Result<&network::Network, Errno> {
        self.kernel().network().ok_or(Errno::ENETDOWN)
    }

    /// `setsockopt` for option `name` of `level` of an internet socket, to
    /// the `len` bytes at `value`.
    pub(super) fn set_internet_option(
        &mut self,
        socket: &InternetSocket,
        (level, name): (u64, u64),
        value: u64,
        len: u64,
    ) -> SysResult {
        let mut raw = [0u8; 8];
        let wanted = match (level, name) {
            (SOL_SOCKET, SO_LINGER) => 8,
            // These may be single bytes.
            (SOL_IP, _) if (1..4).contains(&len) => 1,
            _ => 4,
        };
        if len < wanted {
            return Err(Errno::EINVAL.into());
        }
        self.mm.read_user(value, &mut raw[..to_usize(wanted)])?;
        let [first, second] = two_ints(raw);
        match (level, name) {
            (SOL_SOCKET, SO_LINGER) => socket.set_linger((first != 0).then_some(second))?,
            // These need `CAP_NET_ADMIN`, and so does the next.
            (SOL_SOCKET, SO_SNDBUFFORCE | SO_RCVBUFFORCE) => return Err(Errno::EPERM.into()),
            (SOL_SOCKET, SO_MARK) if !self.credentials().capable(cap::NET_ADMIN) => {
                return Err(Errno::EPERM.into());
            }
            _ => socket.set_option(as_u32(level), as_u32(name), first)?,
        }
        Ok(0)
    }
}

/// A C `int` argument, cut to its 32 bits already.
fn as_u32(value: u64) -> u32 {
    u32::try_from(value).expect("32 bits")
}

/// Option `name` of `level` of an internet socket.
pub(super) fn internet_option(
    socket: &InternetSocket,
    level: u64,
    name: u64,
) -> Result<Vec<u8>, Errno> {
    let int = |value: i32| value.to_le_bytes().to_vec();
    let either = |yes: bool, a: u64, b: u64| (if yes { a } else { b }).to_le_bytes()[..4].to_vec();
    let stream = socket.kind() == SocketType::Stream;
    Ok(match (level, name) {
        (SOL_SOCKET, SO_TYPE) => either(stream, SOCK_STREAM, SOCK_DGRAM),
        (SOL_SOCKET, SO_PROTOCOL) => either(stream, TCP, UDP),
        (SOL_SOCKET, SO_DOMAIN) => either(
            socket.is_ipv6(),
            network::AF_INET6.into(),
            network::AF_INET.into(),
        ),
        (SOL_SOCKET, SO_ERROR) => int(socket.take_error().map_or(0, Errno::get)),
        (SOL_SOCKET, SO_ACCEPTCONN) => int(socket.is_listening().into()),
        (SOL_SOCKET, SO_LINGER) => linger_bytes(socket.linger()),
        (TCP, TCP_INFO) => socket.tcp_info()?.to_vec(),
        // Linux knows no process at the other end: ID 0, and users of -1.
        (SOL_SOCKET, SO_PEERCRED) => [0, u32::MAX, u32::MAX].map(u32::to_le_bytes).concat(),
        _ => int(socket.option(as_u32(level), as_u32(name))?),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::time::Duration;

    use super::*;
    use crate::network::{Network, to_linux};
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, process_of, ret, run_blocking};
    use crate::wait::Waiter;

    const INET: u64 = 2;
    const INET6: u64 = 10;
    const NONBLOCK: u64 = SOCK_NONBLOCK;
    /// Offsets in the scratch memory.
    const ADDR: u64 = 0;
    const LEN: u64 = 256;
    const DATA: u64 = 512;
    /// `shutdown`'s argument.
    const SHUT_WR: u64 = 1;
    const SHUT_RDWR: u64 = 2;
    const MSG_PEEK: u64 = 2;
    const MSG_TRUNC: u64 = 0x20;
    const MSG_NOSIGNAL: u64 = 0x4000;
    const IN: u32 = events::IN | events::RDNORM;
    const OUT: u32 = events::OUT | events::WRNORM;

    /// A program that may reach some addresses of this machine.
    struct Guest {
        p: Process,
        at: u64,
    }

    impl Guest {
        fn new(reachable: &[SocketAddr]) -> Self {
            let (p, at) = process();
            p.kernel().set_network(Network::new(reachable.to_vec()));
            Self { p, at }
        }

        fn call(&mut self, number: u64, args: [u64; 6]) -> Result<SyscallResult, SyscallError> {
            run_blocking(&mut self.p, number, args)
        }

        fn socket(&mut self, domain: u64, kind: u64) -> u64 {
            match self.call(nr::SOCKET, [domain, kind, 0, 0, 0, 0]) {
                Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
                other => panic!("{other:?}"),
            }
        }

        /// Makes call `number` on `fd` with an address.
        fn with(
            &mut self,
            number: u64,
            fd: u64,
            address: SocketAddr,
        ) -> Result<SyscallResult, SyscallError> {
            let raw = to_linux(address);
            self.p.mm.write_user(self.at + ADDR, &raw).unwrap();
            let args = [fd, self.at + ADDR, raw.len() as u64, 0, 0, 0];
            self.call(number, args)
        }

        fn connect(&mut self, fd: u64, address: SocketAddr) -> Result<SyscallResult, SyscallError> {
            self.with(nr::CONNECT, fd, address)
        }

        fn send(
            &mut self,
            fd: u64,
            data: &[u8],
            to: Option<SocketAddr>,
        ) -> Result<SyscallResult, SyscallError> {
            let raw = to.map(to_linux).unwrap_or_default();
            self.p.mm.write_user(self.at + ADDR, &raw).unwrap();
            self.p.mm.write_user(self.at + DATA, data).unwrap();
            let addr = if to.is_some() { self.at + ADDR } else { 0 };
            let len = data.len() as u64;
            let args = [
                fd,
                self.at + DATA,
                len,
                MSG_NOSIGNAL,
                addr,
                raw.len() as u64,
            ];
            self.call(nr::SENDTO, args)
        }

        /// Receives up to `room` bytes: the call's result and the bytes.
        fn recv(&mut self, fd: u64, room: usize, flags: u64) -> Result<(u64, Vec<u8>), Errno> {
            self.write_u32(LEN, 128);
            let args = [
                fd,
                self.at + DATA,
                room as u64,
                flags,
                self.at + ADDR,
                self.at + LEN,
            ];
            let Ok(SyscallResult::Return(n)) = self.call(nr::RECVFROM, args) else {
                panic!("unexpected result");
            };
            if let Some(errno) = Errno::from_syscall_return(n) {
                return Err(errno);
            }
            let mut data = vec![0; room.min(to_usize(n))];
            self.p.mm.read_user(self.at + DATA, &mut data).unwrap();
            Ok((n, data))
        }

        fn write_u32(&mut self, offset: u64, value: u32) {
            let raw = value.to_le_bytes();
            self.p.mm.write_user(self.at + offset, &raw).unwrap();
        }

        /// The address the last call left, if any.
        fn address(&mut self, ipv6: bool) -> Option<SocketAddr> {
            let mut len = [0; 4];
            self.p.mm.read_user(self.at + LEN, &mut len).unwrap();
            let mut raw = vec![0; u32::from_le_bytes(len) as usize];
            self.p.mm.read_user(self.at + ADDR, &mut raw).unwrap();
            from_linux(&raw, ipv6, false).ok()
        }

        fn name(&mut self, number: u64, fd: u64) -> Result<SocketAddr, Errno> {
            self.write_u32(LEN, 128);
            let args = [fd, self.at + ADDR, self.at + LEN, 0, 0, 0];
            match self.call(number, args) {
                Ok(SyscallResult::Return(0)) => {
                    let ipv6 = self.file(fd).as_internet().unwrap().is_ipv6();
                    Ok(self.address(ipv6).unwrap())
                }
                Ok(SyscallResult::Return(n)) => Err(Errno::from_syscall_return(n).unwrap()),
                other => panic!("{other:?}"),
            }
        }

        fn set(
            &mut self,
            fd: u64,
            (level, name): (u64, u64),
            value: &[i32],
        ) -> Result<SyscallResult, SyscallError> {
            let raw: Vec<u8> = value.iter().flat_map(|v| v.to_le_bytes()).collect();
            self.p.mm.write_user(self.at + DATA, &raw).unwrap();
            let args = [fd, level, name, self.at + DATA, raw.len() as u64, 0];
            self.call(nr::SETSOCKOPT, args)
        }

        fn get(&mut self, fd: u64, (level, name): (u64, u64)) -> Result<Vec<i32>, Errno> {
            self.write_u32(LEN, 64);
            let args = [fd, level, name, self.at + DATA, self.at + LEN, 0];
            let Ok(SyscallResult::Return(n)) = self.call(nr::GETSOCKOPT, args) else {
                panic!("unexpected result");
            };
            if let Some(errno) = Errno::from_syscall_return(n) {
                return Err(errno);
            }
            let mut len = [0; 4];
            self.p.mm.read_user(self.at + LEN, &mut len).unwrap();
            let mut raw = vec![0; u32::from_le_bytes(len) as usize];
            self.p.mm.read_user(self.at + DATA, &mut raw).unwrap();
            let words = raw.as_chunks::<4>().0;
            Ok(words.iter().map(|w| i32::from_le_bytes(*w)).collect())
        }

        fn file(&self, fd: u64) -> Arc<Description> {
            Arc::clone(self.p.fds.get(to_usize(fd)).unwrap())
        }

        /// Waits until `fd` is ready for one of `wanted`, and gives all it
        /// is ready for.
        fn wait(&self, fd: u64, wanted: u32) -> u32 {
            let file = self.file(fd);
            loop {
                let waiter = Arc::new(Waiter::new());
                file.wait(&waiter, wanted);
                let until = Instant::now() + Duration::from_secs(20);
                assert_eq!(waiter.wait(Some(until)), crate::wait::WaitEnd::Woken);
                if file.poll() & events::watched(wanted) != 0 {
                    return file.poll();
                }
            }
        }
    }

    /// A TCP server on this machine, and its address.
    fn server(address: &str) -> (TcpListener, SocketAddr) {
        let server = TcpListener::bind(address).unwrap();
        let at = server.local_addr().unwrap();
        (server, at)
    }

    /// A guest with a connected TCP socket, and its other end.
    fn connected() -> (Guest, u64, TcpStream) {
        let (server, at) = server("127.0.0.1:0");
        let mut g = Guest::new(&[at]);
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, at), ret(0));
        let (peer, _) = server.accept().unwrap();
        (g, fd, peer)
    }

    /// An address of this machine where nothing listens.
    fn deserted() -> SocketAddr {
        server("127.0.0.1:0").1
    }

    #[test]
    fn there_are_none_without_a_network() {
        let (mut p, _) = process();
        for domain in [INET, INET6, 16] {
            let made = p.syscall(nr::SOCKET, [domain, SOCK_STREAM, 0, 0, 0, 0]);
            assert!(matches!(made, Err(SyscallError::Unsupported(_))));
        }
    }

    #[test]
    fn a_connection_tells_how_it_fares() {
        let mut guest = Guest::new(&[]);
        let tcp = guest.socket(INET, SOCK_STREAM);
        let info = guest.get(tcp, (TCP, TCP_INFO)).unwrap();
        // As much as there is room for: 64 bytes. The state is `TCP_CLOSE`.
        assert_eq!((info.len(), info[0] & 0xff), (16, 7));
        let udp = guest.socket(INET, SOCK_DGRAM);
        assert_eq!(guest.get(udp, (TCP, TCP_INFO)), Err(Errno::ENOPROTOOPT));
    }

    #[test]
    fn who_androids_map_says_may_have_one() {
        use crate::bpf::{Map, MapSpec, map_type};
        use crate::process::Identity;
        let map = Map::new(
            MapSpec {
                kind: map_type::HASH,
                key_size: 4,
                value_size: 1,
                max_entries: 9,
                flags: 0,
                name: [0; crate::bpf::NAME_LEN],
            },
            1,
        )
        .unwrap();
        // The bit for the internet is 4.
        for (app, permissions) in [(10_001u32, 0), (10_002, 4), (10_003, 12), (10_004, 8)] {
            map.update(&app.to_le_bytes(), &[permissions], 0).unwrap();
        }
        for (uid, allowed) in [
            (10_001, false),
            (10_002, true),
            (10_003, true),
            (10_004, false),
            (1_010_001, false),
            (1_010_002, true),
            // Not in the map.
            (10_005, true),
        ] {
            let kernel = crate::kernel::Kernel::new();
            kernel.set_network(Network::default().with_permissions(Arc::clone(&map)));
            let ids = Identity {
                pid: 1,
                ppid: 0,
                uid,
                gid: uid,
            };
            let (mut p, _) = process_of(&kernel, ids, std::path::Path::new("/"));
            for domain in [INET, INET6] {
                let made = p.syscall(nr::SOCKET, [domain, SOCK_STREAM, 0, 0, 0, 0]);
                assert_eq!(made != err(Errno::EPERM), allowed);
            }
            let unix = p.syscall(nr::SOCKET, [1, SOCK_STREAM, 0, 0, 0, 0]);
            assert!(unix.is_ok(), "only the internet's");
        }
    }

    #[test]
    fn the_kinds_there_are() {
        let mut g = Guest::new(&[]);
        let mut socket =
            |domain, kind, protocol| match g.call(nr::SOCKET, [domain, kind, protocol, 0, 0, 0]) {
                Ok(SyscallResult::Return(n)) => Errno::from_syscall_return(n),
                Err(_) => Some(Errno::ENOSYS),
                other => panic!("{other:?}"),
            };
        for domain in [INET, INET6] {
            for (kind, protocol, errno) in [
                (SOCK_STREAM, 0, None),
                (SOCK_STREAM, TCP, None),
                (SOCK_DGRAM, 0, None),
                (SOCK_DGRAM, UDP, None),
                (SOCK_STREAM, UDP, Some(Errno::EPROTONOSUPPORT)),
                (SOCK_DGRAM, TCP, Some(Errno::EPROTONOSUPPORT)),
                (SOCK_DGRAM, ICMP, Some(Errno::EACCES)),
                (SOCK_DGRAM, ICMPV6, Some(Errno::EACCES)),
                (SOCK_RAW, 1, Some(Errno::EPERM)),
                (5, 0, Some(Errno::ESOCKTNOSUPPORT)),
                (SOCK_STREAM + 0x10, 0, Some(Errno::EINVAL)),
            ] {
                assert_eq!(socket(domain, kind, protocol), errno, "{kind} {protocol}");
            }
        }
        assert_eq!(
            socket(17, SOCK_RAW, 0),
            Some(Errno::EAFNOSUPPORT),
            "packets"
        );
        let fd = g.socket(INET, SOCK_STREAM + SOCK_NONBLOCK + SOCK_CLOEXEC);
        assert!(g.file(fd).is_nonblocking());
        assert_eq!(g.call(nr::FCNTL, [fd, 1, 0, 0, 0, 0]), ret(1), "FD_CLOEXEC");
        let fd = g.socket(INET, SOCK_STREAM);
        assert!(!g.file(fd).is_nonblocking());
        assert_eq!(g.call(nr::FCNTL, [fd, 1, 0, 0, 0, 0]), ret(0));
        let file = g.file(fd);
        let ino = internet(&file).ino();
        assert_eq!(file.path(), format!("socket:[{ino}]").into_bytes());
        let stat = file.stat(crate::fs::IdMap::Identity).unwrap();
        assert_eq!(stat[8..16], ino.to_le_bytes(), "st_ino");
        assert_eq!(stat[16..20], 0o140_777u32.to_le_bytes(), "st_mode");
    }

    #[test]
    fn a_connection_carries_bytes_both_ways() {
        for (domain, address) in [(INET, "127.0.0.1:0"), (INET6, "[::1]:0")] {
            let (server, at) = server(address);
            let mut g = Guest::new(&[at]);
            let fd = g.socket(domain, SOCK_STREAM);
            assert_eq!(g.name(nr::GETPEERNAME, fd), Err(Errno::ENOTCONN));
            assert_eq!(g.name(nr::GETSOCKNAME, fd).unwrap().port(), 0);
            assert_eq!(g.connect(fd, at), ret(0));
            assert_eq!(g.connect(fd, at), err(Errno::EISCONN));
            let (mut peer, from) = server.accept().unwrap();
            assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(at));
            assert_eq!(g.name(nr::GETSOCKNAME, fd), Ok(from));

            assert_eq!(g.send(fd, b"question", None), ret(8));
            let mut got = [0; 8];
            peer.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"question");
            // The call sleeps until the answer comes.
            let answer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                peer.write_all(b"answer").unwrap();
                peer
            });
            assert_eq!(g.recv(fd, 3, MSG_PEEK), Ok((3, b"ans".to_vec())));
            assert_eq!(g.recv(fd, 3, 0), Ok((3, b"ans".to_vec())));
            assert_eq!(g.address(domain == INET6), None, "TCP gives no address");
            assert_eq!(g.call(nr::IOCTL, [fd, 0x541b, g.at, 0, 0, 0]), ret(0));
            let mut left = [0; 4];
            g.p.mm.read_user(g.at, &mut left).unwrap();
            assert_eq!(u32::from_le_bytes(left), 3, "FIONREAD");
            let read = g.call(nr::READ, [fd, g.at + DATA, 64, 0, 0, 0]);
            assert_eq!(read, ret(3));
            let peer = answer.join().unwrap();
            assert_eq!(g.recv(fd, 0, 0), Ok((0, vec![])), "nothing asked for");
            drop(peer);
            assert_eq!(g.recv(fd, 8, 0), Ok((0, vec![])), "the end");
        }
    }

    #[test]
    fn write_and_the_descriptions_own_reads() {
        let (mut g, fd, mut peer) = connected();
        g.p.mm.write_user(g.at, b"out").unwrap();
        assert_eq!(g.call(nr::WRITE, [fd, g.at, 3, 0, 0, 0]), ret(3));
        let file = g.file(fd);
        assert_eq!(file.write(b"side", false), Ok(4));
        let mut got = [0; 7];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"outside");
        let mut buf = [0; 8];
        assert_eq!(file.read(&mut buf), Err(Errno::EAGAIN));
        peer.write_all(b"in").unwrap();
        g.wait(fd, events::IN);
        assert_eq!(file.read(&mut buf), Ok(2));
        assert_eq!(&buf[..2], b"in");
    }

    #[test]
    fn a_big_send_waits_for_room() {
        let (mut g, fd, mut peer) = connected();
        let total: usize = 12 << 20;
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            got
        });
        let chunk: Vec<u8> = (0..60_000u32).map(|n| (n % 251) as u8).collect();
        let mut sent = 0;
        while sent < total {
            assert_eq!(g.send(fd, &chunk, None), ret(60_000));
            sent += chunk.len();
        }
        assert_eq!(g.call(nr::SHUTDOWN, [fd, SHUT_WR, 0, 0, 0, 0]), ret(0));
        let got = reader.join().unwrap();
        assert_eq!(got.len(), sent);
        assert!(got.chunks(chunk.len()).all(|part| part == chunk));
        assert_eq!(g.send(fd, b"x", None), err(Errno::EPIPE));
    }

    #[test]
    fn connecting_without_waiting() {
        let (server, at) = server("127.0.0.1:0");
        let dead = deserted();
        let mut g = Guest::new(&[at, dead]);
        let error = (SOL_SOCKET, SO_ERROR);

        let fd = g.socket(INET, SOCK_STREAM + NONBLOCK);
        assert_eq!(g.connect(fd, at), err(Errno::EINPROGRESS));
        assert_eq!(g.wait(fd, events::OUT), OUT);
        assert_eq!(g.get(fd, error), Ok(vec![0]));
        assert_eq!(g.connect(fd, at), ret(0), "its first answer");
        assert_eq!(g.connect(fd, at), err(Errno::EISCONN));
        assert_eq!(g.recv(fd, 8, 0), Err(Errno::EAGAIN));
        drop(server);

        // The error comes once, from whichever asks first.
        let fd = g.socket(INET, SOCK_STREAM + NONBLOCK);
        assert_eq!(g.connect(fd, dead), err(Errno::EINPROGRESS));
        let all = IN | OUT | events::RDHUP | events::HUP;
        assert_eq!(g.wait(fd, events::OUT), all | events::ERR);
        assert_eq!(g.get(fd, error), Ok(vec![111]));
        assert_eq!(g.get(fd, error), Ok(vec![0]));
        assert_eq!(g.connect(fd, dead), err(Errno::ECONNABORTED));
        let fd = g.socket(INET, SOCK_STREAM + NONBLOCK);
        assert_eq!(g.connect(fd, dead), err(Errno::EINPROGRESS));
        g.wait(fd, events::OUT);
        assert_eq!(g.connect(fd, dead), err(Errno::ECONNREFUSED));

        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, dead), err(Errno::ECONNREFUSED), "waiting");
    }

    #[test]
    fn this_machine_is_out_of_reach_unless_let_through() {
        let (server, at) = server("127.0.0.1:0");
        server.set_nonblocking(true).unwrap();
        let udp = UdpSocket::bind(at).unwrap();
        udp.set_nonblocking(true).unwrap();
        let mut g = Guest::new(&[]);
        let mapped = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), at.port());
        let zero = SocketAddr::new("0.0.0.0".parse().unwrap(), at.port());
        for (domain, to) in [(INET, at), (INET, zero), (INET6, mapped)] {
            for kind in [SOCK_STREAM, SOCK_DGRAM] {
                let fd = g.socket(domain, kind);
                if kind == SOCK_STREAM {
                    assert_eq!(g.connect(fd, to), err(Errno::ECONNREFUSED));
                } else {
                    // Lost, until the socket is connected there.
                    assert_eq!(g.send(fd, b"x", Some(to)), ret(1));
                    assert_eq!(g.connect(fd, to), ret(0));
                    assert_eq!(g.send(fd, b"x", None), err(Errno::ECONNREFUSED));
                }
            }
        }
        assert!(server.accept().is_err(), "nothing came");
        assert!(udp.recv(&mut [0; 8]).is_err());
    }

    #[test]
    fn how_a_connection_ends() {
        // The other end stops sending: still room to write.
        let (g, fd, peer) = connected();
        assert_eq!(g.file(fd).poll(), OUT);
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(g.wait(fd, events::IN), IN | OUT | events::RDHUP);

        // Then this one does.
        let mut g = g;
        assert_eq!(g.call(nr::SHUTDOWN, [fd, SHUT_WR, 0, 0, 0, 0]), ret(0));
        let all = IN | OUT | events::RDHUP | events::HUP;
        assert_eq!(g.file(fd).poll(), all);

        // Only this one.
        let (mut g, fd, mut peer) = connected();
        assert_eq!(g.call(nr::SHUTDOWN, [fd, SHUT_WR, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.file(fd).poll(), OUT);
        assert_eq!(
            g.call(nr::SHUTDOWN, [fd, 3, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        peer.write_all(b"still").unwrap();
        assert_eq!(g.recv(fd, 8, 0), Ok((5, b"still".to_vec())));

        // Closing with bytes unread resets the connection.
        let (mut g, fd, peer) = connected();
        assert_eq!(g.send(fd, b"unread", None), ret(6));
        let peer_got = peer.peek(&mut [0; 8]);
        assert_eq!(peer_got.unwrap(), 6);
        drop(peer);
        assert_eq!(g.wait(fd, events::IN), all | events::ERR);
        assert_eq!(g.recv(fd, 8, 0), Err(Errno::ECONNRESET));
        assert_eq!(g.recv(fd, 8, 0), Ok((0, vec![])));
    }

    #[test]
    fn shutdown_wakes_whoever_waits() {
        let (g, fd, _peer) = connected();
        let file = g.file(fd);
        let waiter = Arc::new(Waiter::new());
        file.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None);
        internet(&file).shutdown(crate::fs::Shutdown::Read).unwrap();
        assert!(waiter.ended().is_some());
    }

    #[test]
    fn a_new_socket_is_not_connected() {
        let mut g = Guest::new(&[]);
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.file(fd).poll(), OUT | events::HUP);
        assert_eq!(g.recv(fd, 8, 0), Err(Errno::ENOTCONN));
        assert_eq!(g.send(fd, b"x", None), err(Errno::EPIPE));
        let ended = g.call(nr::SHUTDOWN, [fd, SHUT_RDWR, 0, 0, 0, 0]);
        assert_eq!(ended, err(Errno::ENOTCONN));
        g.write_u32(ADDR, 0);
        let disconnect = |g: &mut Guest, fd| g.call(nr::CONNECT, [fd, g.at, 16, 0, 0, 0]);
        assert_eq!(disconnect(&mut g, fd), ret(0));
        let (mut g, fd, _peer) = connected();
        g.write_u32(ADDR, 0);
        assert_eq!(disconnect(&mut g, fd), err(Errno::EOPNOTSUPP));
    }

    #[test]
    fn a_listener_hears_nothing_from_the_mac() {
        let mut g = Guest::new(&[]);
        let any = "0.0.0.0:0".parse().unwrap();
        let fd = g.socket(INET, SOCK_STREAM + NONBLOCK);
        let accept = |g: &mut Guest, fd| g.call(nr::ACCEPT, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(accept(&mut g, fd), err(Errno::EINVAL));
        assert_eq!(g.with(nr::BIND, fd, any), ret(0));
        let bound = g.name(nr::GETSOCKNAME, fd).unwrap();
        assert_ne!(bound.port(), 0);
        for _ in 0..2 {
            assert_eq!(g.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]), ret(0));
        }
        assert_eq!(g.name(nr::GETSOCKNAME, fd), Ok(bound));
        assert_eq!(g.get(fd, (SOL_SOCKET, SO_ACCEPTCONN)), Ok(vec![1]));
        assert_eq!(g.file(fd).poll(), 0);
        assert_eq!(accept(&mut g, fd), err(Errno::EAGAIN));
        assert_eq!(
            g.connect(fd, "192.0.2.1:9".parse().unwrap()),
            err(Errno::EISCONN)
        );
        assert_eq!(g.send(fd, b"x", None), err(Errno::EPIPE));
        let own = SocketAddr::new("127.0.0.1".parse().unwrap(), bound.port());
        // macOS does not answer for a port that is bound and not open.
        let soon = Duration::from_millis(100);
        assert!(TcpStream::connect_timeout(&own, soon).is_err());

        // Shutting it down ends that, and an `accept` that waits.
        let file = g.file(fd);
        let waiter = Arc::new(Waiter::new());
        file.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None);
        assert_eq!(g.call(nr::SHUTDOWN, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert!(waiter.ended().is_some());
        assert_eq!(accept(&mut g, fd), err(Errno::EINVAL));

        // One that waits sleeps until its time is up.
        let fd = g.socket(INET6, SOCK_STREAM);
        assert_eq!(g.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]), ret(0));
        assert_ne!(g.name(nr::GETSOCKNAME, fd).unwrap().port(), 0);
        assert_eq!(g.set(fd, (SOL_SOCKET, 20), &[0, 0, 20_000, 0]), ret(0));
        let start = Instant::now();
        assert_eq!(accept(&mut g, fd), err(Errno::EAGAIN));
        assert!(start.elapsed() >= Duration::from_millis(20));

        let fd = g.socket(INET, SOCK_DGRAM);
        let refused = err(Errno::EOPNOTSUPP);
        assert_eq!(g.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]), refused);
        assert_eq!(accept(&mut g, fd), refused);
        assert_eq!(g.get(fd, (SOL_SOCKET, SO_ACCEPTCONN)), Ok(vec![0]));
        let (mut g, fd, _peer) = connected();
        let listen = g.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]);
        assert_eq!(listen, err(Errno::EINVAL));
    }

    #[test]
    fn low_ports_are_for_the_privileged() {
        let mut g = Guest::new(&[]);
        let mut bind = |port| {
            let fd = g.socket(INET, SOCK_DGRAM);
            g.with(nr::BIND, fd, SocketAddr::new([127, 0, 0, 1].into(), port))
        };
        for port in [1, 1023] {
            assert_eq!(bind(port), err(Errno::EACCES));
        }
        assert_ne!(bind(1024), err(Errno::EACCES));
        assert_eq!(bind(0), ret(0));
        g.p.set_ids_for_test(0);
        let fd = g.socket(INET, SOCK_DGRAM);
        // Taken, or this machine's to refuse: but not refused here.
        let elsewhere = "192.0.2.1:1023".parse().unwrap();
        assert_ne!(g.with(nr::BIND, fd, elsewhere), err(Errno::EACCES));
    }

    #[test]
    fn datagrams_come_whole_with_their_sender() {
        for (domain, address) in [(INET, "127.0.0.1:0"), (INET6, "[::1]:0")] {
            let peer = UdpSocket::bind(address).unwrap();
            let at = peer.local_addr().unwrap();
            let mut g = Guest::new(&[at]);
            let mut buf = vec![0; 65_536];
            let mut greet = || {
                let fd = g.socket(domain, SOCK_DGRAM);
                assert_eq!(g.file(fd).poll(), OUT);
                assert_eq!(g.name(nr::GETSOCKNAME, fd).unwrap().port(), 0);
                assert_eq!(g.send(fd, b"x", None), err(Errno::EDESTADDRREQ));
                assert_ne!(g.name(nr::GETSOCKNAME, fd).unwrap().port(), 0);
                let nowhere = SocketAddr::new(at.ip(), 0);
                assert_eq!(g.send(fd, b"x", Some(nowhere)), err(Errno::EINVAL));
                assert_eq!(g.send(fd, b"hello", Some(at)), ret(5));
                let (n, from) = peer.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..n], b"hello");
                let port = g.name(nr::GETSOCKNAME, fd).unwrap().port();
                (from.port() == port).then_some((fd, from))
            };
            // The Mac has it at the same port, unless another program has that.
            let (fd, from) = (0..5).find_map(|_| greet()).expect("the same port");

            for message in [&b"first one"[..], b"", b"second", b"third"] {
                peer.send_to(message, from).unwrap();
            }
            assert_eq!(
                g.recv(fd, 5, MSG_PEEK + MSG_TRUNC),
                Ok((9, b"first".to_vec()))
            );
            assert_eq!(g.recv(fd, 5, 0), Ok((5, b"first".to_vec())), "cut");
            assert_eq!(g.address(domain == INET6), Some(at));
            assert_eq!(g.recv(fd, 5, 0), Ok((0, vec![])), "an empty one");
            // The size is asked for without waiting, and the Mac may still
            // be delivering it.
            g.recv(fd, 0, MSG_PEEK).unwrap();
            assert_eq!(g.call(nr::IOCTL, [fd, 0x541b, g.at, 0, 0, 0]), ret(0));
            let mut next = [0; 4];
            g.p.mm.read_user(g.at, &mut next).unwrap();
            assert_eq!(u32::from_le_bytes(next), 6, "the next one's size");
            assert_eq!(g.recv(fd, 64, 0), Ok((6, b"second".to_vec())));

            // Connected, it may still say where to.
            assert_eq!(g.connect(fd, at), ret(0));
            assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(at));
            assert_eq!(g.send(fd, b"a", None), ret(1));
            assert_eq!(g.send(fd, b"b", Some(at)), ret(1));
            assert_eq!(
                peer.recv(&mut buf).unwrap() + peer.recv(&mut buf).unwrap(),
                2
            );
            g.write_u32(ADDR, 0);
            assert_eq!(g.call(nr::CONNECT, [fd, g.at, 16, 0, 0, 0]), ret(0));
            assert_eq!(g.name(nr::GETPEERNAME, fd), Err(Errno::ENOTCONN));
        }
    }

    #[test]
    fn the_largest_datagram() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = peer.local_addr().unwrap();
        let mut g = Guest::new(&[at]);
        let fd = g.socket(INET, SOCK_DGRAM);
        let data = vec![7; 40_000];
        assert_eq!(g.send(fd, &data, Some(at)), ret(40_000));
        let mut buf = vec![0; 65_536];
        assert_eq!(peer.recv(&mut buf).unwrap(), 40_000);
        let socket = InternetSocket::new(false, false, &Arc::default()).unwrap();
        let at = Route::Mac(at);
        assert_eq!(socket.send(&vec![7; 65_507], Some(at)), Ok(65_507));
        assert_eq!(
            socket.send(&vec![7; 65_508], Some(at)),
            Err(Errno::EMSGSIZE)
        );
    }

    #[test]
    fn an_ipv6_socket_sends_datagrams_to_ipv4() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = peer.local_addr().unwrap();
        let mut g = Guest::new(&[at]);
        let fd = g.socket(INET6, SOCK_DGRAM);
        assert_eq!(g.send(fd, b"x", Some(at)), ret(1));
        assert_eq!(g.connect(fd, at), ret(0));
        let mapped = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), at.port());
        assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(mapped));
        let fd = g.socket(INET6, SOCK_STREAM);
        assert_eq!(g.connect(fd, at), err(Errno::EINVAL), "TCP does not");
    }

    #[test]
    fn addresses_that_are_not() {
        let mut g = Guest::new(&[]);
        let fd = g.socket(INET, SOCK_STREAM);
        for (len, errno) in [(1, Errno::EINVAL), (129, Errno::EINVAL)] {
            let args = [fd, g.at, len, 0, 0, 0];
            assert_eq!(g.call(nr::CONNECT, args), err(errno));
        }
        assert_eq!(
            g.call(nr::CONNECT, [fd, 8, 16, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // The largest there may be is read.
        let raw = to_linux(deserted());
        g.p.mm.write_user(g.at, &raw).unwrap();
        let args = [fd, g.at, 128, 0, 0, 0];
        assert_eq!(g.call(nr::CONNECT, args), err(Errno::ECONNREFUSED));
    }

    #[test]
    fn options_and_what_they_give_back() {
        let mut g = Guest::new(&[]);
        let tcp = g.socket(INET, SOCK_STREAM);
        let udp = g.socket(INET, SOCK_DGRAM);
        let udp6 = g.socket(INET6, SOCK_DGRAM);
        // On or off, whatever the number.
        let flags = [
            (tcp, (1, 2)),
            (tcp, (1, 9)),
            (tcp, (1, 10)),
            (tcp, (1, 15)),
            (tcp, (6, 1)),
            (udp6, (1, 2)),
            (udp6, (1, 6)),
            (udp6, (41, 26)),
        ];
        for (fd, option) in flags {
            assert_eq!(g.get(fd, option), Ok(vec![0]), "{option:?}");
            assert_eq!(g.set(fd, option, &[5]), ret(0));
            assert_eq!(g.get(fd, option), Ok(vec![1]), "{option:?}");
            assert_eq!(g.set(fd, option, &[0]), ret(0));
            assert_eq!(g.get(fd, option), Ok(vec![0]), "{option:?}");
        }
        for option in [(41, 19), (0, 34)] {
            let fd = if option.0 == 0 {
                g.socket(INET, SOCK_DGRAM)
            } else {
                udp6
            };
            assert_eq!(g.get(fd, option), Ok(vec![1]), "on to begin with");
            assert_eq!(g.set(fd, option, &[0]), ret(0));
            assert_eq!(g.get(fd, option), Ok(vec![0]));
        }
        let numbers = [
            (tcp, (6, 4), 77),
            (tcp, (6, 5), 33),
            (tcp, (6, 6), 5),
            (tcp, (0, 1), 16),
            (tcp, (0, 2), 44),
            (udp, (0, 33), 3),
            (udp6, (41, 16), 9),
            (udp6, (41, 18), 8),
            (udp6, (41, 67), 32),
        ];
        for (fd, option, value) in numbers {
            assert_eq!(g.set(fd, option, &[value]), ret(0), "{option:?}");
            assert_eq!(g.get(fd, option), Ok(vec![value]), "{option:?}");
        }
        // Remembered, and nothing more.
        let kept = [
            (tcp, (1, 12)),
            (tcp, (6, 3)),
            (tcp, (6, 12)),
            (udp6, (0, 1)),
            (udp6, (0, 2)),
            (udp6, (0, 33)),
            (udp6, (0, 34)),
        ];
        for (fd, option) in kept {
            assert_eq!(g.get(fd, option), Ok(vec![0]), "{option:?}");
            assert_eq!(g.set(fd, option, &[300]), ret(0), "{option:?}");
            assert_eq!(g.get(fd, option), Ok(vec![300]), "{option:?}");
        }
        assert!(g.get(tcp, (6, 2)).unwrap()[0] > 0, "TCP_MAXSEG");
        // A single byte does for the IP ones.
        g.p.mm.write_user(g.at + DATA, &[9, 9, 9, 9]).unwrap();
        for len in [1, 3] {
            let args = [tcp, 0, 1, g.at + DATA, len, 0];
            assert_eq!(g.call(nr::SETSOCKOPT, args), ret(0));
            assert_ne!(g.get(tcp, (0, 1)).unwrap()[0], 16);
            assert!(g.get(tcp, (0, 1)).unwrap()[0] < 10);
            g.p.mm.write_user(g.at + DATA, &[9, 9, 9, 9]).unwrap();
        }
        for (option, len) in [((0, 1), 0), ((1, 9), 3), ((1, 13), 7)] {
            let args = [tcp, option.0, option.1, g.at + DATA, len, 0];
            assert_eq!(g.call(nr::SETSOCKOPT, args), err(Errno::EINVAL));
        }
    }

    #[test]
    fn options_there_are_not() {
        let mut g = Guest::new(&[]);
        let tcp = g.socket(INET, SOCK_STREAM);
        let udp = g.socket(INET, SOCK_DGRAM);
        for (fd, option) in [
            (tcp, (1, 60)),
            (tcp, (41, 16)),
            (tcp, (41, 18)),
            (tcp, (41, 19)),
            (tcp, (41, 26)),
            (tcp, (41, 67)),
            (udp, (6, 1)),
            (udp, (6, 2)),
            (udp, (6, 3)),
            (udp, (6, 4)),
            (udp, (6, 5)),
            (udp, (6, 6)),
            // `UDP_SEGMENT`, which QUIC does without if it must.
            (udp, (17, 103)),
        ] {
            assert_eq!(g.set(fd, option, &[1]), err(Errno::ENOPROTOOPT));
            assert_eq!(g.get(fd, option), Err(Errno::ENOPROTOOPT), "{option:?}");
        }
        let mark = (SOL_SOCKET, SO_MARK);
        for name in [SO_SNDBUFFORCE, SO_RCVBUFFORCE, SO_MARK] {
            assert_eq!(g.set(tcp, (SOL_SOCKET, name), &[1]), err(Errno::EPERM));
        }
        g.p.set_ids_for_test(0);
        assert_eq!(g.set(tcp, mark, &[7]), ret(0));
        assert_eq!(g.get(tcp, mark), Ok(vec![7]));
    }

    #[test]
    fn what_a_socket_says_of_itself() {
        let mut g = Guest::new(&[]);
        for (domain, kind, protocol) in [
            (INET, SOCK_STREAM, 6),
            (INET6, SOCK_STREAM, 6),
            (INET, SOCK_DGRAM, 17),
        ] {
            let fd = g.socket(domain, kind);
            let small = |n: u64| Ok(vec![i32::try_from(n).unwrap()]);
            assert_eq!(g.get(fd, (SOL_SOCKET, SO_DOMAIN)), small(domain));
            assert_eq!(g.get(fd, (SOL_SOCKET, SO_TYPE)), small(kind));
            assert_eq!(g.get(fd, (SOL_SOCKET, SO_PROTOCOL)), small(protocol));
            let nobody = Ok(vec![0, -1, -1]);
            assert_eq!(g.get(fd, (SOL_SOCKET, SO_PEERCRED)), nobody);
        }
        let fd = g.socket(INET, SOCK_STREAM);
        let linger = (SOL_SOCKET, SO_LINGER);
        assert_eq!(g.get(fd, linger), Ok(vec![0, 0]));
        assert_eq!(g.set(fd, linger, &[1, 7]), ret(0));
        assert_eq!(g.get(fd, linger), Ok(vec![1, 7]));
        assert_eq!(g.set(fd, linger, &[0, 7]), ret(0));
        assert_eq!(g.get(fd, linger), Ok(vec![0, 0]));
    }

    #[test]
    fn buffers_are_kept_within_bounds() {
        let mut g = Guest::new(&[]);
        let fd = g.socket(INET, SOCK_STREAM);
        let (send, receive) = ((SOL_SOCKET, 7), (SOL_SOCKET, 8));
        for option in [send, receive] {
            assert!(g.get(fd, option).unwrap()[0] > 0);
        }
        assert_eq!(g.set(fd, send, &[50_000]), ret(0));
        assert_eq!(g.set(fd, receive, &[60_000]), ret(0));
        assert_eq!(g.get(fd, send), Ok(vec![100_000]), "twice, as on Linux");
        assert_eq!(g.get(fd, receive), Ok(vec![120_000]));
        assert_eq!(g.set(fd, send, &[1]), ret(0));
        assert_eq!(g.get(fd, send), Ok(vec![4096]));
        assert_eq!(g.set(fd, send, &[-1]), ret(0));
        assert_eq!(g.get(fd, send), Ok(vec![8 << 20]));
    }

    #[test]
    fn time_limits() {
        let (mut g, fd, _peer) = connected();
        let (receive, send) = ((SOL_SOCKET, 20), (SOL_SOCKET, 21));
        assert_eq!(g.set(fd, receive, &[0, 0, 20_000, 0]), ret(0));
        assert_eq!(g.get(fd, receive), Ok(vec![0, 0, 20_000, 0]));
        assert_eq!(g.get(fd, send), Ok(vec![0; 4]));
        let start = Instant::now();
        assert_eq!(g.recv(fd, 8, 0), Err(Errno::EAGAIN));
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert_eq!(g.set(fd, send, &[3, 0, 0, 0]), ret(0));
        assert_eq!(g.get(fd, send), Ok(vec![3, 0, 0, 0]));
    }

    #[test]
    fn an_edge_triggered_entry_reports_each_arrival_once() {
        let (g, fd, mut peer) = connected();
        let file = g.file(fd);
        let epoll = crate::fs::Epoll::new();
        let wanted = events::IN | crate::fs::EPOLLET;
        epoll.add(1, &file, wanted, 5).unwrap();
        epoll.collect(8);
        for _ in 0..3 {
            let waiter = Arc::new(Waiter::new());
            epoll.wait(&waiter);
            assert_eq!(waiter.ended(), None, "nothing since");
            peer.write_all(b"x").unwrap();
            let until = Instant::now() + Duration::from_secs(20);
            assert_eq!(waiter.wait(Some(until)), crate::wait::WaitEnd::Woken);
            assert_eq!(epoll.collect(8), [(events::IN, 5)]);
            assert_eq!(epoll.collect(8), []);
        }
    }

    fn at(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    impl Guest {
        /// A listening socket bound to `address`, and where that is.
        fn listener(&mut self, domain: u64, address: &str) -> (u64, SocketAddr) {
            let fd = self.socket(domain, SOCK_STREAM + NONBLOCK);
            assert_eq!(self.with(nr::BIND, fd, at(address)), ret(0));
            assert_eq!(self.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]), ret(0));
            (fd, self.name(nr::GETSOCKNAME, fd).unwrap())
        }

        /// Accepts a connection: its descriptor and who connected.
        fn accept(&mut self, fd: u64, ipv6: bool) -> (u64, SocketAddr) {
            self.write_u32(LEN, 128);
            let args = [fd, self.at + ADDR, self.at + LEN, SOCK_CLOEXEC, 0, 0];
            match self.call(nr::ACCEPT4, args) {
                Ok(SyscallResult::Return(fd)) if fd < 1024 => (fd, self.address(ipv6).unwrap()),
                other => panic!("{other:?}"),
            }
        }

        fn close(&mut self, fd: u64) {
            assert_eq!(self.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        }

        fn bound(&mut self, domain: u64, kind: u64, address: &str) -> (u64, SocketAddr) {
            let fd = self.socket(domain, kind);
            assert_eq!(self.with(nr::BIND, fd, at(address)), ret(0));
            (fd, self.name(nr::GETSOCKNAME, fd).unwrap())
        }
    }

    #[test]
    fn programs_connect_to_each_other() {
        // Where one listens, and the ways to it with where they lead.
        let cases = [
            (INET, "127.0.0.1:0", INET, "127.0.0.1", "127.0.0.1"),
            (INET, "0.0.0.0:0", INET, "0.0.0.0", "127.0.0.1"),
            (INET, "0.0.0.0:0", INET, "10.0.2.15", "10.0.2.15"),
            (INET, "0.0.0.0:0", INET, "127.0.0.9", "127.0.0.1"),
            (INET6, "[::1]:0", INET6, "::1", "::1"),
            (INET6, "[::]:0", INET6, "::", "::1"),
            (INET6, "[::]:0", INET, "127.0.0.1", "127.0.0.1"),
            (INET, "0.0.0.0:0", INET6, "::ffff:127.0.0.1", "127.0.0.1"),
        ];
        for (domain, address, from, to, source) in cases {
            let mut g = Guest::new(&[]);
            let (listener, port) = g.listener(domain, address);
            assert_eq!(g.file(listener).poll(), 0);
            let to = SocketAddr::new(to.parse().unwrap(), port.port());
            let fd = g.socket(from, SOCK_STREAM);
            assert_eq!(g.connect(fd, to), ret(0), "{to}");
            assert_eq!(g.connect(fd, to), err(Errno::EISCONN));
            assert_eq!(g.wait(listener, events::IN), IN);

            // Each end names the other.
            let (server, peer) = g.accept(listener, domain == INET6);
            let own = g.name(nr::GETSOCKNAME, fd).unwrap();
            let plain = |address: SocketAddr| {
                SocketAddr::new(network::plain_ip(address.ip()), address.port())
            };
            assert_eq!(plain(peer), plain(own), "{to}");
            assert_eq!(plain(own).ip().to_string(), source);
            assert_ne!(own.port(), 0);
            assert_eq!(g.name(nr::GETPEERNAME, server), Ok(peer));
            let theirs = g.name(nr::GETPEERNAME, fd).unwrap();
            let ours = g.name(nr::GETSOCKNAME, server).unwrap();
            assert_eq!(plain(theirs), plain(ours));
            assert_eq!(theirs.is_ipv6(), from == INET6);
            assert_eq!(g.call(nr::FCNTL, [server, 1, 0, 0, 0, 0]), ret(1));

            // And what one sends, the other reads.
            assert_eq!(g.file(fd).poll(), OUT);
            assert_eq!(g.send(fd, b"question", None), ret(8));
            assert_eq!(g.wait(server, events::IN), IN | OUT);
            assert_eq!(g.call(nr::IOCTL, [server, 0x541b, g.at, 0, 0, 0]), ret(0));
            let mut left = [0; 4];
            g.p.mm.read_user(g.at, &mut left).unwrap();
            assert_eq!(u32::from_le_bytes(left), 8, "FIONREAD");
            assert_eq!(g.recv(server, 4, MSG_PEEK), Ok((4, b"ques".to_vec())));
            assert_eq!(g.recv(server, 64, 0), Ok((8, b"question".to_vec())));
            assert_eq!(g.address(domain == INET6), None, "TCP gives no address");
            assert_eq!(g.send(server, b"answer", None), ret(6));
            assert_eq!(g.recv(fd, 64, 0), Ok((6, b"answer".to_vec())));
        }
    }

    #[test]
    fn how_a_connection_between_programs_ends() {
        let mut g = Guest::new(&[]);
        let (listener, to) = g.listener(INET, "127.0.0.1:0");
        let joined = |g: &mut Guest| {
            let fd = g.socket(INET, SOCK_STREAM);
            assert_eq!(g.connect(fd, to), ret(0));
            (fd, g.accept(listener, false).0)
        };
        let shutdown = |g: &mut Guest, fd, how| g.call(nr::SHUTDOWN, [fd, how, 0, 0, 0, 0]);

        // One way, then the other.
        let (fd, server) = joined(&mut g);
        assert_eq!(shutdown(&mut g, fd, SHUT_WR), ret(0));
        assert_eq!(g.recv(server, 8, 0), Ok((0, vec![])));
        assert_eq!(g.send(server, b"still", None), ret(5));
        assert_eq!(g.recv(fd, 8, 0), Ok((5, b"still".to_vec())));
        assert_eq!(g.send(fd, b"x", None), err(Errno::EPIPE));
        g.close(server);
        assert_eq!(
            g.wait(fd, events::IN),
            IN | OUT | events::RDHUP | events::HUP
        );
        assert_eq!(g.recv(fd, 8, 0), Ok((0, vec![])));

        // One that stops reading does not stop the other's sending.
        let (fd, server) = joined(&mut g);
        assert_eq!(shutdown(&mut g, fd, 0), ret(0));
        assert_eq!(g.file(fd).poll(), IN | OUT | events::RDHUP);
        assert_eq!(g.recv(fd, 8, 0), Ok((0, vec![])));
        assert_eq!(g.file(server).poll(), OUT);
        assert_eq!(g.send(server, b"more", None), ret(4));
        assert_eq!(g.recv(fd, 8, 0), Ok((4, b"more".to_vec())));

        // A listener that closes ends the connections nobody accepted.
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, to), ret(0));
        assert_eq!(shutdown(&mut g, listener, SHUT_RDWR), ret(0));
        assert_eq!(g.recv(fd, 8, 0), Ok((0, vec![])));
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, to), err(Errno::ECONNREFUSED));
        // The refused socket can try again.
        assert_eq!(g.call(nr::LISTEN, [listener, 5, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.connect(fd, to), ret(0));
        g.close(listener);
        assert_eq!(g.recv(fd, 8, 0), Ok((0, vec![])));
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, to), err(Errno::ECONNREFUSED));
    }

    #[test]
    fn who_waits_hears_of_other_programs() {
        let mut g = Guest::new(&[]);
        let (listener, to) = g.listener(INET, "127.0.0.1:0");
        // The host tells of a new socket's first state a little later, which
        // wakes who waits by then; those who wait look again.
        let quiet = |queue: &dyn Fn(&Arc<Waiter>)| {
            for _ in 0..100 {
                let waiter = Arc::new(Waiter::new());
                queue(&waiter);
                std::thread::sleep(Duration::from_millis(1));
                if waiter.ended().is_none() {
                    return waiter;
                }
            }
            panic!("woken again and again");
        };
        let sleeper = |g: &Guest, fd, wanted| {
            let file = g.file(fd);
            quiet(&|waiter| file.wait(waiter, wanted))
        };
        let accepts = sleeper(&g, listener, events::IN);
        let fd = g.socket(INET, SOCK_STREAM + NONBLOCK);
        let file = g.file(fd);
        let connects = quiet(&|waiter| file.watch(waiter, events::IN | events::OUT));
        assert_eq!(g.connect(fd, to), ret(0));
        assert!(accepts.ended().is_some());
        assert!(connects.ended().is_some());
        let (server, _) = g.accept(listener, false);
        let reads = sleeper(&g, server, events::IN);
        // As much as fits, and then the reader makes room.
        let chunk = vec![7; 60_000];
        while g.send(fd, &chunk, None) != err(Errno::EAGAIN) {}
        assert!(reads.ended().is_some());
        let writes = sleeper(&g, fd, events::OUT);
        g.recv(server, 60_000, 0).unwrap();
        assert!(writes.ended().is_some());

        let (udp, to) = g.bound(INET, SOCK_DGRAM, "127.0.0.1:0");
        let reads = sleeper(&g, udp, events::IN);
        assert_eq!(g.send(udp, b"x", Some(to)), ret(1));
        assert!(reads.ended().is_some());
    }

    #[test]
    fn a_port_is_one_sockets_unless_shared() {
        let reuse = [(SOL_SOCKET, 2), (SOL_SOCKET, 15)];
        // Two addresses at one port, whether they are in each other's way,
        // and what lets them share it.
        for (first, second, apart) in [
            ((INET, "127.0.0.1"), (INET, "127.0.0.1"), false),
            ((INET, "0.0.0.0"), (INET, "127.0.0.1"), false),
            ((INET, "127.0.0.1"), (INET, "0.0.0.0"), false),
            ((INET, "127.0.0.1"), (INET, "127.0.0.2"), true),
            ((INET, "127.0.0.1"), (INET6, "::1"), true),
            ((INET6, "::"), (INET, "0.0.0.0"), false),
            ((INET, "10.0.2.15"), (INET6, "::"), false),
        ] {
            for kind in [SOCK_STREAM, SOCK_DGRAM] {
                for shared in [None, Some(reuse[0]), Some(reuse[1])] {
                    let mut g = Guest::new(&[]);
                    let mut bind = |(domain, address): (u64, &str), port| {
                        let fd = g.socket(domain, kind);
                        if let Some(option) = shared {
                            assert_eq!(g.set(fd, option, &[1]), ret(0));
                        }
                        let address = SocketAddr::new(address.parse().unwrap(), port);
                        let done = g.with(nr::BIND, fd, address);
                        (done, g.name(nr::GETSOCKNAME, fd).unwrap().port())
                    };
                    let (done, port) = bind(first, 0);
                    assert_eq!(done, ret(0));
                    let expected = if apart || shared.is_some() {
                        ret(0)
                    } else {
                        err(Errno::EADDRINUSE)
                    };
                    let (done, _) = bind(second, port);
                    assert_eq!(done, expected, "{first:?} {second:?} {shared:?}");
                }
            }
        }

        // `SO_REUSEADDR` does not share a listener's port.
        let mut g = Guest::new(&[]);
        let mut sockets = Vec::new();
        let mut port = 0;
        for _ in 0..2 {
            let fd = g.socket(INET, SOCK_STREAM);
            assert_eq!(g.set(fd, reuse[0], &[1]), ret(0));
            let address = SocketAddr::new([127, 0, 0, 1].into(), port);
            assert_eq!(g.with(nr::BIND, fd, address), ret(0));
            port = g.name(nr::GETSOCKNAME, fd).unwrap().port();
            sockets.push(fd);
        }
        let listen = |g: &mut Guest, fd| g.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]);
        assert_eq!(listen(&mut g, sockets[0]), ret(0));
        assert_eq!(listen(&mut g, sockets[1]), err(Errno::EADDRINUSE));
        let third = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.set(third, reuse[0], &[1]), ret(0));
        let address = SocketAddr::new([127, 0, 0, 1].into(), port);
        let taken = err(Errno::EADDRINUSE);
        assert_eq!(g.with(nr::BIND, third, address), taken);
        // Closed, it is free again.
        g.close(sockets[0]);
        assert_eq!(listen(&mut g, sockets[1]), ret(0));
        g.close(sockets[1]);
        assert_eq!(g.with(nr::BIND, third, address), ret(0));
        let again = g.with(nr::BIND, third, address);
        assert_eq!(again, err(Errno::EINVAL), "bound already");
    }

    #[test]
    fn listeners_may_share_a_port_with_reuseport() {
        let mut g = Guest::new(&[]);
        let mut port = 0;
        for _ in 0..2 {
            let fd = g.socket(INET, SOCK_STREAM);
            assert_eq!(g.set(fd, (SOL_SOCKET, 15), &[1]), ret(0));
            let address = SocketAddr::new([127, 0, 0, 1].into(), port);
            assert_eq!(g.with(nr::BIND, fd, address), ret(0));
            port = g.name(nr::GETSOCKNAME, fd).unwrap().port();
            assert_eq!(g.call(nr::LISTEN, [fd, 5, 0, 0, 0, 0]), ret(0));
        }
    }

    #[test]
    fn an_ipv6_socket_may_leave_ipv4_to_another() {
        let mut g = Guest::new(&[]);
        let v6 = g.socket(INET6, SOCK_STREAM + NONBLOCK);
        assert_eq!(g.set(v6, (41, 26), &[1]), ret(0));
        assert_eq!(g.with(nr::BIND, v6, at("[::]:0")), ret(0));
        assert_eq!(g.call(nr::LISTEN, [v6, 5, 0, 0, 0, 0]), ret(0));
        let port = g.name(nr::GETSOCKNAME, v6).unwrap().port();
        let to = SocketAddr::new([127, 0, 0, 1].into(), port);
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, to), err(Errno::ECONNREFUSED));
        g.listener(INET, &to.to_string());
        assert_eq!(g.connect(fd, to), ret(0));
        assert_eq!(g.file(v6).poll(), 0);
    }

    #[test]
    fn a_connection_from_a_bound_socket() {
        let mut g = Guest::new(&[]);
        let (listener, to) = g.listener(INET, "0.0.0.0:0");
        let to = SocketAddr::new([127, 0, 0, 1].into(), to.port());
        let (fd, own) = g.bound(INET, SOCK_STREAM, "127.0.0.5:0");
        assert_eq!(own.ip().to_string(), "127.0.0.5");
        assert_eq!(g.connect(fd, to), ret(0));
        assert_eq!(g.accept(listener, false).1, own);
        // But a loopback address leads nowhere else.
        let outside = at("192.0.2.1:9");
        let (fd, _) = g.bound(INET, SOCK_STREAM, "127.0.0.1:0");
        assert_eq!(g.connect(fd, outside), err(Errno::EINVAL));
        let (fd, _) = g.bound(INET, SOCK_DGRAM, "127.0.0.1:0");
        assert_eq!(g.connect(fd, outside), err(Errno::EINVAL));
        assert_eq!(g.send(fd, b"x", Some(outside)), err(Errno::EINVAL));
        for kind in [SOCK_STREAM, SOCK_DGRAM] {
            let fd = g.socket(INET, kind);
            let elsewhere = g.with(nr::BIND, fd, at("192.0.2.1:0"));
            assert_eq!(elsewhere, err(Errno::EADDRNOTAVAIL));
            let group = g.with(nr::BIND, fd, at("224.0.0.251:0"));
            let expected = if kind == SOCK_DGRAM {
                ret(0)
            } else {
                err(Errno::EADDRNOTAVAIL)
            };
            assert_eq!(group, expected);
        }
    }

    #[test]
    fn datagrams_between_programs() {
        for (domain, address) in [(INET, "0.0.0.0:0"), (INET6, "[::]:0")] {
            let mut g = Guest::new(&[]);
            let (server, bound) = g.bound(domain, SOCK_DGRAM + NONBLOCK, address);
            let localhost = if domain == INET { "127.0.0.1" } else { "::1" };
            let localhost = |port| SocketAddr::new(localhost.parse().unwrap(), port);
            let to = localhost(bound.port());
            let fd = g.socket(domain, SOCK_DGRAM + NONBLOCK);
            assert_eq!(g.recv(server, 8, 0), Err(Errno::EAGAIN));
            assert_eq!(g.send(fd, b"first one", Some(to)), ret(9));
            assert_eq!(g.send(fd, b"", Some(to)), ret(0));
            let own = localhost(g.name(nr::GETSOCKNAME, fd).unwrap().port());
            assert_eq!(g.file(server).poll(), IN | OUT);
            assert_eq!(g.call(nr::IOCTL, [server, 0x541b, g.at, 0, 0, 0]), ret(0));
            let mut next = [0; 4];
            g.p.mm.read_user(g.at, &mut next).unwrap();
            assert_eq!(u32::from_le_bytes(next), 9, "FIONREAD");
            let got = g.recv(server, 5, MSG_PEEK + MSG_TRUNC);
            assert_eq!(got, Ok((9, b"first".to_vec())));
            assert_eq!(g.recv(server, 5, 0), Ok((5, b"first".to_vec())));
            assert_eq!(g.address(domain == INET6), Some(own));
            assert_eq!(g.recv(server, 5, 0), Ok((0, vec![])));
            assert_eq!(g.file(server).poll(), OUT);

            // Connected, it hears only its peer, and learns if there is none.
            assert_eq!(g.connect(server, own), ret(0));
            assert_eq!(g.name(nr::GETPEERNAME, server), Ok(own));
            assert_eq!(g.name(nr::GETSOCKNAME, server), Ok(to));
            let other = g.socket(domain, SOCK_DGRAM);
            assert_eq!(g.send(other, b"other", Some(to)), ret(5));
            assert_eq!(g.recv(server, 8, 0), Err(Errno::EAGAIN));
            assert_eq!(g.send(fd, b"peer", Some(to)), ret(4));
            assert_eq!(g.recv(server, 8, 0), Ok((4, b"peer".to_vec())));
            assert_eq!(g.send(server, b"back", None), ret(4));
            assert_eq!(g.recv(fd, 8, 0), Ok((4, b"back".to_vec())));
            g.close(fd);
            assert_eq!(g.send(server, b"x", None), err(Errno::ECONNREFUSED));

            // Shut down, it reads an end; disconnected, it hears all again.
            assert_eq!(g.file(server).poll(), OUT);
            assert_eq!(g.call(nr::SHUTDOWN, [server, SHUT_WR, 0, 0, 0, 0]), ret(0));
            assert_eq!(g.file(server).poll(), OUT);
            g.write_u32(ADDR, 0);
            let disconnect = [server, g.at, 16, 0, 0, 0];
            assert_eq!(g.call(nr::CONNECT, disconnect), ret(0));
            assert_eq!(g.name(nr::GETPEERNAME, server), Err(Errno::ENOTCONN));
            assert_eq!(g.name(nr::GETSOCKNAME, server), Ok(bound));
            assert_eq!(g.send(other, b"other", Some(to)), ret(5));
            assert_eq!(g.recv(server, 8, 0), Ok((5, b"other".to_vec())));
            assert_eq!(g.connect(server, to), ret(0));
            assert_eq!(g.send(server, b"self", None), ret(4));
            assert_eq!(g.call(nr::SHUTDOWN, [server, 0, 0, 0, 0, 0]), ret(0));
            assert_eq!(g.file(server).poll(), IN | OUT | events::RDHUP);
            assert_eq!(g.recv(server, 8, 0), Ok((4, b"self".to_vec())));
            assert_eq!(g.file(server).poll(), IN | OUT | events::RDHUP);
            assert_eq!(g.recv(server, 8, 0), Ok((0, vec![])));
        }
    }

    #[test]
    fn datagrams_nobody_reads_are_lost_past_a_limit() {
        let mut g = Guest::new(&[]);
        let (server, to) = g.bound(INET, SOCK_DGRAM + NONBLOCK, "127.0.0.1:0");
        let fd = g.socket(INET, SOCK_DGRAM);
        let sent = 20;
        for _ in 0..2 {
            for _ in 0..sent {
                assert_eq!(g.send(fd, &[1; 20_000], Some(to)), ret(20_000));
            }
            let mut got = 0;
            while g.recv(server, 20_000, 0).is_ok() {
                got += 1;
            }
            assert_eq!(got, 212_992 / 20_256);
        }
        let socket = InternetSocket::new(false, false, &Arc::default()).unwrap();
        let to = Route::Program(to);
        assert_eq!(socket.send(&[0; 65_507], Some(to)), Ok(65_507));
        let long = socket.send(&[0; 65_508], Some(to));
        assert_eq!(long, Err(Errno::EMSGSIZE));
    }

    #[test]
    fn a_socket_hears_both_programs_and_the_mac() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let outside = peer.local_addr().unwrap();
        let mut g = Guest::new(&[outside]);
        let (fd, own) = g.bound(INET, SOCK_DGRAM, "0.0.0.0:0");
        let own = SocketAddr::new([127, 0, 0, 1].into(), own.port());
        assert_eq!(g.send(fd, b"x", Some(outside)), ret(1));
        let (_, from) = peer.recv_from(&mut [0; 8]).unwrap();
        assert_eq!(g.send(fd, b"inside", Some(own)), ret(6));
        peer.send_to(b"outside", from).unwrap();
        // Loopback delivers before the send returns.
        assert_eq!(g.file(fd).poll(), IN | OUT);
        assert_eq!(g.recv(fd, 8, 0), Ok((6, b"inside".to_vec())));
        assert_eq!(g.recv(fd, 8, 0), Ok((7, b"outside".to_vec())));
        assert_eq!(g.address(false), Some(outside));
        // Connected to the outside, it does not hear programs.
        assert_eq!(g.connect(fd, outside), ret(0));
        assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(outside));
        assert_eq!(g.send(fd, b"inside", Some(own)), ret(6));
        peer.send_to(b"outside", from).unwrap();
        assert_eq!(g.recv(fd, 8, 0), Ok((7, b"outside".to_vec())));
        // And connected to a program, not the outside.
        assert_eq!(g.connect(fd, own), ret(0));
        assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(own));
        peer.send_to(b"outside", from).unwrap();
        assert_eq!(g.send(fd, b"inside", None), ret(6));
        assert_eq!(g.recv(fd, 8, 0), Ok((6, b"inside".to_vec())));
        assert_eq!(g.file(fd).poll(), OUT);
        assert_eq!(g.connect(fd, outside), ret(0), "and back");
        assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(outside));
    }

    #[test]
    fn a_bound_port_is_also_the_one_outside() {
        let (server, outside) = server("127.0.0.1:0");
        let mut g = Guest::new(&[outside]);
        // Unless something of the Mac's has that port, so a few are tried.
        let same = (0..10).any(|_| {
            let (fd, own) = g.bound(INET, SOCK_STREAM, "0.0.0.0:0");
            assert_eq!(g.connect(fd, outside), ret(0));
            let (_peer, from) = server.accept().unwrap();
            // The program keeps to the port it was told of.
            let name = SocketAddr::new(from.ip(), own.port());
            assert_eq!(g.name(nr::GETSOCKNAME, fd), Ok(name));
            from == name
        });
        assert!(same);
        // One connected to a program stays with it.
        let (_, to) = g.listener(INET, "127.0.0.1:0");
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, to), ret(0));
        assert_eq!(g.connect(fd, outside), err(Errno::EISCONN));
        assert_eq!(g.name(nr::GETPEERNAME, fd), Ok(to));
    }

    #[test]
    fn a_port_the_mac_uses_is_free_for_programs() {
        let taken = UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let mut g = Guest::new(&[]);
        let any = format!("0.0.0.0:{port}");
        let (_, own) = g.bound(INET, SOCK_DGRAM, &any);
        assert_eq!(own.port(), port);
        let (server, at) = server("127.0.0.1:0");
        let (_, own) = g.listener(INET, &at.to_string());
        assert_eq!(own, at);
        // It is the program that is reached there.
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, at), ret(0));
        server.set_nonblocking(true).unwrap();
        assert!(server.accept().is_err());
    }

    #[test]
    fn a_closed_socket_is_forgotten() {
        let (server, at) = server("127.0.0.1:0");
        let network = Network::new(vec![at]);
        let kernel = crate::kernel::Kernel::new();
        kernel.set_network(network);
        let (p, scratch) = process_of(&kernel, IDS, std::path::Path::new("/"));
        let mut g = Guest { p, at: scratch };
        let fd = g.socket(INET, SOCK_STREAM);
        assert_eq!(g.connect(fd, at), ret(0));
        let (mut peer, _) = server.accept().unwrap();
        let ino = internet(&g.file(fd)).ino();
        assert!(InternetSocket::is_watched(ino));
        assert_eq!(g.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert!(!InternetSocket::is_watched(ino));
        assert_eq!(peer.read(&mut [0; 8]).unwrap(), 0, "and closed for real");
    }
}
