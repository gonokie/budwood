//! Internet sockets: TCP and UDP over IPv4 and IPv6, each a socket of the
//! host's.
//!
//! The host's socket never blocks. A program that waits sleeps on the
//! socket's [`WaitQueue`](crate::wait::WaitQueue), as for any object the runtime implements, and
//! one host thread waits for the changes of all of them ([`Changes`]).
//!
//! What programs send each other does not go through it, but through
//! `loopback.rs`, where every socket has a [`Door`]. So a socket may listen,
//! and only other programs can connect: the Mac opens no port for it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use super::loopback::{Claim, Connection, Door, Loopback, Queue, Senders, lock, source_for, told};
use super::socket::{
    Received, Shutdown, SocketHandle, SocketType, Timeouts, Ucred, UnixSocket, next_ino,
};
use crate::errno::Errno;
use crate::network::{Route, from_host, plain_ip, to_host, to_linux};
use crate::platform::{self, SocketWatcher};
use crate::wait::{Waiter, events};

/// The most one receive takes of a stream: programs that ask for more get
/// the rest from the next.
const STREAM_MAX: usize = 1 << 20;
/// The size of the largest datagram.
const DATAGRAM_MAX: usize = 1 << 16;
/// The most data one carries over IPv4.
const MAX_PAYLOAD: usize = 65_507;
/// The least and most a send or receive buffer may be set to.
const BUFFER_MIN: usize = 2048;
const BUFFER_MAX: usize = 4 << 20;

/// Option levels, as Linux numbers them.
const SOL_SOCKET: u32 = 1;
const SOL_IP: u32 = 0;
const SOL_TCP: u32 = 6;
const SOL_IPV6: u32 = 41;
/// Options with a form of their own.
const SO_REUSEADDR: u32 = 2;
const SO_SNDBUF: u32 = 7;
const SO_RCVBUF: u32 = 8;
const SO_LINGER: u32 = 13;
const SO_REUSEPORT: u32 = 15;
const IPV6_V6ONLY: u32 = 26;
/// `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER`: whether datagrams too large for
/// the way are sent in pieces. The values that say they never are
/// (`IP_PMTUDISC_DO` and `IP_PMTUDISC_PROBE`), the one there is at first, and
/// the largest.
const IP_MTU_DISCOVER: u32 = 10;
const IPV6_MTU_DISCOVER: u32 = 23;
const WHOLE: [i32; 2] = [2, 3];
const PIECES_WANTED: i32 = 1;
const DISCOVER_MAX: i32 = 5;

/// Tells sockets' waiters of changes: one thread, waiting for all of them.
struct Changes {
    watcher: SocketWatcher,
    /// The waiters of each open socket, by its `ino`.
    queues: Mutex<BTreeMap<u64, Queue>>,
}

impl Changes {
    /// The one there is, started for the first socket.
    fn get() -> Result<&'static Self, Errno> {
        static CHANGES: OnceLock<Result<Changes, Errno>> = OnceLock::new();
        let mut started = false;
        let changes = CHANGES
            .get_or_init(|| {
                started = true;
                Ok(Self {
                    watcher: SocketWatcher::new()?,
                    queues: Mutex::default(),
                })
            })
            .as_ref()
            .map_err(|errno| *errno)?;
        if started {
            std::thread::Builder::new()
                .name("network".into())
                .spawn(|| changes.run())
                .map_err(|e| Errno::from_io(&e))?;
        }
        Ok(changes)
    }

    fn run(&self) {
        loop {
            for (ino, changed) in self.watcher.wait() {
                // The socket may have been closed since.
                let queue = lock(&self.queues).get(&ino).map(Arc::clone);
                if let Some(queue) = queue {
                    lock(&queue).notify(changed);
                }
            }
        }
    }
}

/// How far a socket has got. A UDP socket is [`Phase::Open`], or
/// [`Phase::Joined`] when connected to another program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Neither connected nor listening.
    Fresh,
    /// Listening, as far as the program knows.
    Listening,
    /// Connecting, or connected or failed without having been asked.
    Connecting,
    /// Connected, now or once.
    Open,
    /// Could not connect.
    Failed,
    /// Connected to another program, now or once.
    Joined,
}

/// How the host has an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostOption {
    /// On or off.
    Flag(i32, i32),
    /// A number.
    Number(i32, i32),
    /// Not at all: it is only remembered, being a hint, or for others.
    Kept,
}

/// The host's option for `name` of `level`, for a socket that is `ipv6`,
/// and TCP if `stream`; `None` for one there is not.
fn host_option(level: u32, name: u32, ipv6: bool, stream: bool) -> Option<HostOption> {
    use HostOption::{Flag, Kept, Number};
    Some(match (level, name) {
        (SOL_SOCKET, 6) => Flag(libc::SOL_SOCKET, libc::SO_BROADCAST),
        (SOL_SOCKET, 9) => Flag(libc::SOL_SOCKET, libc::SO_KEEPALIVE),
        (SOL_SOCKET, 10) => Flag(libc::SOL_SOCKET, libc::SO_OOBINLINE),
        // `SO_PRIORITY`, and `SO_MARK`, which routes sockets on a device.
        // And `IP_MULTICAST_ALL`: macOS gives a socket only what it joined.
        (SOL_SOCKET, 12 | 36) | (SOL_IP, 49) => Kept,
        (SOL_SOCKET, SO_REUSEPORT) => Flag(libc::SOL_SOCKET, libc::SO_REUSEPORT),
        (SOL_TCP, 1) if stream => Flag(libc::IPPROTO_TCP, libc::TCP_NODELAY),
        (SOL_TCP, 2) if stream => Number(libc::IPPROTO_TCP, libc::TCP_MAXSEG),
        // `TCP_CORK` and `TCP_QUICKACK`.
        (SOL_TCP, 3 | 12) if stream => Kept,
        (SOL_TCP, 4) if stream => Number(libc::IPPROTO_TCP, platform::TCP_KEEPIDLE),
        (SOL_TCP, 5) if stream => Number(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
        (SOL_TCP, 6) if stream => Number(libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
        // For an IPv6 socket's IPv4 packets, which macOS cannot set.
        (SOL_IP, 1 | 2 | 33 | 34) if ipv6 => Kept,
        (SOL_IP, 1) => Number(libc::IPPROTO_IP, libc::IP_TOS),
        (SOL_IP, 2) => Number(libc::IPPROTO_IP, libc::IP_TTL),
        (SOL_IP, 33) => Number(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL),
        (SOL_IP, 34) => Flag(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP),
        (SOL_IPV6, 16) if ipv6 => Number(libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
        (SOL_IPV6, 18) if ipv6 => Number(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS),
        (SOL_IPV6, 19) if ipv6 => Flag(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP),
        (SOL_IPV6, IPV6_V6ONLY) if ipv6 => Flag(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
        (SOL_IPV6, 67) if ipv6 => Number(libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        _ => return None,
    })
}

/// The size of a `struct tcp_info`, up to its `tcpi_data_segs_out`.
pub const TCP_INFO_SIZE: usize = 160;
/// States of a TCP connection, as Linux numbers them.
pub(crate) const TCP_ESTABLISHED: u8 = 1;
pub(crate) const TCP_LISTEN: u8 = 10;

/// The port of what throws away all it is sent.
const DISCARD: u16 = 9;

/// The addresses of a socket's two ends, as far as they are known here and
/// not only to the host.
#[derive(Debug, Clone, Copy, Default)]
struct Ends {
    /// Where it was bound. For a connection to another program, its own end.
    bound: Option<SocketAddr>,
    /// The other program's, in plain form.
    program: Option<SocketAddr>,
    /// Whether a UDP socket asked for this was shut down.
    ended: bool,
    /// Whether a UDP socket is connected to port 0 outside, which only
    /// chooses its own address.
    portless: bool,
}

/// A TCP or UDP socket.
#[derive(Debug)]
pub struct InternetSocket {
    host: OwnedFd,
    ino: u64,
    ipv6: bool,
    stream: bool,
    phase: Mutex<Phase>,
    timeouts: Timeouts,
    /// Options the host does not have, or has differently, by level and
    /// name.
    kept: Mutex<BTreeMap<(u32, u32), i32>>,
    ends: Mutex<Ends>,
    loopback: Arc<Loopback>,
    door: Arc<Door>,
    /// What carries a TCP connection to another program.
    pipe: Option<SocketHandle>,
}

/// A host call's result: what it returned, or its error.
fn result(returned: libc::ssize_t) -> Result<usize, Errno> {
    usize::try_from(returned).map_err(|_| Errno::last_host())
}

impl InternetSocket {
    /// A new socket: TCP if `stream`, or UDP; over IPv6 if `ipv6`, or IPv4.
    /// It meets other programs' in `loopback`.
    pub fn new(ipv6: bool, stream: bool, loopback: &Arc<Loopback>) -> Result<Self, Errno> {
        let pipe = stream
            .then(|| SocketHandle::new(UnixSocket::new(SocketType::Stream, Ucred::default())));
        Self::with_pipe(ipv6, pipe, loopback)
    }

    /// The accepting end of `connection`, on a socket like `listener`.
    fn accepted(listener: &Self, connection: Connection) -> Result<Self, Errno> {
        let Connection { pipe, local, peer } = connection;
        let socket = Self::with_pipe(listener.ipv6, Some(pipe), &listener.loopback)?;
        *lock(&socket.phase) = Phase::Joined;
        *lock(&socket.ends) = Ends {
            bound: Some(socket.seen(local)),
            program: Some(peer),
            ended: false,
            portless: false,
        };
        Ok(socket)
    }

    fn with_pipe(
        ipv6: bool,
        pipe: Option<SocketHandle>,
        loopback: &Arc<Loopback>,
    ) -> Result<Self, Errno> {
        let changes = Changes::get()?;
        let stream = pipe.is_some();
        let socket = Self {
            host: platform::internet_socket(ipv6, stream)?,
            ino: next_ino(),
            ipv6,
            stream,
            phase: Mutex::new(if stream { Phase::Fresh } else { Phase::Open }),
            timeouts: Timeouts::default(),
            kept: Mutex::default(),
            ends: Mutex::default(),
            loopback: Arc::clone(loopback),
            door: Arc::default(),
            pipe,
        };
        lock(&changes.queues).insert(socket.ino, Arc::clone(&socket.door.queue));
        changes.watcher.add(socket.host.as_raw_fd(), socket.ino)?;
        Ok(socket)
    }

    fn pipe(&self) -> &Arc<UnixSocket> {
        self.pipe.as_ref().expect("a TCP socket").socket()
    }

    /// `address`, in plain form, as a program sees it on this socket: an
    /// IPv6 one has IPv4 addresses in IPv6 form.
    fn seen(&self, address: SocketAddr) -> SocketAddr {
        match address.ip() {
            IpAddr::V4(v4) if self.ipv6 => {
                SocketAddr::new(v4.to_ipv6_mapped().into(), address.port())
            }
            _ => address,
        }
    }

    /// The address that stands for all.
    fn unspecified(&self) -> IpAddr {
        if self.ipv6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        }
    }

    /// Its inode number, from the same count as other sockets'.
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// Whether changes of the socket with this inode number are passed on.
    #[cfg(test)]
    pub(crate) fn is_watched(ino: u64) -> bool {
        lock(&Changes::get().unwrap().queues).contains_key(&ino)
    }

    /// Whether it is an IPv6 socket.
    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }

    /// Its type.
    pub fn kind(&self) -> SocketType {
        if self.stream {
            SocketType::Stream
        } else {
            SocketType::Datagram
        }
    }

    fn phase(&self) -> Phase {
        *lock(&self.phase)
    }

    /// Whether the program has it listening.
    pub fn is_listening(&self) -> bool {
        self.phase() == Phase::Listening
    }

    /// How long receiving and sending may wait, if not forever.
    pub fn timeouts(&self) -> (Option<Duration>, Option<Duration>) {
        self.timeouts.get()
    }

    /// Changes one of them: receiving's if `receive`.
    pub fn set_timeout(&self, receive: bool, timeout: Option<Duration>) {
        self.timeouts.set(receive, timeout);
    }

    /// Binds it to `address`: any, a loopback one, or the one programs have
    /// on the network; for UDP, also a group's.
    pub fn bind(&self, address: SocketAddr) -> Result<(), Errno> {
        // Lock `phase` before `ends`, matching `listen`, `join`,
        // `connect_outside`, and `shutdown`.
        let phase = lock(&self.phase);
        let mut ends = lock(&self.ends);
        if ends.bound.is_some() || !matches!(*phase, Phase::Fresh | Phase::Open) {
            return Err(Errno::EINVAL);
        }
        let ip = plain_ip(address.ip());
        let group = ip.is_multicast() && !self.stream;
        let own = ip.is_unspecified() || super::among_programs(ip).is_some();
        if !own && !group {
            return Err(Errno::EADDRNOTAVAIL);
        }
        self.claim(&mut ends, address)
    }

    /// Takes the port of `address`, or any if that is 0. A UDP socket has
    /// the same one of the Mac's if it can, to be reached from outside.
    fn claim(&self, ends: &mut Ends, address: SocketAddr) -> Result<(), Errno> {
        let ip = plain_ip(address.ip());
        let on = |level, name| self.option(level, name).is_ok_and(|value| value != 0);
        let claim = Claim {
            address: ip,
            dual: !on(SOL_IPV6, IPV6_V6ONLY),
            reuse_address: on(SOL_SOCKET, SO_REUSEADDR),
            reuse_port: on(SOL_SOCKET, SO_REUSEPORT),
        };
        let port = address.port();
        let port = self.loopback.claim(self.stream, &self.door, port, claim)?;
        let mut address = address;
        address.set_port(port);
        if !self.stream
            && !ip.is_loopback()
            && let Err(errno) = self.bind_host(address)
        {
            self.loopback.leave(self.stream, &self.door, port);
            return Err(errno);
        }
        ends.bound = Some(address);
        Ok(())
    }

    /// Binds the host's socket to the port of `address`, or to another if
    /// a program of the Mac's has that.
    fn bind_host(&self, address: SocketAddr) -> Result<(), Errno> {
        let ip = if plain_ip(address.ip()).is_multicast() {
            address.ip()
        } else {
            self.unspecified()
        };
        let bind = |port| {
            let (address, len) = to_host(SocketAddr::new(ip, port));
            // SAFETY: `address` is a valid address of `len` bytes.
            let done =
                unsafe { libc::bind(self.host.as_raw_fd(), (&raw const address).cast(), len) };
            result(done as libc::ssize_t).map(drop)
        };
        bind(address.port()).or_else(|_| bind(0))
    }

    /// Binds it if it is not yet, as Linux does when it first sends.
    fn ensure_bound(&self) -> Result<SocketAddr, Errno> {
        let mut ends = lock(&self.ends);
        if ends.bound.is_none() {
            self.claim(&mut ends, SocketAddr::new(self.unspecified(), 0))?;
        }
        Ok(ends.bound.expect("just bound"))
    }

    /// Checks that it can send outside: not from a loopback address.
    fn check_outside(&self, to: SocketAddr) -> Result<(), Errno> {
        let bound = lock(&self.ends).bound;
        let inside = bound.is_some_and(|bound| plain_ip(bound.ip()).is_loopback());
        if inside && !plain_ip(to.ip()).is_loopback() {
            Err(Errno::EINVAL)
        } else {
            Ok(())
        }
    }

    /// The address it sends from to a program at `to`, in plain form.
    fn source(&self, bound: SocketAddr, to: SocketAddr) -> SocketAddr {
        let ip = plain_ip(bound.ip());
        let ip = if ip.is_unspecified() || ip.is_multicast() {
            source_for(to.ip())
        } else {
            ip
        };
        SocketAddr::new(ip, bound.port())
    }

    /// Has it listen, for other programs: see the module's documentation.
    /// One that is not bound gets a port, as on Linux.
    pub fn listen(&self) -> Result<(), Errno> {
        if !self.stream {
            return Err(Errno::EOPNOTSUPP);
        }
        let mut phase = lock(&self.phase);
        match *phase {
            Phase::Fresh => {}
            Phase::Listening => return Ok(()),
            _ => return Err(Errno::EINVAL),
        }
        let bound = self.ensure_bound()?;
        self.loopback.listen(&self.door, bound.port())?;
        *phase = Phase::Listening;
        Ok(())
    }

    /// Accepts a connection: `EAGAIN` if none waits.
    pub fn accept(&self) -> Result<Self, Errno> {
        if !self.stream {
            return Err(Errno::EOPNOTSUPP);
        }
        if !self.is_listening() {
            return Err(Errno::EINVAL);
        }
        let connection = self.door.accept().ok_or(Errno::EAGAIN)?;
        Self::accepted(self, connection)
    }

    /// Connects to `to`. Another program is reached at once, or
    /// `ECONNREFUSED`. Outside, `EINPROGRESS` says that it has started, and
    /// `EALREADY` that it goes on; calling again says how it went.
    pub fn connect(&self, to: Route) -> Result<(), Errno> {
        match to {
            Route::Program(to) if self.stream => self.join(to),
            Route::Program(to) => {
                self.ensure_bound()?;
                self.disconnect()?;
                self.door.take_from(Senders::Only(to));
                lock(&self.ends).program = Some(to);
                *lock(&self.phase) = Phase::Joined;
                Ok(())
            }
            Route::Mac(to) => self.connect_outside(to),
        }
    }

    /// Connects a TCP socket to the program that listens at `to`.
    fn join(&self, to: SocketAddr) -> Result<(), Errno> {
        let mut phase = lock(&self.phase);
        match *phase {
            Phase::Fresh => {}
            Phase::Failed => return Err(Errno::ECONNABORTED),
            Phase::Connecting => return Err(Errno::EALREADY),
            Phase::Listening | Phase::Open | Phase::Joined => return Err(Errno::EISCONN),
        }
        let mut ends = lock(&self.ends);
        let bound = match ends.bound {
            Some(bound) => bound,
            None => SocketAddr::new(self.unspecified(), self.loopback.free_port()?),
        };
        let from = self.source(bound, to);
        self.loopback.connect(self.pipe(), from, to)?;
        ends.bound = Some(self.seen(from));
        ends.program = Some(to);
        *phase = Phase::Joined;
        drop(ends);
        drop(phase);
        // Whoever waits looks again, now at the connection.
        lock(&self.door.queue).notify(u32::MAX);
        Ok(())
    }

    fn connect_outside(&self, mut to: SocketAddr) -> Result<(), Errno> {
        self.check_outside(to)?;
        if !self.stream {
            self.ensure_bound()?;
            self.door.take_from(Senders::Outside);
            let mut ends = lock(&self.ends);
            ends.program = None;
            ends.portless = to.port() == 0;
            if ends.portless {
                // macOS refuses that port. Its own address is the same with
                // any other.
                to.set_port(DISCARD);
            }
        }
        let mut phase = lock(&self.phase);
        match *phase {
            Phase::Listening => return Err(Errno::EISCONN),
            Phase::Joined if self.stream => return Err(Errno::EISCONN),
            Phase::Failed => return Err(Errno::ECONNABORTED),
            Phase::Fresh => {
                let bound = lock(&self.ends).bound;
                if let Some(bound) = bound {
                    // Fails if an earlier attempt did it.
                    let _ = self.bind_host(bound);
                }
            }
            _ => {}
        }
        let connecting = *phase == Phase::Connecting;
        let done = platform::connect(self.host.as_raw_fd(), &to_host(to), connecting);
        *phase = match done {
            Ok(()) | Err(Errno::EISCONN) => Phase::Open,
            Err(Errno::EINPROGRESS | Errno::EALREADY) => Phase::Connecting,
            Err(_) if connecting => Phase::Failed,
            Err(_) => *phase,
        };
        done
    }

    /// Forgets the address a UDP socket is connected to. TCP connections
    /// cannot be undone.
    pub fn disconnect(&self) -> Result<(), Errno> {
        if self.stream {
            return if self.phase() == Phase::Fresh {
                Ok(())
            } else {
                Err(Errno::EOPNOTSUPP)
            };
        }
        self.door.take_from(Senders::Anyone);
        let mut ends = lock(&self.ends);
        ends.program = None;
        ends.portless = false;
        drop(ends);
        *lock(&self.phase) = Phase::Open;
        // SAFETY: an all-zero address is valid, and of family `AF_UNSPEC`.
        let nowhere: libc::sockaddr = unsafe { std::mem::zeroed() };
        let len = platform::socklen(&nowhere);
        // macOS disconnects, and then fails for the address's family.
        // SAFETY: `nowhere` is a valid address of `len` bytes.
        unsafe { libc::connect(self.host.as_raw_fd(), &raw const nowhere, len) };
        match self.peer_address() {
            Ok(_) => Err(Errno::EAFNOSUPPORT),
            Err(_) => Ok(()),
        }
    }

    /// The error it met since last asked (`SO_ERROR`), if any.
    pub fn take_error(&self) -> Option<Errno> {
        let mut phase = lock(&self.phase);
        let error = self.host_error();
        if error.is_some() && *phase == Phase::Connecting {
            *phase = Phase::Failed;
        }
        error
    }

    fn host_error(&self) -> Option<Errno> {
        match self.host_number(libc::SOL_SOCKET, libc::SO_ERROR) {
            Ok(0) => None,
            Ok(host) => Some(Errno::from_host(host)),
            Err(errno) => Some(errno),
        }
    }

    /// The address it has: a port of 0 if none yet. The Mac's own is not
    /// given away.
    pub fn address(&self) -> Result<SocketAddr, Errno> {
        let Ends { bound, program, .. } = *lock(&self.ends);
        if let (Some(bound), Some(program)) = (bound, program) {
            return Ok(self.seen(self.source(bound, program)));
        }
        if let Some(bound) = bound.filter(|bound| !plain_ip(bound.ip()).is_unspecified()) {
            return Ok(bound);
        }
        let host = platform::socket_name(self.host.as_raw_fd(), false)?;
        let mut address = host.unwrap_or(SocketAddr::new(self.unspecified(), 0));
        address = self.seen(SocketAddr::new(
            told(plain_ip(address.ip())),
            address.port(),
        ));
        if let Some(bound) = bound {
            address.set_port(bound.port());
        }
        Ok(address)
    }

    /// The address it is connected to.
    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        let ends = *lock(&self.ends);
        if let Some(program) = ends.program {
            return Ok(self.seen(program));
        }
        if ends.portless {
            return Err(Errno::ENOTCONN);
        }
        platform::socket_name(self.host.as_raw_fd(), true)?.ok_or(Errno::ENOTCONN)
    }

    /// Ends one direction, or both.
    pub fn shutdown(&self, how: Shutdown) -> Result<(), Errno> {
        let mut phase = lock(&self.phase);
        let done = match *phase {
            Phase::Listening => {
                *phase = Phase::Fresh;
                self.door.stop_listening();
                Ok(())
            }
            Phase::Joined if self.stream => {
                if how == Shutdown::Read {
                    self.pipe().stop_reading();
                } else {
                    self.pipe().shutdown(how);
                }
                Ok(())
            }
            Phase::Joined => {
                lock(&self.ends).ended |= how != Shutdown::Write;
                Ok(())
            }
            _ => {
                let how = match how {
                    Shutdown::Read => libc::SHUT_RD,
                    Shutdown::Write => libc::SHUT_WR,
                    Shutdown::Both => libc::SHUT_RDWR,
                };
                // SAFETY: `shutdown` has no memory-safety preconditions.
                let done = unsafe { libc::shutdown(self.host.as_raw_fd(), how) };
                result(done as libc::ssize_t).map(drop)
            }
        };
        drop(phase);
        // Whoever waits looks again, and sees the end.
        lock(&self.door.queue).notify(u32::MAX);
        done
    }

    /// `errno` of a send or receive: while connecting, it may be tried
    /// again when connected.
    fn while_connecting(&self, errno: Errno) -> Errno {
        if errno == Errno::ENOTCONN && self.phase() == Phase::Connecting {
            Errno::EAGAIN
        } else {
            errno
        }
    }

    /// Sends `data`, or as much of it as fits, for TCP; for UDP a datagram,
    /// to `to` if given.
    pub fn send(&self, data: &[u8], to: Option<Route>) -> Result<usize, Errno> {
        let phase = self.phase();
        if self.stream {
            return match phase {
                Phase::Fresh | Phase::Listening => Err(Errno::EPIPE),
                Phase::Joined => self.pipe().send(data, Vec::new(), None),
                _ => self.send_outside(data, None),
            };
        }
        let program = lock(&self.ends).program;
        match to.or(program.map(Route::Program)) {
            Some(Route::Program(to)) => {
                if data.len() > MAX_PAYLOAD {
                    return Err(Errno::EMSGSIZE);
                }
                let from = self.source(self.ensure_bound()?, to);
                // Linux says so to a connected socket only.
                if self.loopback.send(from, to, data) || program != Some(to) {
                    Ok(data.len())
                } else {
                    Err(Errno::ECONNREFUSED)
                }
            }
            Some(Route::Mac(to)) => {
                self.check_outside(to)?;
                self.ensure_bound()?;
                self.send_outside(data, Some(to))
            }
            None => {
                // It has a port from then on, even if it is not connected.
                self.ensure_bound()?;
                if lock(&self.ends).portless {
                    // Nothing has that port to get it.
                    return Ok(data.len());
                }
                self.send_outside(data, None)
            }
        }
    }

    fn send_outside(&self, data: &[u8], to: Option<SocketAddr>) -> Result<usize, Errno> {
        let to = to.map(to_host);
        platform::send(self.host.as_raw_fd(), data, to.as_ref(), self.stream)
            .map_err(|errno| self.while_connecting(errno))
    }

    /// Receives up to `room` bytes, or a datagram cut to that, leaving it
    /// there if `peek`.
    pub fn recv(&self, room: usize, peek: bool) -> Result<Received, Errno> {
        let joined = self.phase() == Phase::Joined;
        if self.stream && joined {
            return self.pipe().recv(room, peek);
        }
        if let Some(datagram) = self.door.datagram(peek) {
            let size = datagram.data.len();
            let mut data = datagram.data;
            data.truncate(room);
            return Ok(Received {
                data,
                size,
                address: to_linux(self.seen(datagram.from)),
                ..Received::default()
            });
        }
        if joined {
            return if lock(&self.ends).ended {
                Ok(Received::default())
            } else {
                Err(Errno::EAGAIN)
            };
        }
        let most = if self.stream {
            if room == 0 {
                return Ok(Received::default());
            }
            room.min(STREAM_MAX)
        } else {
            DATAGRAM_MAX
        };
        let mut data = Vec::<u8>::with_capacity(most);
        // SAFETY: an all-zero `sockaddr_storage` is a valid value.
        let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = platform::socklen(&from);
        // SAFETY: `data` has room for `most` bytes, and `from` for any
        // address, as `len` says.
        let got = unsafe {
            libc::recvfrom(
                self.host.as_raw_fd(),
                data.as_mut_ptr().cast(),
                most,
                if peek { libc::MSG_PEEK } else { 0 },
                (&raw mut from).cast(),
                &raw mut len,
            )
        };
        let size = result(got).map_err(|errno| self.while_connecting(errno))?;
        // SAFETY: the host wrote that many bytes, at most `most`.
        unsafe { data.set_len(size) };
        data.truncate(room);
        let from = if self.stream { None } else { from_host(&from) };
        Ok(Received {
            data,
            size,
            address: from.map(to_linux).unwrap_or_default(),
            ..Received::default()
        })
    }

    /// How many bytes there are to read, or for UDP in the next datagram.
    pub fn available(&self) -> Result<u32, Errno> {
        let joined = self.phase() == Phase::Joined;
        let here = if self.stream && joined {
            Some(self.pipe().available())
        } else {
            self.door.next_size().or(joined.then_some(0))
        };
        match here {
            Some(bytes) => Ok(u32::try_from(bytes).expect("small")),
            None => platform::unread(self.host.as_raw_fd()),
        }
    }

    /// Its readiness, as Linux's `poll` reports it.
    pub fn poll(&self) -> u32 {
        match self.phase() {
            Phase::Fresh => events::OUT + events::WRNORM + events::HUP,
            Phase::Listening => self.door.poll(),
            Phase::Joined if self.stream => self.pipe().poll(),
            Phase::Joined => {
                let ended = events::IN + events::RDNORM + events::RDHUP;
                let ended = if lock(&self.ends).ended { ended } else { 0 };
                (self.door.poll() | ended) + events::OUT + events::WRNORM
            }
            _ => self.door.poll() | platform::socket_readiness(self.host.as_raw_fd()),
        }
    }

    /// Wakes `waiter` when any of `wanted` happens, or at once if one
    /// already has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.watch(waiter, wanted);
        // What happened before it was queued woke nobody.
        if self.poll() & events::watched(wanted) != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        lock(&self.door.queue).add(waiter, events::watched(wanted));
        if let Some(pipe) = &self.pipe {
            pipe.watch(waiter, wanted);
        }
    }

    fn host_number(&self, level: i32, name: i32) -> Result<i32, Errno> {
        platform::socket_option(self.host.as_raw_fd(), level, name)
    }

    fn set_host<T: Copy>(&self, level: i32, name: i32, value: T) -> Result<(), Errno> {
        platform::set_socket_option(self.host.as_raw_fd(), level, name, value)
    }

    fn set_host_buffer(&self, name: i32, size: usize) -> Result<(), Errno> {
        let size = i32::try_from(size).expect("at most BUFFER_MAX");
        self.set_host(libc::SOL_SOCKET, name, size)
    }

    /// Sets option `name` of `level` to `value`, all but `SO_LINGER`:
    /// `ENOPROTOOPT` for one there is not, as on a Linux without it.
    pub fn set_option(&self, level: u32, name: u32, value: i32) -> Result<(), Errno> {
        let keep = |value| {
            lock(&self.kept).insert((level, name), value);
        };
        match (level, name) {
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                // Read as unsigned: a negative size asks for the most.
                let size = value.cast_unsigned() as usize;
                let size = size.clamp(BUFFER_MIN, BUFFER_MAX);
                let host = if name == SO_SNDBUF {
                    libc::SO_SNDBUF
                } else {
                    libc::SO_RCVBUF
                };
                self.set_host_buffer(host, size)?;
                // Linux gives back twice what was set, for its own use.
                keep(i32::try_from(2 * size).expect("small"));
                return Ok(());
            }
            (SOL_SOCKET, SO_REUSEADDR) => {
                platform::reuse_address(self.host.as_raw_fd(), self.stream, value != 0)?;
                keep(i32::from(value != 0));
                return Ok(());
            }
            (SOL_IP, IP_MTU_DISCOVER) | (SOL_IPV6, IPV6_MTU_DISCOVER) => {
                let ipv6 = level == SOL_IPV6;
                if ipv6 && !self.ipv6 {
                    return Err(Errno::ENOPROTOOPT);
                }
                if !(0..=DISCOVER_MAX).contains(&value) {
                    return Err(Errno::EINVAL);
                }
                // TCP never sends such. An IPv6 socket's IPv4 packets macOS
                // cannot be told of.
                if !self.stream && ipv6 == self.ipv6 {
                    platform::send_whole(self.host.as_raw_fd(), ipv6, WHOLE.contains(&value))?;
                }
                keep(value);
                return Ok(());
            }
            _ => {}
        }
        let option = host_option(level, name, self.ipv6, self.stream);
        match option.ok_or(Errno::ENOPROTOOPT)? {
            HostOption::Flag(level, name) => self.set_host(level, name, i32::from(value != 0)),
            HostOption::Number(level, name) => self.set_host(level, name, value),
            HostOption::Kept => {
                keep(value);
                Ok(())
            }
        }
    }

    /// Option `name` of `level`, all but `SO_LINGER`; see
    /// [`InternetSocket::set_option`].
    pub fn option(&self, level: u32, name: u32) -> Result<i32, Errno> {
        let kept = lock(&self.kept).get(&(level, name)).copied();
        if let Some(kept) = kept {
            return Ok(kept);
        }
        match (level, name) {
            (SOL_SOCKET, SO_REUSEADDR) => return Ok(0),
            (SOL_SOCKET, SO_SNDBUF) => {
                return self.host_number(libc::SOL_SOCKET, libc::SO_SNDBUF);
            }
            (SOL_SOCKET, SO_RCVBUF) => {
                return self.host_number(libc::SOL_SOCKET, libc::SO_RCVBUF);
            }
            (SOL_IP, IP_MTU_DISCOVER) => return Ok(PIECES_WANTED),
            (SOL_IPV6, IPV6_MTU_DISCOVER) if self.ipv6 => return Ok(PIECES_WANTED),
            _ => {}
        }
        let option = host_option(level, name, self.ipv6, self.stream);
        match option.ok_or(Errno::ENOPROTOOPT)? {
            // macOS gives the flag's bit.
            HostOption::Flag(level, name) => Ok(i32::from(self.host_number(level, name)? != 0)),
            HostOption::Number(level, name) => self.host_number(level, name),
            HostOption::Kept => Ok(0),
        }
    }

    /// How a TCP connection fares: a `struct tcp_info` as Linux 5.4 has it.
    pub fn tcp_info(&self) -> Result<[u8; TCP_INFO_SIZE], Errno> {
        if !self.stream {
            return Err(Errno::ENOPROTOOPT);
        }
        let state = match self.phase() {
            // Between programs nothing is lost or late.
            Phase::Joined => TCP_ESTABLISHED,
            Phase::Listening => TCP_LISTEN,
            _ => return platform::tcp_info(self.host.as_raw_fd()),
        };
        let mut info = [0; TCP_INFO_SIZE];
        info[0] = state;
        Ok(info)
    }

    /// Sets for how many seconds closing it may go on sending, if at all.
    pub fn set_linger(&self, seconds: Option<i32>) -> Result<(), Errno> {
        let value = libc::linger {
            l_onoff: seconds.is_some().into(),
            l_linger: seconds.unwrap_or(0),
        };
        self.set_host(libc::SOL_SOCKET, platform::SO_LINGER_SECONDS, value)?;
        // Kept as it is: `None` is not in the table.
        let mut kept = lock(&self.kept);
        match seconds {
            Some(seconds) => kept.insert((SOL_SOCKET, SO_LINGER), seconds),
            None => kept.remove(&(SOL_SOCKET, SO_LINGER)),
        };
        Ok(())
    }

    /// What [`InternetSocket::set_linger`] set.
    pub fn linger(&self) -> Option<i32> {
        lock(&self.kept).get(&(SOL_SOCKET, SO_LINGER)).copied()
    }
}

impl Drop for InternetSocket {
    /// Closing the host's socket ends the watch on it; its waiters are
    /// forgotten here.
    fn drop(&mut self) {
        if let Some(bound) = lock(&self.ends).bound {
            self.loopback.leave(self.stream, &self.door, bound.port());
        }
        if let Ok(changes) = Changes::get() {
            lock(&changes.queues).remove(&self.ino);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn while_it_connects_a_transfer_may_be_tried_again() {
        let socket = InternetSocket::new(false, true, &Arc::default()).unwrap();
        // The host's is not connecting, and says so at once.
        for (phase, errno) in [
            (Phase::Connecting, Errno::EAGAIN),
            (Phase::Open, Errno::ENOTCONN),
        ] {
            *lock(&socket.phase) = phase;
            assert_eq!(socket.recv(1, false).unwrap_err(), errno);
        }
        *lock(&socket.phase) = Phase::Connecting;
        let other = socket.while_connecting(Errno::ECONNRESET);
        assert_eq!(other, Errno::ECONNRESET);
    }

    #[test]
    fn a_connection_to_port_0_only_chooses_an_address() {
        let socket = InternetSocket::new(false, false, &Arc::default()).unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = peer.local_addr().unwrap();
        let nowhere = SocketAddr::new(at.ip(), 0);
        socket.connect(Route::Mac(nowhere)).unwrap();
        let host = platform::socket_name(socket.host.as_raw_fd(), false).unwrap();
        assert_eq!(host.unwrap().ip(), at.ip());
        assert_eq!(socket.peer_address(), Err(Errno::ENOTCONN));
        assert_eq!(socket.send(b"lost", None), Ok(4));
        // It can be connected again.
        socket.connect(Route::Mac(at)).unwrap();
        assert_eq!(socket.peer_address(), Ok(at));
        socket.send(b"kept", None).unwrap();
        let mut data = [0; 9];
        assert_eq!(peer.recv(&mut data).unwrap(), 4);
        assert_eq!(&data[..4], b"kept");
        socket.connect(Route::Mac(nowhere)).unwrap();
        socket.disconnect().unwrap();
        assert_eq!(socket.send(b"", None), Err(Errno::EDESTADDRREQ));
    }

    #[test]
    fn a_connections_state_is_told() {
        let new = || InternetSocket::new(false, true, &Arc::default()).unwrap();
        let word =
            |info: &[u8], at: usize| u32::from_le_bytes(info[at..at + 4].try_into().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = new();
        assert_eq!(socket.tcp_info().unwrap()[0], 7, "closed");
        let _ = socket.connect(Route::Mac(listener.local_addr().unwrap()));
        let (peer, _) = listener.accept().unwrap();
        let mut sent = false;
        // Until what is sent is acknowledged.
        let told = (0..1000).find_map(|_| {
            std::thread::sleep(Duration::from_millis(1));
            sent = sent || socket.send(b"hello", None) == Ok(5);
            let info = socket.tcp_info().unwrap();
            let acknowledged = u64::from_le_bytes(info[120..128].try_into().unwrap());
            (sent && acknowledged >= 5).then_some(info)
        });
        let info = told.expect("acknowledged");
        assert_eq!(info[0], TCP_ESTABLISHED);
        for (at, name) in [(16, "mss"), (80, "cwnd"), (136, "sent")] {
            assert_ne!(word(&info, at), 0, "{name}");
        }
        drop(peer);
        let datagrams = InternetSocket::new(false, false, &Arc::default()).unwrap();
        *lock(&datagrams.phase) = Phase::Joined;
        assert_eq!(datagrams.tcp_info(), Err(Errno::ENOPROTOOPT));
        for (phase, state) in [(Phase::Joined, 1), (Phase::Listening, 10)] {
            let socket = new();
            *lock(&socket.phase) = phase;
            let info = socket.tcp_info().unwrap();
            assert_eq!((info[0], &info[1..]), (state, &[0; TCP_INFO_SIZE - 1][..]));
            *lock(&socket.phase) = Phase::Fresh;
        }
    }

    /// Whether the host was told never to send datagrams in pieces.
    fn sends_whole(socket: &InternetSocket) -> bool {
        // `IPV6_DONTFRAG` and `IP_DONTFRAG`, or `IPV6_MTU_DISCOVER` and
        // `IP_MTU_DISCOVER`, where 2 is `IP_PMTUDISC_DO`.
        let (names, on) = if cfg!(target_os = "macos") {
            ([62, 28], 1..=i32::MAX)
        } else {
            ([23, 10], 2..=2)
        };
        let (level, name) = if socket.ipv6 {
            (libc::IPPROTO_IPV6, names[0])
        } else {
            (libc::IPPROTO_IP, names[1])
        };
        on.contains(&socket.host_number(level, name).unwrap())
    }

    #[test]
    fn the_host_is_told_that_datagrams_go_whole() {
        for (ipv6, stream, level, name, told) in [
            (false, false, SOL_IP, IP_MTU_DISCOVER, true),
            (true, false, SOL_IPV6, IPV6_MTU_DISCOVER, true),
            // For an IPv6 socket's IPv4 packets, and for TCP.
            (true, false, SOL_IP, IP_MTU_DISCOVER, false),
            (false, true, SOL_IP, IP_MTU_DISCOVER, false),
        ] {
            let socket = InternetSocket::new(ipv6, stream, &Arc::default()).unwrap();
            for (value, whole) in [(2, true), (0, false), (3, true), (1, false)] {
                socket.set_option(level, name, value).unwrap();
                assert_eq!(
                    sends_whole(&socket),
                    whole && told,
                    "{ipv6} {stream} {name} {value}"
                );
            }
        }
    }

    #[test]
    fn datagrams_may_have_to_go_whole() {
        let get = |ipv6, stream, level, name| {
            let socket = InternetSocket::new(ipv6, stream, &Arc::default()).unwrap();
            let before = socket.option(level, name);
            // More than macOS's loopback takes at once. No IPv6 address
            // is sure to be here.
            let to = Route::Mac("127.0.0.1:9".parse().unwrap());
            let send = || (!ipv6 && !stream).then(|| socket.send(&[0; 40_000], Some(to)));
            let mut after = Vec::new();
            for value in [2, 0, 3, 1] {
                socket.set_option(level, name, value)?;
                assert_eq!(socket.option(level, name), Ok(value));
                after.push(send());
            }
            for value in [-1, 6] {
                assert_eq!(socket.set_option(level, name, value), Err(Errno::EINVAL));
            }
            Ok((before, after))
        };
        let nothing = Ok((Ok(1), vec![None; 4]));
        // Linux's loopback takes them whole.
        let whole = if cfg!(target_os = "macos") {
            Some(Err(Errno::EMSGSIZE))
        } else {
            Some(Ok(40_000))
        };
        let pieces = Some(Ok(40_000));
        assert_eq!(
            get(false, false, SOL_IP, IP_MTU_DISCOVER),
            Ok((Ok(1), vec![whole, pieces, whole, pieces]))
        );
        assert_eq!(get(false, true, SOL_IP, IP_MTU_DISCOVER), nothing);
        assert_eq!(get(true, false, SOL_IP, IP_MTU_DISCOVER), nothing);
        assert_eq!(get(true, false, SOL_IPV6, IPV6_MTU_DISCOVER), nothing);
        let refused = Err(Errno::ENOPROTOOPT);
        assert_eq!(get(false, false, SOL_IPV6, IPV6_MTU_DISCOVER), refused);
        let socket = InternetSocket::new(false, false, &Arc::default()).unwrap();
        let option = socket.option(SOL_IPV6, IPV6_MTU_DISCOVER);
        assert_eq!(option, Err(Errno::ENOPROTOOPT));
        socket.set_option(SOL_IP, 49, 0).unwrap();
    }

    #[test]
    fn options_reach_the_hosts_socket() {
        let socket = InternetSocket::new(false, true, &Arc::default()).unwrap();
        let host = |name| socket.host_number(libc::SOL_SOCKET, name).unwrap();
        for (name, host_name) in [(SO_SNDBUF, libc::SO_SNDBUF), (SO_RCVBUF, libc::SO_RCVBUF)] {
            // Not the other's.
            for size in [40_000, 80_000] {
                socket.set_option(SOL_SOCKET, name, size).unwrap();
                // Linux doubles it.
                assert!([size, 2 * size].contains(&host(host_name)));
            }
            socket.set_option(SOL_SOCKET, name, 8192).unwrap();
        }
        assert_eq!(host(libc::SO_REUSEADDR), 0);
        socket.set_option(SOL_SOCKET, SO_REUSEADDR, 1).unwrap();
        assert_ne!(host(libc::SO_REUSEADDR), 0);
        socket.set_option(SOL_SOCKET, SO_REUSEADDR, 0).unwrap();
        assert_eq!(host(libc::SO_REUSEADDR), 0);
    }

    #[test]
    fn only_a_connection_that_began_can_have_failed() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = Route::Mac(server.local_addr().unwrap());
        let socket = InternetSocket::new(false, true, &Arc::default()).unwrap();
        // Refused before it begins: nobody can connect to everybody.
        assert!(
            socket
                .connect(Route::Mac("255.255.255.255:9".parse().unwrap()))
                .is_err()
        );
        assert_eq!(socket.phase(), Phase::Fresh);
        assert_eq!(socket.connect(at), Err(Errno::EINPROGRESS));

        let (dead, socket) = (
            at,
            InternetSocket::new(false, true, &Arc::default()).unwrap(),
        );
        drop(server);
        assert_eq!(socket.connect(dead), Err(Errno::EINPROGRESS));
        let waiter = Arc::new(Waiter::new());
        socket.wait(&waiter, events::OUT);
        waiter.wait(None);
        assert_eq!(socket.connect(dead), Err(Errno::ECONNREFUSED));
        assert_eq!(socket.phase(), Phase::Failed);
        assert_eq!(socket.connect(dead), Err(Errno::ECONNABORTED));
    }

    #[test]
    fn concurrent_bind_and_listen_do_not_deadlock() {
        let loopback = Arc::default();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        for _ in 0..64 {
            let socket = Arc::new(InternetSocket::new(false, true, &loopback).unwrap());
            let peer = Arc::clone(&socket);
            let binder = std::thread::spawn(move || peer.bind(addr));
            let listened = socket.listen();
            let bound = binder.join().unwrap();
            assert_eq!(listened, Ok(()));
            assert!(matches!(bound, Ok(()) | Err(Errno::EINVAL)));
            assert!(socket.is_listening());
        }
    }
}
