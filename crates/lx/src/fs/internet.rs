//! Internet sockets: TCP and UDP over IPv4 and IPv6, each a socket of the
//! host's.
//!
//! The host's socket never blocks. A program that waits sleeps on the
//! socket's [`WaitQueue`], as for any object the runtime implements, and
//! one host thread waits for the changes of all of them ([`Changes`]).
//!
//! A socket may listen, but that is not passed on: the Mac opens no port
//! for programs, so nothing connects to them.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use super::socket::{Received, Shutdown, SocketType, next_ino};
use crate::errno::Errno;
use crate::network::{from_host, to_host};
use crate::platform::{self, SocketWatcher};
use crate::wait::{WaitQueue, Waiter, events};

/// The most one receive takes of a stream: programs that ask for more get
/// the rest from the next.
const STREAM_MAX: usize = 1 << 20;
/// The size of the largest datagram.
const DATAGRAM_MAX: usize = 1 << 16;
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

type Queue = Arc<Mutex<WaitQueue>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the values here consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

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

/// How far a socket has got. A UDP socket is always [`Phase::Open`].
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
}

/// How long a call may wait, if not forever: receiving and sending.
type Timeouts = (Option<Duration>, Option<Duration>);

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
        (SOL_SOCKET, 12 | 36) => Kept,
        (SOL_SOCKET, 15) => Flag(libc::SOL_SOCKET, libc::SO_REUSEPORT),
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
        (SOL_IPV6, 26) if ipv6 => Flag(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
        (SOL_IPV6, 67) if ipv6 => Number(libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        _ => return None,
    })
}

/// A TCP or UDP socket.
#[derive(Debug)]
pub struct InternetSocket {
    host: OwnedFd,
    ino: u64,
    ipv6: bool,
    stream: bool,
    phase: Mutex<Phase>,
    timeouts: Mutex<Timeouts>,
    /// Options the host does not have, or has differently, by level and
    /// name.
    kept: Mutex<BTreeMap<(u32, u32), i32>>,
    queue: Queue,
}

/// A host call's result: what it returned, or its error.
fn result(returned: libc::ssize_t) -> Result<usize, Errno> {
    usize::try_from(returned).map_err(|_| Errno::last_host())
}

impl InternetSocket {
    /// A new socket: TCP if `stream`, or UDP; over IPv6 if `ipv6`, or IPv4.
    pub fn new(ipv6: bool, stream: bool) -> Result<Self, Errno> {
        let changes = Changes::get()?;
        let socket = Self {
            host: platform::internet_socket(ipv6, stream)?,
            ino: next_ino(),
            ipv6,
            stream,
            phase: Mutex::new(if stream { Phase::Fresh } else { Phase::Open }),
            timeouts: Mutex::default(),
            kept: Mutex::default(),
            queue: Queue::default(),
        };
        lock(&changes.queues).insert(socket.ino, Arc::clone(&socket.queue));
        changes.watcher.add(socket.host.as_raw_fd(), socket.ino)?;
        Ok(socket)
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
    pub fn timeouts(&self) -> Timeouts {
        *lock(&self.timeouts)
    }

    /// Changes one of them: receiving's if `receive`.
    pub fn set_timeout(&self, receive: bool, timeout: Option<Duration>) {
        let mut timeouts = lock(&self.timeouts);
        if receive {
            timeouts.0 = timeout;
        } else {
            timeouts.1 = timeout;
        }
    }

    /// Binds it to `address`.
    pub fn bind(&self, address: SocketAddr) -> Result<(), Errno> {
        let (address, len) = to_host(address);
        // SAFETY: `address` is a valid address of `len` bytes.
        let done = unsafe { libc::bind(self.host.as_raw_fd(), (&raw const address).cast(), len) };
        result(done as libc::ssize_t).map(drop)
    }

    /// Has it listen, for nothing: see the module's documentation. One that
    /// is not bound gets a port, as on Linux.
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
        let address = self.address()?;
        if address.port() == 0 {
            self.bind(address)?;
        }
        *phase = Phase::Listening;
        Ok(())
    }

    /// Accepts a connection. None comes: `EAGAIN` if it listens.
    pub fn accept(&self) -> Errno {
        if !self.stream {
            Errno::EOPNOTSUPP
        } else if self.is_listening() {
            Errno::EAGAIN
        } else {
            Errno::EINVAL
        }
    }

    /// Connects to `to`, which the caller checked: `EINPROGRESS` when that
    /// has started, and `EALREADY` while it goes on. Calling again says how
    /// it went.
    pub fn connect(&self, to: SocketAddr) -> Result<(), Errno> {
        let mut phase = lock(&self.phase);
        match *phase {
            Phase::Listening => return Err(Errno::EISCONN),
            Phase::Failed => return Err(Errno::ECONNABORTED),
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

    /// The address it has: a port of 0 if none yet.
    pub fn address(&self) -> Result<SocketAddr, Errno> {
        let none = if self.ipv6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        let none = SocketAddr::new(none, 0);
        let address = platform::socket_name(self.host.as_raw_fd(), false)?;
        Ok(address.unwrap_or(none))
    }

    /// The address it is connected to.
    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        platform::socket_name(self.host.as_raw_fd(), true)?.ok_or(Errno::ENOTCONN)
    }

    /// Ends one direction, or both.
    pub fn shutdown(&self, how: Shutdown) -> Result<(), Errno> {
        let mut phase = lock(&self.phase);
        let done = if *phase == Phase::Listening {
            *phase = Phase::Fresh;
            Ok(())
        } else {
            let how = match how {
                Shutdown::Read => libc::SHUT_RD,
                Shutdown::Write => libc::SHUT_WR,
                Shutdown::Both => libc::SHUT_RDWR,
            };
            // SAFETY: `shutdown` has no memory-safety preconditions.
            result(unsafe { libc::shutdown(self.host.as_raw_fd(), how) } as libc::ssize_t).map(drop)
        };
        drop(phase);
        // Whoever waits looks again, and sees the end.
        lock(&self.queue).notify(u32::MAX);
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
    /// to `to` if given, which the caller checked.
    pub fn send(&self, data: &[u8], to: Option<SocketAddr>) -> Result<usize, Errno> {
        if matches!(self.phase(), Phase::Fresh | Phase::Listening) {
            return Err(Errno::EPIPE);
        }
        let to = to.filter(|_| !self.stream).map(to_host);
        platform::send(self.host.as_raw_fd(), data, to.as_ref(), self.stream)
            .map_err(|errno| self.while_connecting(errno))
    }

    /// Receives up to `room` bytes, or a datagram cut to that, leaving it
    /// there if `peek`.
    pub fn recv(&self, room: usize, peek: bool) -> Result<Received, Errno> {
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
            internet: from,
            ..Received::default()
        })
    }

    /// How many bytes there are to read, or for UDP in the next datagram.
    pub fn available(&self) -> Result<u32, Errno> {
        platform::unread(self.host.as_raw_fd())
    }

    /// Its readiness, as Linux's `poll` reports it.
    pub fn poll(&self) -> u32 {
        match self.phase() {
            Phase::Fresh => events::OUT + events::WRNORM + events::HUP,
            Phase::Listening => 0,
            _ => platform::socket_readiness(self.host.as_raw_fd()),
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
        lock(&self.queue).add(waiter, events::watched(wanted));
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
        let socket = InternetSocket::new(false, true).unwrap();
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
    fn options_reach_the_hosts_socket() {
        let socket = InternetSocket::new(false, true).unwrap();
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
        let at = server.local_addr().unwrap();
        let socket = InternetSocket::new(false, true).unwrap();
        // Refused before it begins: nobody can connect to everybody.
        assert!(
            socket
                .connect("255.255.255.255:9".parse().unwrap())
                .is_err()
        );
        assert_eq!(socket.phase(), Phase::Fresh);
        assert_eq!(socket.connect(at), Err(Errno::EINPROGRESS));

        let (dead, socket) = (at, InternetSocket::new(false, true).unwrap());
        drop(server);
        assert_eq!(socket.connect(dead), Err(Errno::EINPROGRESS));
        let waiter = Arc::new(Waiter::new());
        socket.wait(&waiter, events::OUT);
        waiter.wait(None);
        assert_eq!(socket.connect(dead), Err(Errno::ECONNREFUSED));
        assert_eq!(socket.phase(), Phase::Failed);
        assert_eq!(socket.connect(dead), Err(Errno::ECONNABORTED));
    }
}
