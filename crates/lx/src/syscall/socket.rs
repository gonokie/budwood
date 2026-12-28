//! Socket calls, for Unix domain sockets and, with `internet.rs`, for
//! internet ones: `socket`, `socketpair`, `bind`,
//! `listen`, `accept4`, `connect`, `getsockname`, `getpeername`, `sendto`,
//! `recvfrom`, `sendmsg`, `recvmsg`, `shutdown`, `setsockopt` and
//! `getsockopt`, and `read` and `write` on sockets.
//!
//! A call that would block sleeps on the socket and finishes with a
//! [`Resume`] that tries again, keeping what it has done; `SO_RCVTIMEO` and
//! `SO_SNDTIMEO` bound the sleep.

use std::os::unix::fs::FileTypeExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::fs::CWD;
use super::internet::{internet, internet_option};
use super::io::Io;
use super::pending::Sender;
use super::route::{route, route_option, set_route_option};
use super::signal::Target;
use super::thread::{Block, Resume};
use super::{SysError, SysResult, SyscallResult};
use crate::clock::Deadline;
use crate::creds::cap;
use crate::errno::Errno;
use crate::fs::{
    AF_UNIX, Address, Description, Follow, InternetSocket, Lookup, Name, OVERFLOW_ID, Object,
    OpenFlags, Peer, Received, Resolved, RouteSocket, SCM_MAX_FD, Shutdown, SocketType, Ucred,
    UnixSocket, access, create_socket_file, fd_arg, socket_at,
};
use crate::layout::to_usize;
use crate::network::{Route, own_addresses, to_linux};
use crate::process::Process;
use crate::signal::Signal;
use crate::vma::Access;
use crate::wait::{WaitEnd, Waiter, events};

/// `AF_UNSPEC`, which disconnects a datagram socket.
const AF_UNSPEC: u16 = 0;
/// The internet's address families.
const AF_INET: u64 = crate::network::AF_INET as u64;
const AF_INET6: u64 = crate::network::AF_INET6 as u64;
/// `AF_KEY`, IPsec's key management.
const AF_KEY: u64 = 15;
/// Netlink, of which there are only route sockets.
const AF_NETLINK: u64 = 16;
/// `SOCK_RAW`, the only type of a `PF_KEY` socket.
const SOCK_RAW: u64 = 3;
/// `PF_KEY_V2`, its only protocol.
const PF_KEY_V2: u64 = 2;
/// The largest `struct sockaddr_un`.
const SOCKADDR_UN_SIZE: u64 = 110;
/// `SOCK_NONBLOCK` and `SOCK_CLOEXEC`, which `socket`'s type may carry.
pub(super) const SOCK_NONBLOCK: u64 = OpenFlags::NONBLOCK as u64;
pub(super) const SOCK_CLOEXEC: u64 = OpenFlags::CLOEXEC as u64;
/// The flags a socket's type may carry.
const SOCK_FLAGS: u64 = SOCK_NONBLOCK | SOCK_CLOEXEC;
/// `SOL_SOCKET`, and the control message types at that level.
const SOL_SOCKET: u64 = 1;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
/// Socket options.
const SO_REUSEADDR: u64 = 2;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
pub(super) const SO_LINGER: u64 = 13;
const SO_PASSCRED: u64 = 16;
const SO_PEERCRED: u64 = 17;
const SO_RCVTIMEO: u64 = 20;
const SO_SNDTIMEO: u64 = 21;
const SO_ACCEPTCONN: u64 = 30;
const SO_SNDBUFFORCE: u64 = 32;
const SO_RCVBUFFORCE: u64 = 33;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
const SO_RCVTIMEO_NEW: u64 = 66;
const SO_SNDTIMEO_NEW: u64 = 67;
/// Message flags.
const MSG_OOB: u32 = 0x1;
const MSG_PEEK: u32 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u32 = 0x20;
pub(super) const MSG_DONTWAIT: u32 = 0x40;
const MSG_EOR: u32 = 0x80;
const MSG_WAITALL: u32 = 0x100;
const MSG_CONFIRM: u32 = 0x800;
const MSG_NOSIGNAL: u32 = 0x4000;
const MSG_MORE: u32 = 0x8000;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
/// The flags sends and receives understand.
const SEND_FLAGS: u32 = MSG_DONTWAIT | MSG_EOR | MSG_CONFIRM | MSG_NOSIGNAL | MSG_MORE;
/// `MSG_NOSIGNAL` is about sending and `MSG_CTRUNC` about what came back:
/// like Linux, a receive takes them and does nothing with them. Android's
/// `LocalSocket` gives both.
const RECV_FLAGS: u32 = MSG_PEEK
    | MSG_CTRUNC
    | MSG_TRUNC
    | MSG_DONTWAIT
    | MSG_WAITALL
    | MSG_NOSIGNAL
    | MSG_CMSG_CLOEXEC;
/// The size of a `struct msghdr`, and its fields' offsets.
const MSGHDR_SIZE: usize = 56;
/// The size of a `struct cmsghdr`.
const CMSGHDR_SIZE: usize = 16;
/// The most control data a message may carry (`net.core.optmem_max`).
const OPTMEM_MAX: u64 = 131_072;
/// The size of a `struct ucred`.
const UCRED_SIZE: usize = 12;
/// A `struct timeval`'s microseconds limit.
const USEC_PER_SEC: i64 = 1_000_000;

/// A `struct sockaddr_un` as given to a call.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SockAddr {
    /// Only the family: `bind` picks an abstract name.
    Unnamed,
    /// `AF_UNSPEC`: `connect` disconnects a datagram socket.
    Unspec,
    /// A path, as given.
    Path(Vec<u8>),
    /// An abstract name.
    Abstract(Vec<u8>),
}

/// Rounds a control message length up as `CMSG_ALIGN` does.
fn cmsg_align(len: usize) -> usize {
    len.next_multiple_of(8)
}

/// A socket of either kind, for what both do alike.
#[derive(Debug, Clone, Copy)]
pub(super) enum AnySocket<'a> {
    Unix(&'a Arc<UnixSocket>),
    Internet(&'a InternetSocket),
    Route(&'a RouteSocket),
}

impl<'a> AnySocket<'a> {
    /// The socket `file` is.
    pub(super) fn of(file: &'a Description) -> Self {
        if let Some(socket) = file.as_internet() {
            Self::Internet(socket)
        } else if let Some(socket) = file.as_route() {
            Self::Route(socket)
        } else {
            Self::Unix(file.as_socket().expect("a socket"))
        }
    }

    pub(super) fn kind(self) -> SocketType {
        match self {
            Self::Unix(socket) => socket.kind(),
            Self::Internet(socket) => socket.kind(),
            Self::Route(_) => SocketType::Datagram,
        }
    }

    /// How long receiving and sending may wait, if not forever.
    fn timeouts(self) -> (Option<Duration>, Option<Duration>) {
        match self {
            Self::Unix(socket) => socket.timeouts(),
            Self::Internet(socket) => socket.timeouts(),
            Self::Route(socket) => socket.timeouts(),
        }
    }

    fn set_timeout(self, receive: bool, timeout: Option<Duration>) {
        match self {
            Self::Unix(socket) => socket.set_timeout(receive, timeout),
            Self::Internet(socket) => socket.set_timeout(receive, timeout),
            Self::Route(socket) => socket.set_timeout(receive, timeout),
        }
    }

    fn recv(self, room: usize, peek: bool) -> Result<Received, Errno> {
        match self {
            Self::Unix(socket) => socket.recv(room, peek),
            Self::Internet(socket) => socket.recv(room, peek),
            Self::Route(socket) => socket.recv(room, peek),
        }
    }
}

/// Where a send goes, if not where its socket is connected to.
#[derive(Debug, Clone)]
enum Destination {
    /// A Unix socket or service.
    Peer(Peer),
    /// Where an internet address leads.
    Internet(Route),
}

/// A send in progress.
struct Outgoing {
    file: Arc<Description>,
    data: Vec<u8>,
    rights: Vec<Arc<Description>>,
    to: Option<Destination>,
    /// Whether to sleep while nothing fits.
    blocking: bool,
    /// Whether a broken connection raises `SIGPIPE`.
    raise_sigpipe: bool,
}

/// Where a receive puts what it gets.
#[derive(Debug, Clone, Copy)]
enum Out {
    /// Only the bytes (`read`, `readv`).
    Data,
    /// And the sender's address (`recvfrom`), unless `addr` is null.
    From { addr: u64, addrlen: u64 },
    /// And the address and control messages (`recvmsg`).
    Msg {
        msg: u64,
        name: u64,
        control: u64,
        controllen: u64,
    },
}

/// A receive in progress.
struct Incoming {
    file: Arc<Description>,
    /// The guest buffers, cut to what can be written.
    vectors: Vec<(u64, u64)>,
    flags: u32,
    blocking: bool,
    out: Out,
}

impl Incoming {
    fn capacity(&self) -> usize {
        to_usize(self.vectors.iter().map(|&(_, len)| len).sum())
    }
}

impl Process {
    /// The credentials this process's sockets carry: the effective IDs,
    /// as `SO_PEERCRED` shows them.
    pub(super) fn ucred(&self) -> Ucred {
        let creds = self.credentials();
        Ucred {
            pid: self.ids().pid,
            uid: creds.uid.effective,
            gid: creds.gid.effective,
        }
    }

    /// The description and socket behind `fd`: `EOPNOTSUPP` for a
    /// `PF_KEY` socket, whose messages are refused, and `ENOTSOCK` for
    /// anything else.
    fn socket_of(&self, fd: u64) -> Result<(Arc<Description>, Arc<UnixSocket>), Errno> {
        let file = self.socket_file(fd)?;
        let socket = Arc::clone(file.as_socket().ok_or(Errno::EOPNOTSUPP)?);
        Ok((file, socket))
    }

    /// The description behind `fd`, a Unix or an internet socket; see
    /// [`Process::socket_of`].
    pub(super) fn socket_file(&self, fd: u64) -> Result<Arc<Description>, Errno> {
        let file = self.fds.get(fd_arg(fd)?)?;
        if let Some(Object::KeySocket(_)) = file.object_ref() {
            Err(Errno::EOPNOTSUPP)
        } else if file.is_socket() {
            Ok(Arc::clone(file))
        } else {
            Err(Errno::ENOTSOCK)
        }
    }

    /// The description behind `fd`, if it is an internet socket.
    fn internet_of(&self, fd: u64) -> Option<Arc<Description>> {
        let file = self.fds.get(fd_arg(fd).ok()?).ok()?;
        file.as_internet().map(|_| Arc::clone(file))
    }

    /// Checks `socket` and `socketpair` arguments: the type and the
    /// description flags it carries.
    fn socket_args(domain: u64, kind: u64, protocol: u64) -> Result<(SocketType, u64), SysError> {
        let domain = domain & 0xffff_ffff;
        match domain {
            1 => {}
            AF_INET | AF_INET6 | AF_NETLINK => {
                return Err(SysError::Unsupported(format!("sockets of family {domain}")));
            }
            _ => return Err(Errno::EAFNOSUPPORT.into()),
        }
        let kind = kind & 0xffff_ffff;
        let flags = kind & !0xf;
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let protocol = protocol & 0xffff_ffff;
        if protocol != 0 && protocol != 1 {
            return Err(Errno::EPROTONOSUPPORT.into());
        }
        let kind = SocketType::from_linux(u32::try_from(kind & 0xf).expect("4 bits"))
            .ok_or(Errno::ESOCKTNOSUPPORT)?;
        Ok((kind, flags))
    }

    fn install_socket(&mut self, socket: Arc<UnixSocket>, flags: u64) -> Result<u64, Errno> {
        self.install(|status| Description::socket(socket, status), flags)
    }

    /// Installs the description `make` makes, with `O_NONBLOCK` and the
    /// descriptor's `FD_CLOEXEC` from `flags`.
    pub(super) fn install(
        &mut self,
        make: impl FnOnce(u32) -> Description,
        flags: u64,
    ) -> Result<u64, Errno> {
        let status = u32::try_from(flags & SOCK_NONBLOCK).expect("one flag");
        Ok(self
            .fds
            .insert(Arc::new(make(status)), flags & SOCK_CLOEXEC != 0)? as u64)
    }

    /// `socket(domain, type, protocol)`.
    pub(super) fn sys_socket(&mut self, domain: u64, kind: u64, protocol: u64) -> SysResult {
        if domain & 0xffff_ffff == AF_KEY {
            return self.key_socket(kind, protocol);
        }
        if matches!(domain & 0xffff_ffff, AF_INET | AF_INET6) && self.kernel().network().is_some() {
            return self.internet_socket(domain & 0xffff_ffff == AF_INET6, kind, protocol);
        }
        if domain & 0xffff_ffff == AF_NETLINK && self.kernel().network().is_some() {
            return self.route_socket(kind, protocol);
        }
        let (kind, flags) = Self::socket_args(domain, kind, protocol)?;
        let socket = UnixSocket::new(kind, self.ucred());
        Ok(self.install_socket(socket, flags)?)
    }

    /// `socket(AF_KEY, kind, protocol)`, which Linux lets only a network
    /// administrator make.
    fn key_socket(&mut self, kind: u64, protocol: u64) -> SysResult {
        let flags = kind & SOCK_FLAGS;
        if kind & 0xffff_ffff & !SOCK_FLAGS != SOCK_RAW {
            return Err(Errno::ESOCKTNOSUPPORT.into());
        }
        if protocol & 0xffff_ffff != PF_KEY_V2 {
            return Err(Errno::EPROTONOSUPPORT.into());
        }
        if !self.credentials().capable(cap::NET_ADMIN) {
            return Err(Errno::EPERM.into());
        }
        Ok(self.install(Description::key_socket, flags)?)
    }

    /// `socketpair(domain, type, protocol, sv)`.
    pub(super) fn sys_socketpair(
        &mut self,
        domain: u64,
        kind: u64,
        protocol: u64,
        sv: u64,
    ) -> SysResult {
        let (kind, flags) = Self::socket_args(domain, kind, protocol)?;
        let (a, b) = UnixSocket::pair(kind, self.ucred());
        let a = self.install_socket(a, flags)?;
        let b = match self.install_socket(b, flags) {
            Ok(b) => b,
            Err(errno) => {
                self.fds.close(to_usize(a)).expect("just opened");
                return Err(errno.into());
            }
        };
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&u32::try_from(a).expect("small").to_le_bytes());
        out[4..].copy_from_slice(&u32::try_from(b).expect("small").to_le_bytes());
        if let Err(errno) = self.mm.write_user(sv, &out) {
            self.fds.close(to_usize(a)).expect("just opened");
            self.fds.close(to_usize(b)).expect("just opened");
            return Err(errno.into());
        }
        Ok(0)
    }

    /// Reads a `struct sockaddr_un` of `len` bytes.
    fn read_sockaddr(&mut self, addr: u64, len: u64) -> Result<SockAddr, Errno> {
        let len = (len & 0xffff_ffff) as u32;
        if !(2..=SOCKADDR_UN_SIZE).contains(&u64::from(len)) {
            return Err(Errno::EINVAL);
        }
        let mut raw = vec![0u8; len as usize];
        self.mm.read_user(addr, &mut raw)?;
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family == AF_UNSPEC {
            return Ok(SockAddr::Unspec);
        }
        if family != AF_UNIX {
            return Err(Errno::EINVAL);
        }
        let sun_path = &raw[2..];
        Ok(match sun_path.first() {
            None => SockAddr::Unnamed,
            Some(0) => SockAddr::Abstract(sun_path[1..].to_vec()),
            Some(_) => {
                let end = sun_path
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(sun_path.len());
                SockAddr::Path(sun_path[..end].to_vec())
            }
        })
    }

    /// What `addr` names, for connecting or sending to: a socket file's
    /// socket (`ENOENT` if nothing is at the path), a service the runtime
    /// serves at the path, or an abstract name's socket. Anything else
    /// refuses.
    fn find_peer(&self, addr: &SockAddr) -> Result<(Peer, Address), Errno> {
        let (name, sun_path) = match addr {
            SockAddr::Path(path) => {
                let mut sun_path = path.clone();
                sun_path.push(0);
                // What the runtime serves needs no directory on the host.
                let served = Name::Path(lexical_path(self.cwd(), path));
                if let Lookup::Found(peer) = self.kernel().names().lookup(&served) {
                    return Ok((
                        peer,
                        Address {
                            name: served,
                            sun_path,
                        },
                    ));
                }
                let resolved = self.resolve_at(CWD, path, Follow::Yes)?;
                let ids = self.root().ids();
                access::check(ids, self.credentials(), &resolved.host, access::WRITE)?;
                let node = socket_at(&resolved.host)?.ok_or(Errno::ECONNREFUSED)?;
                (Name::Node(node), sun_path)
            }
            SockAddr::Abstract(name) => {
                let address = abstract_address(name);
                (address.name, address.sun_path)
            }
            SockAddr::Unnamed | SockAddr::Unspec => return Err(Errno::EINVAL),
        };
        let found = self.kernel().names().lookup(&name);
        match found {
            Lookup::Found(peer) => Ok((peer, Address { name, sun_path })),
            // A socket file left by a closed socket, or by another program.
            Lookup::Closed | Lookup::Missing => Err(Errno::ECONNREFUSED),
        }
    }

    /// `bind(fd, addr, addrlen)`.
    pub(super) fn sys_bind(&mut self, fd: u64, addr: u64, len: u64) -> SysResult {
        if let Some(file) = self.internet_of(fd) {
            return self.internet_bind(&file, addr, len);
        }
        if let Some(file) = self.route_of(fd) {
            let raw = self.read_address_bytes(addr, len)?;
            route(&file).bind(&raw)?;
            return Ok(0);
        }
        let (_, socket) = self.socket_of(fd)?;
        let address = match self.read_sockaddr(addr, len)? {
            SockAddr::Unnamed => None,
            SockAddr::Unspec => return Err(Errno::EINVAL.into()),
            SockAddr::Abstract(name) => Some(abstract_address(&name)),
            SockAddr::Path(path) => {
                let resolved = self.resolve_at(CWD, &path, Follow::No)?;
                access::check_create(self.root().ids(), self.credentials(), &resolved.host)?;
                self.bind_path(&socket, path, &resolved, 0o777 & !self.umask)?;
                return Ok(0);
            }
        };
        socket.bind(&mut self.kernel().names(), address)?;
        Ok(0)
    }

    /// Binds `socket` at `path`, which is `resolved`, making its socket file with permissions
    /// `mode`, and takes the file away again if the bind fails.
    fn bind_path(
        &self,
        socket: &Arc<UnixSocket>,
        path: Vec<u8>,
        resolved: &Resolved,
        mode: u32,
    ) -> Result<(), Errno> {
        let node = create_socket_file(&resolved.host, mode)?;
        access::own_new(self.root().ids(), self.credentials(), &resolved.host)?;
        self.notify_created(&resolved.host);
        let mut sun_path = path;
        sun_path.push(0);
        let address = Address {
            name: Name::Node(node),
            sun_path,
        };
        socket
            .bind(&mut self.kernel().names(), Some(address))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&resolved.host);
            })
    }

    /// Makes a `kind` socket bound at the guest path `path` with
    /// permissions `mode` and `owner`, open as a descriptor without close-on-exec, as
    /// Android's init makes a service's sockets before starting it, and
    /// returns the descriptor. With `pass_credentials`, what it receives
    /// comes with the sender's (`SO_PASSCRED`). A socket file at the path
    /// goes first, as init unlinks it.
    pub fn bind_init_socket(
        &mut self,
        path: &[u8],
        kind: SocketType,
        mode: u32,
        owner: (u32, u32),
        pass_credentials: bool,
    ) -> Result<u64, Errno> {
        let resolved = self.root().resolve(b"/", path, Follow::No)?;
        if resolved
            .host
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket())
        {
            std::fs::remove_file(&resolved.host).map_err(|e| Errno::from_io(&e))?;
        }
        let socket = UnixSocket::new(kind, self.ucred());
        // Before anything can send to it.
        socket.set_pass_credentials(pass_credentials);
        self.bind_path(&socket, path.to_vec(), &resolved, mode)?;
        access::give(self.root().ids(), &resolved.host, owner)?;
        self.install_socket(socket, 0)
    }

    /// `listen(fd, backlog)`.
    pub(super) fn sys_listen(&mut self, fd: u64, backlog: u64) -> SysResult {
        if let Some(file) = self.internet_of(fd) {
            internet(&file).listen()?;
            return Ok(0);
        }
        let (_, socket) = self.socket_of(fd)?;
        // A C `int`; a negative backlog asks for the most.
        let backlog =
            usize::try_from(((backlog & 0xffff_ffff) as u32).cast_signed()).unwrap_or(usize::MAX);
        socket.listen(backlog)?;
        Ok(0)
    }

    /// `connect(fd, addr, addrlen)`.
    pub(super) fn sys_connect(
        &mut self,
        fd: u64,
        addr: u64,
        len: u64,
    ) -> Result<SyscallResult, SysError> {
        if let Some(file) = self.internet_of(fd) {
            return self.internet_connect(file, addr, len);
        }
        let (file, socket) = self.socket_of(fd)?;
        let addr = self.read_sockaddr(addr, len)?;
        if addr == SockAddr::Unspec && socket.kind() == SocketType::Datagram {
            socket.disconnect();
            return Ok(SyscallResult::Return(0));
        }
        let (peer, address) = self.find_peer(&addr)?;
        let until = deadline(socket.timeouts().1);
        self.try_connect(file, socket, peer, address, until)
    }

    fn try_connect(
        &mut self,
        file: Arc<Description>,
        socket: Arc<UnixSocket>,
        peer: Peer,
        address: Address,
        until: Option<Instant>,
    ) -> Result<SyscallResult, SysError> {
        match socket.connect(peer.clone(), address.clone()) {
            Ok(()) => Ok(SyscallResult::Return(0)),
            Err(Errno::EAGAIN) if !file.is_nonblocking() => {
                let Peer::Socket(listener) = &peer else {
                    unreachable!("only listeners are full");
                };
                let listener = Arc::clone(listener);
                let sender = Arc::clone(&socket);
                Ok(self.sleep_then(
                    until,
                    0,
                    Errno::EAGAIN,
                    |waiter| listener.wait_for_room(waiter, &sender, 1),
                    move |p| p.try_connect(file, socket, peer, address, until),
                ))
            }
            Err(errno) => Err(errno.into()),
        }
    }

    /// `accept4(fd, addr, addrlen, flags)`; `accept` passes no flags.
    pub(super) fn sys_accept4(
        &mut self,
        fd: u64,
        addr: u64,
        addrlen: u64,
        flags: u64,
    ) -> Result<SyscallResult, SysError> {
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(Errno::EINVAL.into());
        }
        if let Some(file) = self.internet_of(fd) {
            let until = deadline(internet(&file).timeouts().0);
            return self.internet_accept(file, (addr, addrlen, flags), until);
        }
        let (file, socket) = self.socket_of(fd)?;
        let until = deadline(socket.timeouts().0);
        self.try_accept(file, socket, addr, addrlen, flags, until)
    }

    fn try_accept(
        &mut self,
        file: Arc<Description>,
        socket: Arc<UnixSocket>,
        addr: u64,
        addrlen: u64,
        flags: u64,
        until: Option<Instant>,
    ) -> Result<SyscallResult, SysError> {
        match socket.accept() {
            Ok(server) => {
                let peer = server.peer_address().ok().flatten();
                let fd = self.install_socket(server, flags)?;
                if addr != 0
                    && let Err(errno) =
                        self.write_sockaddr(addr, addrlen, &sockaddr_or_family(peer.as_ref()))
                {
                    self.fds.close(to_usize(fd)).expect("just opened");
                    return Err(errno.into());
                }
                Ok(SyscallResult::Return(fd))
            }
            Err(Errno::EAGAIN) if !file.is_nonblocking() => {
                let listener = Arc::clone(&socket);
                Ok(self.sleep_then(
                    until,
                    0,
                    Errno::EAGAIN,
                    |waiter| listener.wait(waiter, events::IN),
                    move |p| p.try_accept(file, socket, addr, addrlen, flags, until),
                ))
            }
            Err(errno) => Err(errno.into()),
        }
    }

    /// Writes an address for `getsockname` and the like: at most the
    /// caller's `*addrlen` bytes, and the real length to `*addrlen`.
    pub(super) fn write_sockaddr(
        &mut self,
        addr: u64,
        addrlen: u64,
        raw: &[u8],
    ) -> Result<(), Errno> {
        let mut len = [0u8; 4];
        self.mm.read_user(addrlen, &mut len)?;
        let room = usize::try_from(i32::from_le_bytes(len)).map_err(|_| Errno::EINVAL)?;
        self.mm.write_user(addr, &raw[..raw.len().min(room)])?;
        let actual = u32::try_from(raw.len()).expect("small");
        self.mm.write_user(addrlen, &actual.to_le_bytes())
    }

    /// `getsockname(fd, addr, addrlen)`, or `getpeername` if `peer`.
    pub(super) fn sys_getname(
        &mut self,
        fd: u64,
        addr: u64,
        addrlen: u64,
        peer: bool,
    ) -> SysResult {
        if let Some(file) = self.internet_of(fd) {
            let socket = internet(&file);
            let address = if peer {
                socket.peer_address()?
            } else {
                socket.address()?
            };
            self.write_sockaddr(addr, addrlen, &to_linux(address))?;
            return Ok(0);
        }
        if let Some(file) = self.route_of(fd) {
            self.write_sockaddr(addr, addrlen, &route(&file).address(peer))?;
            return Ok(0);
        }
        let (_, socket) = self.socket_of(fd)?;
        let address = if peer {
            socket.peer_address()?
        } else {
            socket.address()
        };
        self.write_sockaddr(addr, addrlen, &sockaddr_or_family(address.as_ref()))?;
        Ok(0)
    }

    /// `shutdown(fd, how)`.
    pub(super) fn sys_shutdown(&mut self, fd: u64, how: u64) -> SysResult {
        let how = match how & 0xffff_ffff {
            0 => Shutdown::Read,
            1 => Shutdown::Write,
            2 => Shutdown::Both,
            _ => return Err(Errno::EINVAL.into()),
        };
        if let Some(file) = self.internet_of(fd) {
            internet(&file).shutdown(how)?;
            return Ok(0);
        }
        let (_, socket) = self.socket_of(fd)?;
        socket.shutdown(how);
        Ok(0)
    }

    /// Validates `fd` as a socket before checking send `flags`, matching Linux's
    /// `sockfd_lookup_light` ordering.
    fn send_socket(&self, fd: u64, flags: u64) -> Result<(Arc<Description>, u32), SysError> {
        Ok((self.socket_file(fd)?, send_flags(flags)?))
    }

    /// Validates `fd` as a socket before checking receive `flags`, matching
    /// Linux's `sockfd_lookup_light` ordering.
    fn recv_socket(&self, fd: u64, flags: u64) -> Result<(Arc<Description>, u32), SysError> {
        Ok((self.socket_file(fd)?, recv_flags(flags)?))
    }

    /// `sendto(fd, buf, len, flags, addr, addrlen)`.
    pub(super) fn sys_sendto(
        &mut self,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        addr: u64,
        addrlen: u64,
    ) -> Result<SyscallResult, SysError> {
        let (file, flags) = self.send_socket(fd, flags)?;
        let to = self.read_destination(&file, addr, addrlen & 0xffff_ffff)?;
        let data = self.gather(&[(buf, len.min(super::io::MAX_RW_COUNT))])?;
        self.start_send(file, data, Vec::new(), to, flags)
    }

    /// `sendmsg(fd, msg, flags)`.
    pub(super) fn sys_sendmsg(
        &mut self,
        fd: u64,
        msg: u64,
        flags: u64,
    ) -> Result<SyscallResult, SysError> {
        let (file, flags) = self.send_socket(fd, flags)?;
        let header = self.read_msghdr(msg)?;
        let to = self.read_destination(&file, header.name, header.namelen)?;
        let vectors = self.read_iovecs(header.iov, header.iovlen)?;
        let rights = self.read_control(header.control, header.controllen)?;
        let mut names = self.kernel().names();
        for file in &rights {
            names.note_in_flight(file);
        }
        drop(names);
        let data = self.gather(&vectors)?;
        self.start_send(file, data, rights, to, flags)
    }

    /// Where a send on `file` to the address at `addr`, of `len` bytes, goes:
    /// `None` without one, or where the socket takes none.
    fn read_destination(
        &mut self,
        file: &Description,
        addr: u64,
        len: u64,
    ) -> Result<Option<Destination>, Errno> {
        if addr == 0 || len == 0 {
            return Ok(None);
        }
        let socket = match AnySocket::of(file) {
            AnySocket::Internet(socket) => {
                let to = self.internet_destination(socket, addr, len)?;
                return Ok(to.map(Destination::Internet));
            }
            // There is only the kernel to send to.
            AnySocket::Route(_) => return Ok(None),
            AnySocket::Unix(socket) => socket,
        };
        let to = self.read_sockaddr(addr, len)?;
        match socket.kind() {
            SocketType::Datagram => Ok(Some(Destination::Peer(self.find_peer(&to)?.0))),
            SocketType::Stream if socket.peer_address().is_ok() => Err(Errno::EISCONN),
            SocketType::Stream => Err(Errno::EOPNOTSUPP),
            // It ignores one.
            SocketType::SeqPacket => Ok(None),
        }
    }

    /// Copies the bytes of `vectors` out of the guest: `EFAULT` if any
    /// cannot be read.
    fn gather(&mut self, vectors: &[(u64, u64)]) -> Result<Vec<u8>, Errno> {
        let mut data = Vec::new();
        for &(base, len) in vectors {
            let start = data.len();
            data.resize(start + to_usize(len), 0);
            self.mm.read_user(base, &mut data[start..])?;
        }
        Ok(data)
    }

    fn start_send(
        &mut self,
        file: Arc<Description>,
        data: Vec<u8>,
        rights: Vec<Arc<Description>>,
        to: Option<Destination>,
        flags: u32,
    ) -> Result<SyscallResult, SysError> {
        let until = deadline(AnySocket::of(&file).timeouts().1);
        let send = Arc::new(Outgoing {
            blocking: !file.is_nonblocking() && flags & MSG_DONTWAIT == 0,
            file,
            data,
            rights,
            to,
            raise_sigpipe: flags & MSG_NOSIGNAL == 0,
        });
        self.try_send(send, 0, until)
    }

    /// Sends what is left of `send` after the first `done` bytes.
    fn try_send(
        &mut self,
        send: Arc<Outgoing>,
        done: usize,
        until: Option<Instant>,
    ) -> Result<SyscallResult, SysError> {
        let left = &send.data[done..];
        let sent = match AnySocket::of(&send.file) {
            AnySocket::Unix(socket) => {
                let rights = if done == 0 {
                    send.rights.clone()
                } else {
                    Vec::new()
                };
                let to = match &send.to {
                    Some(Destination::Peer(peer)) => Some(peer.clone()),
                    _ => None,
                };
                socket.send(left, rights, to)
            }
            AnySocket::Internet(socket) => {
                let to = match send.to {
                    Some(Destination::Internet(to)) => Some(to),
                    _ => None,
                };
                socket.send(left, to)
            }
            AnySocket::Route(socket) => Ok(socket.send(left, &own_addresses()?)),
        };
        match sent {
            Ok(n) if done + n == send.data.len() || !send.blocking => {
                Ok(SyscallResult::Return((done + n) as u64))
            }
            Ok(n) => Ok(self.wait_to_send(send, done + n, until)),
            Err(Errno::EAGAIN) if send.blocking => Ok(self.wait_to_send(send, done, until)),
            Err(Errno::EPIPE) => {
                if send.raise_sigpipe {
                    let raised = self.send_self(
                        u64::from(Signal::SIGPIPE.number()),
                        Some(Target::Thread(self.current_tid())),
                        Sender::Kill,
                    )?;
                    if let SyscallResult::Killed(_) = raised {
                        return Ok(raised);
                    }
                }
                done_or(done, Errno::EPIPE)
            }
            Err(errno) => done_or(done, errno),
        }
    }

    fn wait_to_send(
        &mut self,
        send: Arc<Outgoing>,
        done: usize,
        until: Option<Instant>,
    ) -> SyscallResult {
        let needed = send.data[done..].len();
        let target = match &send.to {
            Some(Destination::Peer(Peer::Socket(target))) => Some(Arc::clone(target)),
            _ => None,
        };
        let file = Arc::clone(&send.file);
        self.sleep_then(
            until,
            done,
            Errno::EAGAIN,
            |waiter| {
                file.wait_for_write(waiter, needed);
                if let (Some(target), Some(sender)) = (&target, file.as_socket()) {
                    target.wait_for_room(waiter, sender, needed);
                }
            },
            move |p| p.try_send(send, done, until),
        )
    }

    /// Sleeps until `register`ed waits wake it, then runs `again`. A signal
    /// ends the sleep with what was `done` (bytes moved), or else the call
    /// runs again after a handler with `SA_RESTART` if it has no time limit
    /// (as Linux's `sock_intr_errno`), and fails with `EINTR` otherwise; the
    /// `until` deadline ends it with `done` or else `timed_out`. If a
    /// signal is already due, it does not sleep.
    pub(super) fn sleep_then(
        &mut self,
        until: Option<Instant>,
        done: usize,
        timed_out: Errno,
        register: impl FnOnce(&Arc<Waiter>),
        again: impl FnOnce(&mut Self) -> Result<SyscallResult, SysError> + Send + 'static,
    ) -> SyscallResult {
        let result = move |errno: Errno| {
            if done > 0 {
                SyscallResult::Return(done as u64)
            } else {
                SyscallResult::Return(errno.as_syscall_return())
            }
        };
        if until.is_some_and(|until| Instant::now() >= until) {
            return result(timed_out);
        }
        let interrupted = if until.is_none() {
            Errno::ERESTARTSYS
        } else {
            Errno::EINTR
        };
        if self.has_deliverable_signal() {
            return result(interrupted);
        }
        let waiter = Arc::new(Waiter::new());
        register(&waiter);
        self.block_on(&waiter);
        let resume: Resume = Box::new(move |p, end| match end {
            WaitEnd::Woken => again(p),
            WaitEnd::TimedOut => Ok(result(timed_out)),
            WaitEnd::Interrupted => Ok(result(interrupted)),
        });
        SyscallResult::Block(Block::for_retry(waiter, until, resume))
    }

    /// `recvfrom(fd, buf, len, flags, addr, addrlen)`.
    pub(super) fn sys_recvfrom(
        &mut self,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        addr: u64,
        addrlen: u64,
    ) -> Result<SyscallResult, SysError> {
        let (file, flags) = self.recv_socket(fd, flags)?;
        let out = if addr == 0 {
            Out::Data
        } else {
            Out::From { addr, addrlen }
        };
        self.start_recv(file, &[(buf, len.min(super::io::MAX_RW_COUNT))], flags, out)
    }

    /// `recvmsg(fd, msg, flags)`.
    pub(super) fn sys_recvmsg(
        &mut self,
        fd: u64,
        msg: u64,
        flags: u64,
    ) -> Result<SyscallResult, SysError> {
        let (file, flags) = self.recv_socket(fd, flags)?;
        let header = self.read_msghdr(msg)?;
        let vectors = self.read_iovecs(header.iov, header.iovlen)?;
        let out = Out::Msg {
            msg,
            name: header.name,
            control: header.control,
            controllen: header.controllen,
        };
        self.start_recv(file, &vectors, flags, out)
    }

    fn start_recv(
        &mut self,
        file: Arc<Description>,
        vectors: &[(u64, u64)],
        flags: u32,
        out: Out,
    ) -> Result<SyscallResult, SysError> {
        // Like `read`, up to the first byte that cannot be written.
        let mut usable = Vec::new();
        for &(base, len) in vectors {
            let fits = self.accessible_prefix(base, len, Access::Write);
            usable.push((base, fits));
            if fits < len {
                break;
            }
        }
        let wanted: u64 = vectors.iter().map(|&(_, len)| len).sum();
        let recv = Arc::new(Incoming {
            blocking: !file.is_nonblocking() && flags & MSG_DONTWAIT == 0,
            file,
            vectors: usable,
            flags,
            out,
        });
        if recv.capacity() == 0 && wanted > 0 {
            return Err(Errno::EFAULT.into());
        }
        let until = deadline(AnySocket::of(&recv.file).timeouts().0);
        self.try_recv(recv, Received::default(), until)
    }

    /// Receives into `recv`'s buffers after the bytes `got` so far (more
    /// than none only for `MSG_WAITALL`).
    fn try_recv(
        &mut self,
        recv: Arc<Incoming>,
        mut got: Received,
        until: Option<Instant>,
    ) -> Result<SyscallResult, SysError> {
        let file = Arc::clone(&recv.file);
        let socket = AnySocket::of(&file);
        let room = recv.capacity() - got.data.len();
        let peek = recv.flags & MSG_PEEK != 0;
        match socket.recv(room, peek) {
            Ok(more) => {
                let end = more.data.is_empty();
                if got.data.is_empty() {
                    got = more;
                } else {
                    got.data.extend_from_slice(&more.data);
                    got.size = got.data.len();
                    got.rights.extend(more.rights);
                }
                let wait_for_all = recv.flags & MSG_WAITALL != 0
                    && !peek
                    && socket.kind() == SocketType::Stream
                    && got.rights.is_empty();
                if wait_for_all && !end && got.data.len() < recv.capacity() && recv.blocking {
                    return Ok(self.wait_to_recv(recv, got, until));
                }
                Ok(SyscallResult::Return(self.deliver(
                    &recv,
                    socket.kind(),
                    got,
                )?))
            }
            Err(Errno::EAGAIN) if recv.blocking => Ok(self.wait_to_recv(recv, got, until)),
            Err(_) if !got.data.is_empty() => Ok(SyscallResult::Return(self.deliver(
                &recv,
                socket.kind(),
                got,
            )?)),
            Err(errno) => Err(errno.into()),
        }
    }

    fn wait_to_recv(
        &mut self,
        recv: Arc<Incoming>,
        got: Received,
        until: Option<Instant>,
    ) -> SyscallResult {
        let file = Arc::clone(&recv.file);
        if got.data.is_empty() {
            return self.sleep_then(
                until,
                0,
                Errno::EAGAIN,
                |waiter| file.wait(waiter, events::IN),
                move |p| p.try_recv(recv, Received::default(), until),
            );
        }
        // What `MSG_WAITALL` got so far is delivered if the wait ends early.
        let waiter = Arc::new(Waiter::new());
        if until.is_some_and(|until| Instant::now() >= until) || self.has_deliverable_signal() {
            return self.deliver_result(&recv, got);
        }
        file.wait(&waiter, events::IN);
        self.block_on(&waiter);
        let resume: Resume = Box::new(move |p, end| match end {
            WaitEnd::Woken => p.try_recv(recv, got, until),
            WaitEnd::TimedOut | WaitEnd::Interrupted => Ok(p.deliver_result(&recv, got)),
        });
        SyscallResult::Block(Block::for_retry(waiter, until, resume))
    }

    fn deliver_result(&mut self, recv: &Incoming, got: Received) -> SyscallResult {
        let kind = AnySocket::of(&recv.file).kind();
        match self.deliver(recv, kind, got) {
            Ok(n) => SyscallResult::Return(n),
            Err(errno) => SyscallResult::Return(errno.as_syscall_return()),
        }
    }

    /// Copies what a receive got to the caller: the bytes, and for
    /// `recvfrom` and `recvmsg` the sender's address and control messages.
    /// Returns the call's result.
    fn deliver(&mut self, recv: &Incoming, kind: SocketType, got: Received) -> Result<u64, Errno> {
        let mut offset = 0;
        for &(base, len) in &recv.vectors {
            let take = to_usize(len).min(got.data.len() - offset);
            self.mm.write_user(base, &got.data[offset..offset + take])?;
            offset += take;
        }
        let truncated = got.size > got.data.len();
        let result = if recv.flags & MSG_TRUNC != 0 && kind != SocketType::Stream {
            got.size
        } else {
            got.data.len()
        };
        let from = got.from.as_ref().map(Address::sockaddr);
        let from = from.unwrap_or(got.address);
        match recv.out {
            Out::Data => {}
            Out::From { addr, addrlen } => self.write_sockaddr(addr, addrlen, &from)?,
            Out::Msg {
                msg,
                name,
                control,
                controllen,
            } => {
                // Linux gives this one back as it was.
                let mut flags = recv.flags & MSG_CMSG_CLOEXEC;
                if truncated {
                    flags |= MSG_TRUNC;
                }
                if name != 0 {
                    let mut room = [0u8; 4];
                    self.mm.read_user(msg + 8, &mut room)?;
                    let room = usize::try_from(i32::from_le_bytes(room)).unwrap_or(0);
                    self.mm.write_user(name, &from[..from.len().min(room)])?;
                    let namelen = u32::try_from(from.len()).expect("small");
                    self.mm.write_user(msg + 8, &namelen.to_le_bytes())?;
                }
                let cloexec = recv.flags & MSG_CMSG_CLOEXEC != 0;
                let room = if control == 0 { 0 } else { controllen };
                let (cmsgs, ctrunc, installed) =
                    self.control_messages(got.creds, got.rights, room, cloexec);
                if ctrunc {
                    flags |= MSG_CTRUNC;
                }
                let copyout = (|| -> Result<(), Errno> {
                    if !cmsgs.is_empty() {
                        self.mm.write_user(control, &cmsgs)?;
                    }
                    self.mm
                        .write_user(msg + 40, &(cmsgs.len() as u64).to_le_bytes())?;
                    self.mm.write_user(msg + 48, &flags.to_le_bytes())
                })();
                if let Err(errno) = copyout {
                    for fd in installed {
                        self.fds.close(fd).expect("just opened");
                    }
                    return Err(errno);
                }
            }
        }
        Ok(result as u64)
    }

    /// Builds the control messages for received credentials and
    /// descriptors, installing the descriptors that fit in `room` bytes.
    /// Returns the encoded messages, whether some did not fit (`MSG_CTRUNC`),
    /// and the descriptors installed so the caller can close them on copyout
    /// failure.
    fn control_messages(
        &mut self,
        creds: Option<Ucred>,
        rights: Vec<Arc<Description>>,
        room: u64,
        cloexec: bool,
    ) -> (Vec<u8>, bool, Vec<usize>) {
        let room = to_usize(room.min(OPTMEM_MAX));
        let mut out = Vec::new();
        let mut truncated = false;
        let mut installed = Vec::new();
        let header = |out: &mut Vec<u8>, len: usize, kind: i32| {
            out.extend_from_slice(&(len as u64).to_le_bytes());
            out.extend_from_slice(&1i32.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
        };
        if let Some(creds) = creds {
            let len = CMSGHDR_SIZE + UCRED_SIZE;
            if room >= len {
                header(&mut out, len, SCM_CREDENTIALS);
                for value in [creds.pid, creds.uid, creds.gid] {
                    out.extend_from_slice(&value.to_le_bytes());
                }
                out.resize(cmsg_align(out.len()).min(room), 0);
            } else {
                truncated = true;
            }
        }
        if !rights.is_empty() {
            let left = room.saturating_sub(out.len());
            let fit = left.saturating_sub(CMSGHDR_SIZE) / 4;
            if fit < rights.len() {
                truncated = true;
            }
            for file in rights.into_iter().take(fit) {
                match self.fds.insert(file, cloexec) {
                    Ok(fd) => installed.push(fd),
                    Err(_) => {
                        truncated = true;
                        break;
                    }
                }
            }
            if !installed.is_empty() {
                header(&mut out, CMSGHDR_SIZE + 4 * installed.len(), SCM_RIGHTS);
                for &fd in &installed {
                    let fd = i32::try_from(fd).expect("below MAX_FDS");
                    out.extend_from_slice(&fd.to_le_bytes());
                }
                out.resize(cmsg_align(out.len()).min(room), 0);
            }
        }
        (out, truncated, installed)
    }

    /// Reads a `struct msghdr`.
    fn read_msghdr(&mut self, msg: u64) -> Result<MsgHdr, Errno> {
        let mut raw = [0u8; MSGHDR_SIZE];
        self.mm.read_user(msg, &mut raw)?;
        let u64_at = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
        let namelen = i32::from_le_bytes(raw[8..12].try_into().expect("4 bytes"));
        Ok(MsgHdr {
            name: u64_at(0),
            namelen: u64::try_from(namelen).map_err(|_| Errno::EINVAL)?,
            iov: u64_at(16),
            iovlen: u64_at(24),
            control: u64_at(32),
            controllen: u64_at(40),
        })
    }

    /// How many bytes the `struct msghdr` at `msg` has to send.
    pub(super) fn message_size(&mut self, msg: u64) -> Result<u64, Errno> {
        let header = self.read_msghdr(msg)?;
        let vectors = self.read_iovecs(header.iov, header.iovlen)?;
        Ok(vectors.iter().map(|&(_, len)| len).sum())
    }

    /// Reads the control messages of a send: the descriptors to pass. Sent
    /// credentials must be the sender's own.
    fn read_control(&mut self, control: u64, len: u64) -> Result<Vec<Arc<Description>>, Errno> {
        if len > OPTMEM_MAX {
            return Err(Errno::ENOBUFS);
        }
        if control == 0 || len == 0 {
            return Ok(Vec::new());
        }
        let mut raw = vec![0u8; to_usize(len)];
        self.mm.read_user(control, &mut raw)?;
        let mut rights = Vec::new();
        let mut at = 0;
        while at + CMSGHDR_SIZE <= raw.len() {
            let cmsg_len = to_usize(u64::from_le_bytes(
                raw[at..at + 8].try_into().expect("8 bytes"),
            ));
            let level = i32::from_le_bytes(raw[at + 8..at + 12].try_into().expect("4 bytes"));
            let kind = i32::from_le_bytes(raw[at + 12..at + 16].try_into().expect("4 bytes"));
            if cmsg_len < CMSGHDR_SIZE || cmsg_len > raw.len() - at {
                return Err(Errno::EINVAL);
            }
            let data = &raw[at + CMSGHDR_SIZE..at + cmsg_len];
            match (u64::from(level.cast_unsigned()), kind) {
                (SOL_SOCKET, SCM_RIGHTS) => {
                    for fd in data.as_chunks::<4>().0 {
                        if rights.len() == SCM_MAX_FD {
                            return Err(Errno::EINVAL);
                        }
                        let fd =
                            usize::try_from(i32::from_le_bytes(*fd)).map_err(|_| Errno::EBADF)?;
                        rights.push(Arc::clone(self.fds.get(fd)?));
                    }
                }
                (SOL_SOCKET, SCM_CREDENTIALS) => {
                    let creds = data.get(..UCRED_SIZE).ok_or(Errno::EINVAL)?;
                    let value =
                        |i: usize| u32::from_le_bytes(creds[i..i + 4].try_into().expect("4 bytes"));
                    let ours = self.ucred();
                    if (value(0), value(4), value(8)) != (ours.pid, ours.uid, ours.gid) {
                        return Err(Errno::EPERM);
                    }
                }
                _ => return Err(Errno::EINVAL),
            }
            at += cmsg_align(cmsg_len);
        }
        Ok(rights)
    }

    /// `read`, `readv`, `write` or `writev` on a socket: a receive or send
    /// with no flags.
    pub(super) fn socket_io(&mut self, io: Io) -> Result<SyscallResult, SysError> {
        let (file, vectors, write) = io.into_parts();
        if write {
            let data = self.gather(&vectors)?;
            self.start_send(file, data, Vec::new(), None, 0)
        } else {
            self.start_recv(file, &vectors, 0, Out::Data)
        }
    }

    /// `setsockopt(fd, level, name, value, len)`.
    pub(super) fn sys_setsockopt(
        &mut self,
        fd: u64,
        level: u64,
        name: u64,
        value: u64,
        len: u64,
    ) -> SysResult {
        let file = self.socket_file(fd)?;
        let len = len & 0xffff_ffff;
        let (level, name) = (level & 0xffff_ffff, name & 0xffff_ffff);
        match name {
            SO_RCVTIMEO | SO_SNDTIMEO | SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW
                if level == SOL_SOCKET =>
            {
                if len < 16 {
                    return Err(Errno::EINVAL.into());
                }
                let mut raw = [0u8; 16];
                self.mm.read_user(value, &mut raw)?;
                let sec = i64::from_le_bytes(raw[..8].try_into().expect("8 bytes"));
                let usec = i64::from_le_bytes(raw[8..].try_into().expect("8 bytes"));
                if !(0..USEC_PER_SEC).contains(&usec) {
                    return Err(Errno::EDOM.into());
                }
                let timeout = match (sec, usec) {
                    (0, 0) => None,
                    // As Linux does with a negative time.
                    (..0, _) => Some(Duration::ZERO),
                    (sec, usec) => Some(
                        Duration::from_secs(sec.unsigned_abs())
                            + Duration::from_micros(usec.unsigned_abs()),
                    ),
                };
                let receive = matches!(name, SO_RCVTIMEO | SO_RCVTIMEO_NEW);
                AnySocket::of(&file).set_timeout(receive, timeout);
                return Ok(0);
            }
            _ => {}
        }
        let socket = match AnySocket::of(&file) {
            AnySocket::Internet(socket) => {
                return self.set_internet_option(socket, (level, name), value, len);
            }
            AnySocket::Route(_) => return set_route_option(level, name),
            AnySocket::Unix(socket) => socket,
        };
        if level != SOL_SOCKET {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let wanted = if name == SO_LINGER { 8 } else { 4 };
        if len < wanted {
            return Err(Errno::EINVAL.into());
        }
        let mut raw = [0u8; 8];
        self.mm.read_user(value, &mut raw[..to_usize(wanted)])?;
        let [int, second] = two_ints(raw);
        match name {
            // As Linux does, read as unsigned: a negative size asks for the most.
            SO_SNDBUF | SO_RCVBUF => {
                socket.set_buffer(name == SO_SNDBUF, int.cast_unsigned() as usize);
            }
            // These need CAP_NET_ADMIN.
            SO_SNDBUFFORCE | SO_RCVBUFFORCE => return Err(Errno::EPERM.into()),
            SO_PASSCRED => socket.set_pass_credentials(int != 0),
            SO_REUSEADDR => socket.set_reuse_address(int != 0),
            SO_LINGER => socket.set_linger((int != 0).then_some(second)),
            _ => return Err(SysError::Unsupported(format!("socket option {name}"))),
        }
        Ok(0)
    }

    /// `getsockopt(fd, level, name, value, len)`.
    pub(super) fn sys_getsockopt(
        &mut self,
        fd: u64,
        level: u64,
        name: u64,
        value: u64,
        len: u64,
    ) -> SysResult {
        let file = self.socket_file(fd)?;
        let mut room = [0u8; 4];
        self.mm.read_user(len, &mut room)?;
        let room = usize::try_from(i32::from_le_bytes(room)).map_err(|_| Errno::EINVAL)?;
        let (level, name) = (level & 0xffff_ffff, name & 0xffff_ffff);
        let out = match (AnySocket::of(&file), name) {
            (socket, SO_RCVTIMEO | SO_SNDTIMEO | SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW)
                if level == SOL_SOCKET =>
            {
                let (receive, send) = socket.timeouts();
                let timeout = if matches!(name, SO_RCVTIMEO | SO_RCVTIMEO_NEW) {
                    receive
                } else {
                    send
                }
                .unwrap_or_default();
                let mut raw = timeout.as_secs().to_le_bytes().to_vec();
                raw.extend_from_slice(&u64::from(timeout.subsec_micros()).to_le_bytes());
                raw
            }
            (AnySocket::Internet(socket), _) => internet_option(socket, level, name)?,
            (AnySocket::Route(_), _) => route_option(level, name)?,
            (AnySocket::Unix(socket), _) => {
                if level != SOL_SOCKET {
                    return Err(Errno::EOPNOTSUPP.into());
                }
                unix_option(socket, name)?
            }
        };
        let n = out.len().min(room);
        self.mm.write_user(value, &out[..n])?;
        self.mm
            .write_user(len, &u32::try_from(n).expect("small").to_le_bytes())?;
        Ok(0)
    }
}

/// The two C `int`s in `raw`.
pub(super) fn two_ints(raw: [u8; 8]) -> [i32; 2] {
    [0, 4].map(|at| i32::from_le_bytes(raw[at..at + 4].try_into().expect("4 bytes")))
}

/// A `struct linger`: whether to, and for how many seconds.
pub(super) fn linger_bytes(linger: Option<i32>) -> Vec<u8> {
    let ints = [i32::from(linger.is_some()), linger.unwrap_or(0)];
    ints.iter().flat_map(|int| int.to_le_bytes()).collect()
}

/// `SOL_SOCKET` option `name` of a Unix socket.
fn unix_option(socket: &UnixSocket, name: u64) -> Result<Vec<u8>, SysError> {
    let int = |value: u32| value.to_le_bytes().to_vec();
    let (send_buffer, receive_buffer) = socket.buffers();
    Ok(match name {
        SO_TYPE => int(socket.kind().linux()),
        // Errors are reported by the calls that meet them.
        SO_ERROR | SO_PROTOCOL => int(0),
        SO_DOMAIN => int(u32::from(AF_UNIX)),
        SO_SNDBUF => int(u32::try_from(send_buffer).expect("small")),
        SO_RCVBUF => int(u32::try_from(receive_buffer).expect("small")),
        SO_PASSCRED => int(socket.passes_credentials().into()),
        SO_REUSEADDR => int(socket.reuses_address().into()),
        SO_ACCEPTCONN => int(socket.is_listening().into()),
        SO_LINGER => linger_bytes(socket.linger()),
        SO_PEERCRED => {
            let creds = socket.peer_creds().unwrap_or(Ucred {
                pid: 0,
                uid: OVERFLOW_ID,
                gid: OVERFLOW_ID,
            });
            [creds.pid, creds.uid, creds.gid]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect()
        }
        _ => return Err(SysError::Unsupported(format!("socket option {name}"))),
    })
}

/// The fields of a `struct msghdr` a call uses.
#[derive(Debug, Clone, Copy)]
struct MsgHdr {
    name: u64,
    namelen: u64,
    iov: u64,
    iovlen: u64,
    control: u64,
    controllen: u64,
}

/// An address as `getsockname` reports it: only the family if there is
/// none.
fn sockaddr_or_family(address: Option<&Address>) -> Vec<u8> {
    address.map_or_else(|| AF_UNIX.to_le_bytes().to_vec(), Address::sockaddr)
}

/// The address of abstract name `name`.
fn abstract_address(name: &[u8]) -> Address {
    let mut sun_path = vec![0];
    sun_path.extend_from_slice(name);
    Address {
        name: Name::Abstract(name.to_vec()),
        sun_path,
    }
}

/// `path` made absolute against the canonical directory `cwd`, with `.`
/// and `..` taken away without looking at the file system.
pub(super) fn lexical_path(cwd: &[u8], path: &[u8]) -> Vec<u8> {
    let mut components: Vec<&[u8]> = Vec::new();
    let start: &[u8] = if path.starts_with(b"/") { b"" } else { cwd };
    for component in start
        .split(|&b| b == b'/')
        .chain(path.split(|&b| b == b'/'))
    {
        match component {
            b"" | b"." => {}
            b".." => {
                components.pop();
            }
            component => components.push(component),
        }
    }
    let mut out = Vec::new();
    for component in components {
        out.push(b'/');
        out.extend_from_slice(component);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// When a socket timeout set now runs out.
pub(super) fn deadline(timeout: Option<Duration>) -> Option<Instant> {
    timeout.and_then(|timeout| Deadline::After(timeout).instant())
}

/// A call's result once it has moved `done` bytes: those, or `errno`.
fn done_or(done: usize, errno: Errno) -> Result<SyscallResult, SysError> {
    if done > 0 {
        Ok(SyscallResult::Return(done as u64))
    } else {
        Err(errno.into())
    }
}

/// Checks a send's flags.
fn send_flags(flags: u64) -> Result<u32, SysError> {
    let flags = (flags & 0xffff_ffff) as u32;
    if flags & MSG_OOB != 0 {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if flags & !SEND_FLAGS != 0 {
        return Err(SysError::Unsupported(format!("send flags {flags:#x}")));
    }
    Ok(flags)
}

/// Checks a receive's flags.
fn recv_flags(flags: u64) -> Result<u32, SysError> {
    let flags = (flags & 0xffff_ffff) as u32;
    if flags & MSG_OOB != 0 {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if flags & !RECV_FLAGS != 0 {
        return Err(SysError::Unsupported(format!("receive flags {flags:#x}")));
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::fs::testing::TempDir;
    use crate::fs::{Answers, DatagramService, StreamConnection, StreamService};
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, process_in, ret, run_blocking};

    const STREAM: u64 = 1;
    const DGRAM: u64 = 2;
    const SEQPACKET: u64 = 5;

    /// `AF_KEY` and `SOCK_RAW`.
    const KEY: u64 = 15;
    const KEY_RAW: u64 = 3;

    /// A new `PF_KEY` socket of `kind`.
    fn key_socket(p: &mut Process, kind: u64) -> usize {
        let Ok(SyscallResult::Return(fd)) = p.syscall(nr::SOCKET, [KEY, kind, 2, 0, 0, 0]) else {
            panic!("key socket");
        };
        fd_arg(fd).unwrap()
    }

    fn socket(p: &mut Process, kind: u64) -> u64 {
        let Ok(SyscallResult::Return(fd)) = p.syscall(nr::SOCKET, [1, kind, 0, 0, 0, 0]) else {
            panic!("socket");
        };
        fd
    }

    fn pair(p: &mut Process, kind: u64, at: u64) -> (u64, u64) {
        assert_eq!(p.syscall(nr::SOCKETPAIR, [1, kind, 0, at, 0, 0]), ret(0));
        let mut fds = [0u8; 8];
        p.mm.read_user(at, &mut fds).unwrap();
        (
            u32::from_le_bytes(fds[..4].try_into().unwrap()).into(),
            u32::from_le_bytes(fds[4..].try_into().unwrap()).into(),
        )
    }

    #[test]
    fn a_threads_own_sockets_go_with_it_even_from_a_queue() {
        let (mut p, at) = process();
        let main = p.current_tid();
        // `CLONE_VM | CLONE_SIGHAND | CLONE_THREAD`: files of its own.
        let Ok(SyscallResult::Spawn(thread)) = p.syscall(nr::CLONE, [0x1_0900, 0, 0, 0, 0, 0])
        else {
            panic!("a thread");
        };
        p.switch_to(thread.tid);
        // Sends one socket through the other, into its own queue.
        let (a, b) = pair(&mut p, STREAM, at);
        let mut control = (CMSGHDR_SIZE as u64 + 4).to_le_bytes().to_vec();
        control.extend(1i32.to_le_bytes());
        control.extend(SCM_RIGHTS.to_le_bytes());
        control.extend(b.to_le_bytes());
        // One byte to send, where it is, and the message's header.
        let header = [0, 0, at + 64, 1, at + 80, control.len() as u64, 0];
        p.mm.write_user(at + 80, &control).unwrap();
        for (i, word) in [at, 1].into_iter().chain(header).enumerate() {
            let to = at + 64 + if i < 2 { 0 } else { 48 } + 8 * i as u64;
            p.mm.write_user(to, &word.to_le_bytes()).unwrap();
        }
        assert_eq!(p.syscall(nr::SENDMSG, [a, at + 128, 0, 0, 0, 0]), ret(1));
        let sent = Arc::downgrade(p.fds.get(fd_arg(b).unwrap()).unwrap());
        assert_eq!(p.syscall(nr::EXIT, [0; 6]), Ok(SyscallResult::ThreadExit));
        assert!(sent.upgrade().is_none());
        p.switch_to(main);
        assert_eq!(p.syscall(nr::CLOSE, [a, 0, 0, 0, 0, 0]), err(Errno::EBADF));
    }

    /// Writes a `sockaddr_un` with `sun_path` at `at`; returns its length.
    fn sockaddr(p: &mut Process, at: u64, sun_path: &[u8]) -> u64 {
        let mut raw = AF_UNIX.to_le_bytes().to_vec();
        raw.extend_from_slice(sun_path);
        p.mm.write_user(at, &raw).unwrap();
        raw.len() as u64
    }

    fn send(
        p: &mut Process,
        fd: u64,
        buf: u64,
        data: &[u8],
    ) -> Result<SyscallResult, crate::syscall::SyscallError> {
        p.mm.write_user(buf, data).unwrap();
        p.syscall(nr::SENDTO, [fd, buf, data.len() as u64, 0, 0, 0])
    }

    fn recv(p: &mut Process, fd: u64, buf: u64, len: u64) -> Vec<u8> {
        let Ok(SyscallResult::Return(n)) = p.syscall(nr::RECVFROM, [fd, buf, len, 0, 0, 0]) else {
            panic!("recvfrom");
        };
        let mut got = vec![0u8; usize::try_from(n).unwrap()];
        p.mm.read_user(buf, &mut got).unwrap();
        got
    }

    /// Writes a `msghdr` at `at` with one buffer and the given name and
    /// control areas.
    fn msghdr(p: &mut Process, at: u64, iov: (u64, u64), name: (u64, u32), control: (u64, u64)) {
        let iov_at = at + 64;
        let mut vec = iov.0.to_le_bytes().to_vec();
        vec.extend_from_slice(&iov.1.to_le_bytes());
        p.mm.write_user(iov_at, &vec).unwrap();
        let mut raw = [0u8; 56];
        raw[..8].copy_from_slice(&name.0.to_le_bytes());
        raw[8..12].copy_from_slice(&name.1.to_le_bytes());
        raw[16..24].copy_from_slice(&iov_at.to_le_bytes());
        raw[24..32].copy_from_slice(&1u64.to_le_bytes());
        raw[32..40].copy_from_slice(&control.0.to_le_bytes());
        raw[40..48].copy_from_slice(&control.1.to_le_bytes());
        p.mm.write_user(at, &raw).unwrap();
    }

    fn read_u64(p: &mut Process, at: u64) -> u64 {
        let mut raw = [0u8; 8];
        p.mm.read_user(at, &mut raw).unwrap();
        u64::from_le_bytes(raw)
    }

    fn read_u32(p: &mut Process, at: u64) -> u32 {
        let mut raw = [0u8; 4];
        p.mm.read_user(at, &mut raw).unwrap();
        u32::from_le_bytes(raw)
    }

    #[test]
    fn init_sockets_are_bound_and_left_open_across_exec() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.path().join("dev/socket")).unwrap();
        let (mut p, scratch) = process_in(dir.path());
        // A stale socket file from an earlier run goes first.
        let stale = socket(&mut p, 1);
        let len = sockaddr(&mut p, scratch, b"/dev/socket/zygote\0");
        assert_eq!(p.syscall(nr::BIND, [stale, scratch, len, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::CLOSE, [stale, 0, 0, 0, 0, 0]), ret(0));
        let zygote = p
            .bind_init_socket(
                b"/dev/socket/zygote",
                SocketType::Stream,
                0o660,
                (0, 1000),
                false,
            )
            .unwrap();
        assert_eq!(p.fds.cloexec(to_usize(zygote)), Ok(false));
        let file = dir.path().join("dev/socket/zygote");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
        // The program listens on it, and is reached at its path.
        assert_eq!(p.syscall(nr::LISTEN, [zygote, 8, 0, 0, 0, 0]), ret(0));
        let client = socket(&mut p, 1);
        assert_eq!(
            p.syscall(nr::CONNECT, [client, scratch, len, 0, 0, 0]),
            ret(0)
        );
        let pool = p
            .bind_init_socket(
                b"/dev/socket/usap_pool_primary",
                SocketType::SeqPacket,
                0o660,
                (0, 1000),
                true,
            )
            .unwrap();
        assert_ne!(pool, zygote);
        // SOL_SOCKET, SO_PASSCRED.
        for (fd, passes) in [(zygote, 0), (pool, 1)] {
            p.mm.write_user(scratch + 256, &4u32.to_le_bytes()).unwrap();
            assert_eq!(
                p.syscall(nr::GETSOCKOPT, [fd, 1, 16, scratch + 260, scratch + 256, 0]),
                ret(0)
            );
            let mut value = [0; 4];
            p.mm.read_user(scratch + 260, &mut value).unwrap();
            assert_eq!(u32::from_le_bytes(value), passes);
        }
        // A path that can't be made is the program's to know of.
        assert_eq!(
            p.bind_init_socket(
                b"/missing/sock",
                SocketType::Stream,
                0o660,
                (0, 1000),
                false
            ),
            Err(Errno::ENOENT)
        );
        // A file that isn't a socket is not taken away.
        std::fs::write(dir.path().join("dev/socket/file"), b"x").unwrap();
        assert_eq!(
            p.bind_init_socket(
                b"/dev/socket/file",
                SocketType::Stream,
                0o660,
                (0, 1000),
                false
            ),
            Err(Errno::EADDRINUSE)
        );
        assert!(dir.path().join("dev/socket/file").exists());
    }

    #[test]
    fn lexical_paths() {
        assert_eq!(lexical_path(b"/data", b"x"), b"/data/x");
        assert_eq!(
            lexical_path(b"/data", b"/dev/./socket//logdw"),
            b"/dev/socket/logdw"
        );
        assert_eq!(
            lexical_path(b"/data/app", b"../../dev/socket/logdw"),
            b"/dev/socket/logdw"
        );
        assert_eq!(lexical_path(b"/", b"../.."), b"/");
    }

    #[test]
    fn a_key_socket_is_made_and_closed_and_refuses_its_messages() {
        let (mut p, scratch) = process();
        p.set_ids_for_test(0);
        let fd = key_socket(&mut p, KEY_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK);
        let file = Arc::clone(p.fds.get(fd).unwrap());
        assert!(file.is_nonblocking());
        assert!(file.is_readable() && file.is_writable());
        assert!(p.fds.cloexec(fd).unwrap());
        let fd = fd as u64;
        // Its messages, by any call.
        assert_eq!(
            p.syscall(nr::WRITE, [fd, scratch, 4, 0, 0, 0]),
            err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            p.syscall(nr::READ, [fd, scratch, 4, 0, 0, 0]),
            err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            p.syscall(nr::SENDTO, [fd, scratch, 4, 0, 0, 0]),
            err(Errno::EOPNOTSUPP)
        );
        assert_eq!(p.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        // Its type, protocol and the right to make one.
        let made =
            |p: &mut Process, kind, protocol| p.syscall(nr::SOCKET, [KEY, kind, protocol, 0, 0, 0]);
        assert_eq!(made(&mut p, 2, 2), err(Errno::ESOCKTNOSUPPORT));
        assert_eq!(
            made(&mut p, KEY_RAW | 1 << 20, 2),
            err(Errno::ESOCKTNOSUPPORT)
        );
        assert_eq!(made(&mut p, KEY_RAW, 1), err(Errno::EPROTONOSUPPORT));
        assert!(
            matches!(
                made(&mut p, KEY_RAW, 2 | 1 << 32),
                Ok(SyscallResult::Return(_))
            ),
            "the low 32 bits"
        );
        p.set_ids_for_test(1000);
        assert_eq!(
            made(&mut p, KEY_RAW, 2),
            err(Errno::EPERM),
            "not a network administrator"
        );
    }

    #[test]
    fn key_sockets_are_sockets_each_with_its_own_inode() {
        let (mut p, _) = process();
        p.set_ids_for_test(0);
        let unix = fd_arg(socket(&mut p, STREAM)).unwrap();
        let unix = Arc::clone(p.fds.get(unix).unwrap());
        let fds = [key_socket(&mut p, KEY_RAW), key_socket(&mut p, KEY_RAW)];
        assert!(!p.fds.cloexec(fds[0]).unwrap());
        let keys = fds.map(|fd| Arc::clone(p.fds.get(fd).unwrap()));
        let key = &keys[0];
        assert!(!key.is_nonblocking());
        let inode = |file: &Description| {
            let st = file.stat(crate::fs::IdMap::default()).unwrap();
            let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
            (mode, u64::from_le_bytes(st[8..16].try_into().unwrap()))
        };
        let (mode, ino) = inode(key);
        assert_eq!(mode, 0o140_777, "a socket");
        assert_eq!(key.path(), format!("socket:[{ino}]").into_bytes());
        let inodes = [inode(&unix).1, ino, inode(&keys[1]).1];
        assert!(
            inodes[0] != inodes[1] && inodes[1] != inodes[2] && inodes[0] != inodes[2],
            "each its own: {inodes:?}"
        );
    }

    #[test]
    fn socket_arguments() {
        let (mut p, _) = process();
        assert_eq!(
            p.syscall(nr::SOCKET, [99, STREAM, 0, 0, 0, 0]),
            err(Errno::EAFNOSUPPORT)
        );
        assert!(matches!(
            p.syscall(nr::SOCKET, [2, STREAM, 0, 0, 0, 0]),
            Err(crate::syscall::SyscallError::Unsupported(_))
        ));
        assert_eq!(
            p.syscall(nr::SOCKET, [1, 4, 0, 0, 0, 0]),
            err(Errno::ESOCKTNOSUPPORT)
        );
        assert_eq!(
            p.syscall(nr::SOCKET, [1, STREAM, 6, 0, 0, 0]),
            err(Errno::EPROTONOSUPPORT)
        );
        assert_eq!(
            p.syscall(nr::SOCKET, [1, STREAM | 0x10, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let fd = socket(&mut p, DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC);
        assert_eq!(
            p.syscall(nr::FCNTL, [fd, 1, 0, 0, 0, 0]),
            ret(1),
            "close-on-exec"
        );
        assert_eq!(
            p.syscall(nr::FCNTL, [fd, 3, 0, 0, 0, 0]),
            ret(2 | SOCK_NONBLOCK)
        );
        // Socket calls on other descriptors.
        assert_eq!(
            p.syscall(nr::LISTEN, [0, 1, 0, 0, 0, 0]),
            err(Errno::ENOTSOCK)
        );
        assert_eq!(
            p.syscall(nr::LISTEN, [99, 1, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
    }

    #[test]
    fn socketpairs_talk_through_read_write_and_send_recv() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, STREAM, scratch);
        p.mm.write_user(scratch + 64, b"hello").unwrap();
        assert_eq!(p.syscall(nr::WRITE, [a, scratch + 64, 5, 0, 0, 0]), ret(5));
        assert_eq!(recv(&mut p, b, scratch + 128, 3), b"hel");
        assert_eq!(p.syscall(nr::READ, [b, scratch + 128, 16, 0, 0, 0]), ret(2));
        // Nothing left: MSG_DONTWAIT does not wait.
        assert_eq!(
            p.syscall(nr::RECVFROM, [b, scratch, 8, u64::from(MSG_DONTWAIT), 0, 0]),
            err(Errno::EAGAIN)
        );
        // A blocking read waits for the other end.
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::READ, [b, scratch + 128, 16, 0, 0, 0])
        else {
            panic!("an empty socket blocks");
        };
        assert_eq!(send(&mut p, a, scratch + 64, b"!"), ret(1));
        assert_eq!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(1)
        );
        assert_eq!(p.syscall(nr::CLOSE, [a, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::READ, [b, scratch, 16, 0, 0, 0]),
            ret(0),
            "end of file"
        );
        // Writing to a closed peer raises SIGPIPE, unless MSG_NOSIGNAL.
        let nosignal = u64::from(MSG_NOSIGNAL);
        assert_eq!(
            p.syscall(nr::SENDTO, [b, scratch, 1, nosignal, 0, 0]),
            err(Errno::EPIPE)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [b, scratch, 1, 0, 0, 0]),
            Ok(SyscallResult::Killed(Signal::SIGPIPE))
        );
    }

    #[test]
    fn datagrams_keep_boundaries_through_read_and_write() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, DGRAM, scratch);
        // Bigger than one 64 KiB chunk of a plain write: still one message.
        let big = 100 * 1024;
        let buf =
            p.mm.map_anonymous(
                crate::mm::Placement::Hint(0),
                256 * 1024,
                crate::vma::Prot::RW,
                crate::vma::VmaKind::Anonymous,
            )
            .unwrap();
        assert_eq!(p.syscall(nr::WRITE, [a, buf, big, 0, 0, 0]), ret(big));
        assert_eq!(p.syscall(nr::WRITE, [a, buf, 3, 0, 0, 0]), ret(3));
        assert_eq!(p.syscall(nr::READ, [b, buf, 200 * 1024, 0, 0, 0]), ret(big));
        // A short buffer truncates; MSG_TRUNC asks for the real size.
        assert_eq!(p.syscall(nr::WRITE, [a, buf, 10, 0, 0, 0]), ret(10));
        let trunc = u64::from(MSG_TRUNC);
        assert_eq!(p.syscall(nr::RECVFROM, [b, buf, 2, trunc, 0, 0]), ret(3));
        assert_eq!(p.syscall(nr::RECVFROM, [b, buf, 2, trunc, 0, 0]), ret(10));
        // Too big for the send buffer.
        let huge = 212_992u64;
        assert_eq!(
            p.syscall(nr::WRITE, [a, buf, huge, 0, 0, 0]),
            err(Errno::EMSGSIZE)
        );
    }

    #[test]
    fn named_sockets_listen_accept_and_connect() {
        let dir = TempDir::new();
        let (mut p, scratch) = process_in(dir.path());
        let listener = socket(&mut p, STREAM);
        let addr = scratch + 512;
        let len = sockaddr(&mut p, addr, b"/sock\0");
        assert_eq!(
            p.syscall(nr::CONNECT, [listener, addr, len, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(p.syscall(nr::BIND, [listener, addr, len, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::LISTEN, [listener, 8, 0, 0, 0, 0]), ret(0));
        let client = socket(&mut p, STREAM);
        let other = socket(&mut p, STREAM);
        assert_eq!(
            p.syscall(nr::BIND, [other, addr, len, 0, 0, 0]),
            err(Errno::EADDRINUSE)
        );
        assert_eq!(p.syscall(nr::CONNECT, [client, addr, len, 0, 0, 0]), ret(0));
        // accept4 reports the (unnamed) client: only a family.
        p.mm.write_user(scratch, &110u32.to_le_bytes()).unwrap();
        let Ok(SyscallResult::Return(server)) = p.syscall(
            nr::ACCEPT4,
            [listener, scratch + 8, scratch, SOCK_CLOEXEC, 0, 0],
        ) else {
            panic!("accept4");
        };
        assert_eq!(read_u32(&mut p, scratch), 2);
        assert_eq!(p.syscall(nr::FCNTL, [server, 1, 0, 0, 0, 0]), ret(1));
        assert_eq!(send(&mut p, client, scratch + 64, b"ping"), ret(4));
        assert_eq!(recv(&mut p, server, scratch + 128, 16), b"ping");
        // Names as Linux reports them.
        p.mm.write_user(scratch, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::GETPEERNAME, [client, scratch + 8, scratch, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(read_u32(&mut p, scratch), 2 + 6, "family, path and NUL");
        let mut path = [0u8; 6];
        p.mm.read_user(scratch + 10, &mut path).unwrap();
        assert_eq!(&path, b"/sock\0");
        p.mm.write_user(scratch, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::GETPEERNAME, [listener, scratch + 8, scratch, 0, 0, 0]),
            err(Errno::ENOTCONN)
        );
        // A file that is not a socket refuses.
        std::fs::write(dir.path().join("file"), b"").unwrap();
        let len = sockaddr(&mut p, addr, b"/file\0");
        assert_eq!(
            p.syscall(nr::CONNECT, [other, addr, len, 0, 0, 0]),
            err(Errno::ECONNREFUSED)
        );
        assert_eq!(
            p.syscall(nr::BIND, [other, addr, len, 0, 0, 0]),
            err(Errno::EADDRINUSE)
        );
    }

    #[test]
    fn binding_a_path_makes_a_socket_file() {
        const CWD: u64 = (-100i64).cast_unsigned();
        let dir = TempDir::new();
        let (mut p, scratch) = process_in(dir.path());
        let addr = scratch + 512;
        let len = sockaddr(&mut p, addr, b"/sock\0");
        let path = scratch + 1024;
        p.mm.write_user(path, b"/sock\0").unwrap();
        let listener = socket(&mut p, STREAM);
        assert_eq!(p.syscall(nr::BIND, [listener, addr, len, 0, 0, 0]), ret(0));
        // A socket file, its mode from the umask (022), that does not open.
        let st = scratch + 2048;
        assert_eq!(p.syscall(nr::NEWFSTATAT, [CWD, path, st, 0, 0, 0]), ret(0));
        assert_eq!(read_u32(&mut p, st + 16), 0o140_755);
        assert_eq!(
            p.syscall(nr::OPENAT, [CWD, path, 0, 0, 0, 0]),
            err(Errno::ENXIO)
        );
        // A socket binds once: a second path makes no file.
        let other_len = sockaddr(&mut p, scratch + 640, b"/other\0");
        assert_eq!(
            p.syscall(nr::BIND, [listener, scratch + 640, other_len, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert!(!dir.path().join("other").exists());
        assert_eq!(p.syscall(nr::LISTEN, [listener, 8, 0, 0, 0, 0]), ret(0));
        let client = socket(&mut p, STREAM);
        assert_eq!(p.syscall(nr::CONNECT, [client, addr, len, 0, 0, 0]), ret(0));
        // Through a link, too, whose target is a guest path.
        std::os::unix::fs::symlink("/sock", dir.path().join("link")).unwrap();
        let link_len = sockaddr(&mut p, scratch + 640, b"/link\0");
        let via_link = socket(&mut p, STREAM);
        assert_eq!(
            p.syscall(nr::CONNECT, [via_link, scratch + 640, link_len, 0, 0, 0]),
            ret(0)
        );
        // Binding at a link fails, even a dangling one, and makes nothing
        // where it points.
        let lone = socket(&mut p, STREAM);
        std::os::unix::fs::symlink("/escaped", dir.path().join("dangling")).unwrap();
        let dangling_len = sockaddr(&mut p, scratch + 640, b"/dangling\0");
        assert_eq!(
            p.syscall(nr::BIND, [lone, scratch + 640, dangling_len, 0, 0, 0]),
            err(Errno::EADDRINUSE)
        );
        assert!(!dir.path().join("escaped").exists());
        assert!(!Path::new("/escaped").exists());

        // Unlinked, the path is gone (and its namespace slot freed), but the socket goes on.
        let unlinked_node =
            crate::fs::Node::of(&crate::fs::host_stat(&dir.path().join("sock"), false).unwrap());
        assert_eq!(p.syscall(nr::UNLINKAT, [CWD, path, 0, 0, 0, 0]), ret(0));
        assert!(matches!(
            p.kernel().names().lookup(&Name::Node(unlinked_node)),
            Lookup::Missing
        ));
        let late = socket(&mut p, STREAM);
        assert_eq!(
            p.syscall(nr::CONNECT, [late, addr, len, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert!(matches!(
            p.syscall(nr::ACCEPT, [listener, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Return(_))
        ));
        // ...and a new socket can take the path.
        let second = socket(&mut p, STREAM);
        assert_eq!(p.syscall(nr::BIND, [second, addr, len, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::LISTEN, [second, 8, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::CONNECT, [late, addr, len, 0, 0, 0]), ret(0));
        // Closed, it leaves its file, which refuses and stays in use.
        assert_eq!(p.syscall(nr::CLOSE, [second, 0, 0, 0, 0, 0]), ret(0));
        let refused = socket(&mut p, STREAM);
        assert_eq!(
            p.syscall(nr::CONNECT, [refused, addr, len, 0, 0, 0]),
            err(Errno::ECONNREFUSED)
        );
        assert_eq!(
            p.syscall(nr::BIND, [refused, addr, len, 0, 0, 0]),
            err(Errno::EADDRINUSE)
        );
        // Relative to the working directory, as for any path.
        let relative_len = sockaddr(&mut p, scratch + 640, b"rel\0");
        assert_eq!(
            p.syscall(nr::BIND, [refused, scratch + 640, relative_len, 0, 0, 0]),
            ret(0)
        );
        assert!(dir.path().join("rel").exists());
    }

    #[test]
    fn accept_and_connect_wait() {
        let (mut p, scratch) = process();
        let listener = socket(&mut p, SEQPACKET);
        let len = sockaddr(&mut p, scratch, b"\0wait");
        assert_eq!(
            p.syscall(nr::BIND, [listener, scratch, len, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(p.syscall(nr::LISTEN, [listener, 0, 0, 0, 0, 0]), ret(0));
        let Ok(SyscallResult::Block(accepting)) = p.syscall(nr::ACCEPT, [listener, 0, 0, 0, 0, 0])
        else {
            panic!("nobody has connected");
        };
        let first = socket(&mut p, SEQPACKET);
        assert_eq!(
            p.syscall(nr::CONNECT, [first, scratch, len, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(accepting.waiter().ended(), Some(WaitEnd::Woken));
        assert!(matches!(
            p.finish_block(&accepting, WaitEnd::Woken),
            SyscallResult::Return(_)
        ));
        // The backlog of 0 holds one: a third waits for an accept.
        let second = socket(&mut p, SEQPACKET);
        assert_eq!(
            p.syscall(nr::CONNECT, [second, scratch, len, 0, 0, 0]),
            ret(0)
        );
        let third = socket(&mut p, SEQPACKET);
        let Ok(SyscallResult::Block(connecting)) =
            p.syscall(nr::CONNECT, [third, scratch, len, 0, 0, 0])
        else {
            panic!("the queue is full");
        };
        assert!(matches!(
            p.syscall(nr::ACCEPT, [listener, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Return(_))
        ));
        assert_eq!(connecting.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&connecting, WaitEnd::Woken),
            SyscallResult::Return(0)
        );
        // A signal: it runs again after a handler with SA_RESTART...
        assert!(matches!(
            p.syscall(nr::ACCEPT, [listener, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Return(_))
        ));
        let Ok(SyscallResult::Block(accepting)) = p.syscall(nr::ACCEPT, [listener, 0, 0, 0, 0, 0])
        else {
            panic!("nobody is waiting");
        };
        assert_eq!(
            p.finish_block(&accepting, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
        // A timeout bounds the wait.
        let timeval = scratch + 256;
        p.mm.write_user(timeval, &[0u8; 16]).unwrap();
        p.mm.write_user(timeval + 8, &20_000u64.to_le_bytes())
            .unwrap();
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [listener, 1, SO_RCVTIMEO, timeval, 16, 0]),
            ret(0)
        );
        let start = Instant::now();
        assert_eq!(
            run_blocking(&mut p, nr::ACCEPT, [listener, 0, 0, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
        // ...and with a timeout set, it fails with EINTR.
        let Ok(SyscallResult::Block(accepting)) = p.syscall(nr::ACCEPT, [listener, 0, 0, 0, 0, 0])
        else {
            panic!("nobody is waiting");
        };
        assert_eq!(
            p.finish_block(&accepting, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::EINTR.as_syscall_return())
        );
    }

    #[test]
    fn datagrams_to_names_carry_the_sender() {
        let (mut p, scratch) = process();
        let server = socket(&mut p, DGRAM);
        let client = socket(&mut p, DGRAM);
        let server_addr = scratch + 512;
        let len = sockaddr(&mut p, server_addr, b"\0server");
        assert_eq!(
            p.syscall(nr::BIND, [server, server_addr, len, 0, 0, 0]),
            ret(0)
        );
        // Autobind: a bare family picks an abstract name.
        let client_addr = scratch + 640;
        let family_only = sockaddr(&mut p, client_addr, b"");
        assert_eq!(
            p.syscall(nr::BIND, [client, client_addr, family_only, 0, 0, 0]),
            ret(0)
        );
        p.mm.write_user(scratch + 64, b"hi").unwrap();
        assert_eq!(
            p.syscall(nr::SENDTO, [client, scratch + 64, 2, 0, server_addr, len]),
            ret(2)
        );
        assert_eq!(
            p.syscall(nr::SENDTO, [client, scratch + 64, 2, 0, 0, 0]),
            err(Errno::ENOTCONN)
        );
        p.mm.write_user(scratch, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(
                nr::RECVFROM,
                [server, scratch + 128, 16, 0, scratch + 8, scratch]
            ),
            ret(2)
        );
        assert_eq!(
            read_u32(&mut p, scratch),
            2 + 6,
            "an abstract name of 5 hex digits"
        );
        let missing = sockaddr(&mut p, scratch + 256, b"\0nobody");
        assert_eq!(
            p.syscall(
                nr::SENDTO,
                [client, scratch + 64, 2, 0, scratch + 256, missing]
            ),
            err(Errno::ECONNREFUSED)
        );
    }

    /// Writes an `mmsghdr` for the 8 bytes at `scratch + 1024 + 8 * index`
    /// to each of `scratch + 64 * index`.
    fn mmsghdrs(p: &mut Process, scratch: u64, count: u64) {
        for index in 0..count {
            let data = (scratch + 1024 + 8 * index, 8);
            let header = scratch + 64 * index;
            msghdr(p, header, data, (0, 0), (0, 0));
            // `msghdr` puts the vector where the next header goes.
            let vector = scratch + 512 + 16 * index;
            let (base, size) = data;
            p.mm.write_user(vector, &base.to_le_bytes()).unwrap();
            p.mm.write_user(vector + 8, &size.to_le_bytes()).unwrap();
            p.mm.write_user(header + 16, &vector.to_le_bytes()).unwrap();
        }
    }

    /// What `mmsghdrs` were told of the sizes of their messages.
    fn sizes(p: &mut Process, scratch: u64, count: u64) -> Vec<u32> {
        let at = (0..count).map(|index| scratch + 64 * index + 56);
        at.map(|at| read_u32(p, at)).collect()
    }

    #[test]
    fn several_messages_go_and_come_in_a_call() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, SEQPACKET, scratch);
        mmsghdrs(&mut p, scratch, 4);
        p.mm.write_user(scratch + 1024, b"message0message1message2")
            .unwrap();
        // The third has no bytes that can be read.
        p.mm.write_user(scratch + 4000, &9u64.to_le_bytes())
            .unwrap();
        p.mm.write_user(scratch + 4008, &8u64.to_le_bytes())
            .unwrap();
        p.mm.write_user(scratch + 128 + 16, &(scratch + 4000).to_le_bytes())
            .unwrap();
        let send = |p: &mut Process, at, count| p.syscall(nr::SENDMMSG, [a, at, count, 0, 0, 0]);
        assert_eq!(send(&mut p, scratch, 4), ret(2), "as far as it goes");
        assert_eq!(sizes(&mut p, scratch, 3), [8, 8, 0]);
        assert_eq!(send(&mut p, scratch + 128, 2), err(Errno::EFAULT));
        assert_eq!(send(&mut p, 9, 1), err(Errno::EFAULT));
        assert_eq!(send(&mut p, scratch, 0), ret(0));
        assert_eq!(
            p.syscall(nr::SENDMMSG, [99, scratch, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );

        let recv = |p: &mut Process, count, flags, limit| {
            p.mm.write_user(scratch + 1024, &[0; 32]).unwrap();
            p.syscall(nr::RECVMMSG, [b, scratch, count, flags, limit, 0])
        };
        mmsghdrs(&mut p, scratch, 4);
        let dontwait = u64::from(MSG_DONTWAIT);
        assert_eq!(recv(&mut p, 4, dontwait, 0), ret(2));
        assert_eq!(sizes(&mut p, scratch, 2), [8, 8]);
        let mut data = [0; 16];
        p.mm.read_user(scratch + 1024, &mut data).unwrap();
        assert_eq!(&data, b"message0message1");
        assert_eq!(recv(&mut p, 4, dontwait, 0), err(Errno::EAGAIN));
        // It waits for the first only, if asked.
        assert_eq!(send(&mut p, scratch, 2), ret(2));
        assert_eq!(recv(&mut p, 4, 0x1_0000, 0), ret(2));
        // A time limit is looked at after a message, and what is left told.
        assert_eq!(send(&mut p, scratch, 3), ret(3));
        let limit = scratch + 3000;
        p.mm.write_user(limit, &[0; 16]).unwrap();
        assert_eq!(recv(&mut p, 3, 0, limit), ret(1));
        p.mm.write_user(limit, &100u64.to_le_bytes()).unwrap();
        assert_eq!(recv(&mut p, 2, 0, limit), ret(2));
        assert!((98..100).contains(&read_u64(&mut p, limit)));
        p.mm.write_user(limit + 8, &u64::MAX.to_le_bytes()).unwrap();
        assert_eq!(recv(&mut p, 1, dontwait, limit), err(Errno::EINVAL));
    }

    #[test]
    fn a_call_for_several_messages_sleeps_between_them() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, SEQPACKET, scratch);
        mmsghdrs(&mut p, scratch, 3);
        let recv = [b, scratch, 3, 0, 0, 0];
        let mut result = p.syscall(nr::RECVMMSG, recv);
        for index in 0..3u64 {
            let Ok(SyscallResult::Block(block)) = result else {
                panic!("{index}: {result:?}");
            };
            let data = scratch + 2048;
            p.mm.write_user(data, &index.to_le_bytes()).unwrap();
            assert_eq!(p.syscall(nr::SENDTO, [a, data, 8, 0, 0, 0]), ret(8));
            let end = block.waiter().wait(None);
            result = Ok(p.finish_block(&block, end));
        }
        assert_eq!(result, ret(3));
        let got = [0, 1, 2].map(|index| read_u64(&mut p, scratch + 1024 + 8 * index));
        assert_eq!(got, [0, 1, 2]);
        // An end it waited for does not take back what came before.
        assert_eq!(p.syscall(nr::SENDTO, [a, scratch, 8, 0, 0, 0]), ret(8));
        let result = p.syscall(nr::RECVMMSG, recv);
        let Ok(SyscallResult::Block(block)) = result else {
            panic!("{result:?}");
        };
        let end = p.finish_block(&block, WaitEnd::Interrupted);
        assert_eq!(end, SyscallResult::Return(1));
    }

    #[test]
    fn a_message_sent_in_part_is_the_last() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, STREAM, scratch);
        mmsghdrs(&mut p, scratch, 4);
        // The second has 4 MiB, more than there is room for: the same page
        // again and again. The last has nothing.
        let vectors = scratch + 4096;
        let page = [scratch.to_le_bytes(), 4096u64.to_le_bytes()].concat();
        p.mm.write_user(vectors, &page.repeat(1024)).unwrap();
        let vector = [vectors.to_le_bytes(), 1024u64.to_le_bytes()].concat();
        p.mm.write_user(scratch + 64 + 16, &vector).unwrap();
        for index in [2, 3] {
            p.mm.write_user(scratch + 64 * index + 24, &[0; 8]).unwrap();
        }
        let dontwait = u64::from(MSG_DONTWAIT);
        let send =
            |p: &mut Process, at, count| p.syscall(nr::SENDMMSG, [a, at, count, dontwait, 0, 0]);
        assert_eq!(send(&mut p, scratch, 4), ret(2));
        let sizes = sizes(&mut p, scratch, 2);
        assert_eq!(sizes[0], 8);
        assert!((1..4096 * 1024).contains(&sizes[1]), "{sizes:?}");
        // Those with nothing are sent whole.
        assert_eq!(send(&mut p, scratch + 128, 2), ret(2));

        // Receiving, a part is no reason to end.
        let (a, b2) = pair(&mut p, STREAM, scratch + 3000);
        assert_eq!(p.syscall(nr::SENDTO, [a, scratch, 3, 0, 0, 0]), ret(3));
        assert_eq!(p.syscall(nr::CLOSE, [a, 0, 0, 0, 0, 0]), ret(0));
        mmsghdrs(&mut p, scratch, 2);
        let recv = [b2, scratch, 2, dontwait, 0, 0];
        assert_eq!(
            p.syscall(nr::RECVMMSG, recv),
            ret(2),
            "3 bytes, and the end"
        );
        assert_eq!(p.syscall(nr::CLOSE, [b, 0, 0, 0, 0, 0]), ret(0));
    }

    #[test]
    fn a_message_whose_size_cannot_be_told_does_not_count() {
        let (mut p, scratch) = process();
        let (a, _) = pair(&mut p, SEQPACKET, scratch);
        // The second's size is on a page that cannot be written.
        let page = scratch + 4096;
        let headers = page - 56 - 64;
        for index in 0..2 {
            let header = headers + 64 * index;
            let mut raw = [0; 56];
            raw[16..24].copy_from_slice(&scratch.to_le_bytes());
            p.mm.write_user(header, &raw).unwrap();
        }
        assert_eq!(p.syscall(nr::MPROTECT, [page, 4096, 1, 0, 0, 0]), ret(0));
        let mut send = |at, count| p.syscall(nr::SENDMMSG, [a, at, count, 0, 0, 0]);
        assert_eq!(send(headers, 2), ret(1));
        assert_eq!(send(headers + 64, 1), err(Errno::EFAULT));
    }

    #[test]
    fn descriptors_pass_in_control_messages() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, SEQPACKET, scratch);
        let efd = 5;
        assert_eq!(p.syscall(nr::EVENTFD2, [7, 0, 0, 0, 0, 0]), ret(efd));
        // One SCM_RIGHTS message with the eventfd.
        let control = scratch + 1024;
        let mut cmsg = 20u64.to_le_bytes().to_vec();
        cmsg.extend_from_slice(&1i32.to_le_bytes());
        cmsg.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
        cmsg.extend_from_slice(&i32::try_from(efd).unwrap().to_le_bytes());
        p.mm.write_user(control, &cmsg).unwrap();
        p.mm.write_user(scratch + 128, b"fd").unwrap();
        msghdr(
            &mut p,
            scratch + 256,
            (scratch + 128, 2),
            (0, 0),
            (control, 24),
        );
        assert_eq!(
            p.syscall(nr::SENDMSG, [a, scratch + 256, 0, 0, 0, 0]),
            ret(2)
        );
        // Received with room for it and close-on-exec.
        let room = scratch + 2048;
        msghdr(
            &mut p,
            scratch + 512,
            (scratch + 128, 16),
            (0, 0),
            (room, 64),
        );
        let cloexec = u64::from(MSG_CMSG_CLOEXEC);
        assert_eq!(
            p.syscall(nr::RECVMSG, [b, scratch + 512, cloexec, 0, 0, 0]),
            ret(2)
        );
        assert_eq!(read_u64(&mut p, scratch + 512 + 40), 24, "controllen");
        assert_eq!(read_u64(&mut p, room), 20, "cmsg_len");
        let new_fd = u64::from(read_u32(&mut p, room + 16));
        assert_ne!(new_fd, efd);
        assert_eq!(p.syscall(nr::FCNTL, [new_fd, 1, 0, 0, 0, 0]), ret(1));
        // The same eventfd: its count is there.
        assert_eq!(p.syscall(nr::READ, [new_fd, scratch, 8, 0, 0, 0]), ret(8));
        assert_eq!(read_u64(&mut p, scratch), 7);
        // Without room, MSG_CTRUNC and no descriptor.
        assert_eq!(
            p.syscall(nr::SENDMSG, [a, scratch + 256, 0, 0, 0, 0]),
            ret(2)
        );
        msghdr(&mut p, scratch + 512, (scratch + 128, 16), (0, 0), (0, 0));
        assert_eq!(
            p.syscall(nr::RECVMSG, [b, scratch + 512, 0, 0, 0, 0]),
            ret(2)
        );
        assert_eq!(read_u32(&mut p, scratch + 512 + 48), MSG_CTRUNC);
        // Bad control messages.
        p.mm.write_user(control, &8u64.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::SENDMSG, [a, scratch + 256, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        p.mm.write_user(control, &20u64.to_le_bytes()).unwrap();
        p.mm.write_user(control + 16, &99i32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::SENDMSG, [a, scratch + 256, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
    }

    #[test]
    fn sockets_only_queues_hold_close_when_their_descriptor_does() {
        let (mut p, scratch) = process();
        for close_with_dup3 in [false, true] {
            let (a, b) = pair(&mut p, STREAM, scratch);
            // b goes into its own queue, through a.
            let control = scratch + 1024;
            let mut cmsg = 20u64.to_le_bytes().to_vec();
            cmsg.extend_from_slice(&1i32.to_le_bytes());
            cmsg.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
            cmsg.extend_from_slice(&i32::try_from(b).unwrap().to_le_bytes());
            p.mm.write_user(control, &cmsg).unwrap();
            msghdr(
                &mut p,
                scratch + 256,
                (scratch + 128, 1),
                (0, 0),
                (control, 24),
            );
            assert_eq!(
                p.syscall(nr::SENDMSG, [a, scratch + 256, 0, 0, 0, 0]),
                ret(1)
            );
            let dontwait = u64::from(MSG_DONTWAIT);
            assert_eq!(
                p.syscall(nr::RECVFROM, [a, scratch, 8, dontwait, 0, 0]),
                err(Errno::EAGAIN),
                "b is open"
            );
            if close_with_dup3 {
                assert_eq!(p.syscall(nr::DUP3, [0, b, 0, 0, 0, 0]), ret(b));
            } else {
                assert_eq!(p.syscall(nr::CLOSE, [b, 0, 0, 0, 0, 0]), ret(0));
            }
            // Nothing can receive b now, so it closes, and a reads the end.
            assert_eq!(
                p.syscall(nr::RECVFROM, [a, scratch, 8, dontwait, 0, 0]),
                ret(0)
            );
            assert_eq!(p.syscall(nr::CLOSE, [a, 0, 0, 0, 0, 0]), ret(0));
            if close_with_dup3 {
                assert_eq!(p.syscall(nr::CLOSE, [b, 0, 0, 0, 0, 0]), ret(0));
            }
        }
    }

    #[test]
    fn a_stream_takes_no_address() {
        let (mut p, scratch) = process();
        let (connected, _peer) = pair(&mut p, STREAM, scratch);
        let new = socket(&mut p, STREAM);
        let len = sockaddr(&mut p, scratch, b"\0name");
        let mut send = |fd, addr, len| {
            let args = [fd, scratch + 256, 1, 0, addr, len];
            p.syscall(nr::SENDTO, args)
        };
        assert_eq!(send(connected, scratch, len), err(Errno::EISCONN));
        assert_eq!(send(new, scratch, len), err(Errno::EOPNOTSUPP));
        // One of no bytes, or none with a length, is none.
        assert_eq!(send(connected, scratch, 0), ret(1));
        assert_eq!(send(connected, 0, len), ret(1));
        assert_eq!(send(new, scratch, 0), err(Errno::ENOTCONN));
    }

    #[test]
    fn credentials_and_options() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, STREAM, scratch);
        let (value, len) = (scratch + 64, scratch + 128);
        let get = |p: &mut Process, fd: u64, name: u64| {
            p.mm.write_user(len, &64u32.to_le_bytes()).unwrap();
            assert_eq!(
                p.syscall(nr::GETSOCKOPT, [fd, 1, name, value, len, 0]),
                ret(0)
            );
            let n = read_u32(p, len) as usize;
            let mut out = vec![0u8; n];
            p.mm.read_user(value, &mut out).unwrap();
            out
        };
        assert_eq!(get(&mut p, a, SO_TYPE), 1u32.to_le_bytes());
        assert_eq!(get(&mut p, a, SO_DOMAIN), 1u32.to_le_bytes());
        for name in [SO_ERROR, SO_PROTOCOL, SO_ACCEPTCONN, SO_REUSEADDR] {
            assert_eq!(get(&mut p, a, name), 0u32.to_le_bytes(), "{name}");
        }
        assert_eq!(get(&mut p, a, SO_RCVBUF), 212_992u32.to_le_bytes());
        let creds: Vec<u8> = [IDS.pid, IDS.uid, IDS.gid]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        assert_eq!(get(&mut p, a, SO_PEERCRED), creds);
        p.mm.write_user(value, &1000u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [a, 1, SO_SNDBUF, value, 4, 0]),
            ret(0)
        );
        assert_eq!(
            get(&mut p, a, SO_SNDBUF),
            4608u32.to_le_bytes(),
            "doubled, at least the minimum"
        );
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [a, 1, SO_SNDBUF, value, 2, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [a, 1, SO_SNDBUFFORCE, value, 4, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [a, 6, 1, value, 4, 0]),
            err(Errno::EOPNOTSUPP)
        );
        for on in [1u32, 0] {
            p.mm.write_user(value, &on.to_le_bytes()).unwrap();
            let args = [a, 1, SO_REUSEADDR, value, 4, 0];
            assert_eq!(p.syscall(nr::SETSOCKOPT, args), ret(0));
            assert_eq!(get(&mut p, a, SO_REUSEADDR), on.to_le_bytes());
        }
        // Not lingering, for 9 seconds, and not again.
        for (set, read) in [([0u32, 0], [0u32, 0]), ([5, 9], [1, 9]), ([0, 9], [0, 0])] {
            let bytes = |ints: [u32; 2]| ints.map(u32::to_le_bytes).concat();
            p.mm.write_user(value, &bytes(set)).unwrap();
            let args = |len| [a, 1, SO_LINGER, value, len, 0];
            assert_eq!(p.syscall(nr::SETSOCKOPT, args(7)), err(Errno::EINVAL));
            assert_eq!(p.syscall(nr::SETSOCKOPT, args(8)), ret(0));
            assert_eq!(get(&mut p, a, SO_LINGER), bytes(read));
        }
        // SO_PASSCRED: credentials come with what is received.
        p.mm.write_user(value, &1u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [b, 1, SO_PASSCRED, value, 4, 0]),
            ret(0)
        );
        assert_eq!(send(&mut p, a, scratch + 256, b"x"), ret(1));
        let room = scratch + 2048;
        msghdr(
            &mut p,
            scratch + 512,
            (scratch + 300, 8),
            (0, 0),
            (room, 64),
        );
        assert_eq!(
            p.syscall(nr::RECVMSG, [b, scratch + 512, 0, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(read_u64(&mut p, room), 28);
        assert_eq!(read_u32(&mut p, room + 12), SCM_CREDENTIALS.cast_unsigned());
        assert_eq!(read_u32(&mut p, room + 16), IDS.pid);
        // shutdown
        assert_eq!(
            p.syscall(nr::SHUTDOWN, [a, 3, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(p.syscall(nr::SHUTDOWN, [a, 1, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::READ, [b, scratch, 8, 0, 0, 0]), ret(0));
    }

    #[test]
    fn credentials_come_before_descriptors() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, SEQPACKET, scratch);
        p.mm.write_user(scratch + 64, &1u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::SETSOCKOPT, [b, 1, SO_PASSCRED, scratch + 64, 4, 0]),
            ret(0)
        );
        let control = scratch + 1024;
        let mut cmsg = 20u64.to_le_bytes().to_vec();
        cmsg.extend_from_slice(&1i32.to_le_bytes());
        cmsg.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
        cmsg.extend_from_slice(&0i32.to_le_bytes());
        p.mm.write_user(control, &cmsg).unwrap();
        msghdr(
            &mut p,
            scratch + 256,
            (scratch + 128, 1),
            (0, 0),
            (control, 24),
        );
        assert_eq!(
            p.syscall(nr::SENDMSG, [a, scratch + 256, 0, 0, 0, 0]),
            ret(1)
        );
        let room = scratch + 2048;
        msghdr(
            &mut p,
            scratch + 512,
            (scratch + 128, 8),
            (0, 0),
            (room, 64),
        );
        assert_eq!(
            p.syscall(nr::RECVMSG, [b, scratch + 512, 0, 0, 0, 0]),
            ret(1)
        );
        // 28 bytes of credentials padded to 32, then 20 of rights padded to 24.
        assert_eq!(read_u64(&mut p, scratch + 512 + 40), 56, "controllen");
        assert_eq!(read_u64(&mut p, room), 28);
        assert_eq!(read_u64(&mut p, room + 32), 20);
        assert_eq!(read_u32(&mut p, room + 44), SCM_RIGHTS.cast_unsigned());
        assert_eq!(read_u32(&mut p, scratch + 512 + 48), 0, "nothing truncated");
    }

    #[test]
    fn blocking_stream_sends_finish_in_pieces() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, STREAM, scratch);
        let len = 512 * 1024;
        let buf =
            p.mm.map_anonymous(
                crate::mm::Placement::Hint(0),
                len,
                crate::vma::Prot::RW,
                crate::vma::VmaKind::Anonymous,
            )
            .unwrap();
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        p.mm.write_user(buf, &data).unwrap();
        let mut block = match p.syscall(nr::WRITE, [a, buf, len, 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("more than a buffer blocks: {other:?}"),
        };
        let mut got = Vec::new();
        let out = scratch + 4096;
        loop {
            got.extend(recv(&mut p, b, out, 64 * 1024));
            match p.finish_block(&block, WaitEnd::Woken) {
                SyscallResult::Block(next) => block = next,
                result => {
                    assert_eq!(result, SyscallResult::Return(len));
                    break;
                }
            }
        }
        while got.len() < data.len() {
            got.extend(recv(&mut p, b, out, 64 * 1024));
        }
        assert_eq!(got, data);
        // Interrupted part way, it returns what it sent.
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::WRITE, [a, buf, len, 0, 0, 0]) else {
            panic!("blocks again");
        };
        let SyscallResult::Return(sent) = p.finish_block(&block, WaitEnd::Interrupted) else {
            panic!("an interrupted send returns");
        };
        assert!(sent > 0 && sent < len, "{sent}");
    }

    #[test]
    fn waitall_waits_for_every_byte() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, STREAM, scratch);
        assert_eq!(send(&mut p, a, scratch + 64, b"ab"), ret(2));
        let waitall = u64::from(MSG_WAITALL);
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::RECVFROM, [b, scratch + 128, 4, waitall, 0, 0])
        else {
            panic!("2 of 4 bytes");
        };
        assert_eq!(send(&mut p, a, scratch + 64, b"cdef"), ret(4));
        assert_eq!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(4)
        );
        let mut got = [0u8; 4];
        p.mm.read_user(scratch + 128, &mut got).unwrap();
        assert_eq!(&got, b"abcd");
        // Interrupted, it returns what it has.
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::RECVFROM, [b, scratch + 128, 8, waitall, 0, 0])
        else {
            panic!("2 of 8 bytes");
        };
        assert_eq!(
            p.finish_block(&block, WaitEnd::Interrupted),
            SyscallResult::Return(2)
        );
    }

    #[test]
    fn services_receive_datagrams_at_their_path() {
        #[derive(Debug, Default)]
        struct Collect(Mutex<Vec<Vec<u8>>>);
        impl DatagramService for Collect {
            fn receive(&self, data: &[u8], _sender: Ucred) {
                self.0.lock().unwrap().push(data.to_vec());
            }
        }
        let (mut p, scratch) = process();
        let service = Arc::new(Collect::default());
        p.kernel()
            .serve_datagrams(b"/dev/socket/logdw", service.clone());
        let fd = socket(&mut p, DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK);
        let len = sockaddr(&mut p, scratch, b"/dev/socket/logdw\0");
        assert_eq!(p.syscall(nr::CONNECT, [fd, scratch, len, 0, 0, 0]), ret(0));
        // liblog writes a record as several buffers: one datagram.
        p.mm.write_user(scratch + 128, b"headerbody").unwrap();
        let iov = scratch + 256;
        let mut raw = Vec::new();
        for (base, len) in [(scratch + 128, 6u64), (scratch + 134, 4)] {
            raw.extend_from_slice(&base.to_le_bytes());
            raw.extend_from_slice(&len.to_le_bytes());
        }
        p.mm.write_user(iov, &raw).unwrap();
        assert_eq!(p.syscall(nr::WRITEV, [fd, iov, 2, 0, 0, 0]), ret(10));
        assert_eq!(*service.0.lock().unwrap(), [b"headerbody".to_vec()]);
        // Streams cannot connect to it.
        let stream = socket(&mut p, STREAM);
        assert_eq!(
            p.syscall(nr::CONNECT, [stream, scratch, len, 0, 0, 0]),
            err(Errno::EPROTOTYPE)
        );
    }

    #[test]
    fn stream_services_answer_what_clients_write() {
        /// Echoes what each connection is sent, after its client's PID and
        /// how many writes it has had.
        #[derive(Debug, Default)]
        struct Echo;
        #[derive(Debug)]
        struct Connection(u32, u8);
        impl StreamService for Echo {
            fn connect(&self, client: Ucred, _answers: Answers) -> Box<dyn StreamConnection> {
                Box::new(Connection(client.pid, 0))
            }
        }
        impl StreamConnection for Connection {
            fn receive(&mut self, data: &[u8]) -> Vec<u8> {
                self.1 += 1;
                if data == b"quiet" {
                    return Vec::new();
                }
                [&self.0.to_le_bytes()[..], &[self.1], data].concat()
            }
        }
        let (mut p, scratch) = process();
        p.kernel()
            .serve_streams(b"/dev/socket/property_service", Arc::new(Echo));
        let len = sockaddr(&mut p, scratch, b"/dev/socket/property_service\0");
        let fd = socket(&mut p, STREAM | SOCK_NONBLOCK);
        assert_eq!(p.syscall(nr::CONNECT, [fd, scratch, len, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::CONNECT, [fd, scratch, len, 0, 0, 0]),
            err(Errno::EISCONN)
        );
        // Nothing to read until it writes; a write with no answer leaves
        // nothing either.
        let buf = scratch + 512;
        assert_eq!(
            p.syscall(nr::READ, [fd, buf, 64, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        p.mm.write_user(scratch + 128, b"quiet").unwrap();
        assert_eq!(
            p.syscall(nr::WRITE, [fd, scratch + 128, 5, 0, 0, 0]),
            ret(5)
        );
        assert_eq!(
            p.syscall(nr::READ, [fd, buf, 64, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        p.mm.write_user(scratch + 128, b"hello").unwrap();
        assert_eq!(
            p.syscall(nr::WRITE, [fd, scratch + 128, 5, 0, 0, 0]),
            ret(5)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [fd, scratch + 128, 2, 0, 0, 0]),
            ret(2)
        );
        // The answers queue up as a stream.
        assert_eq!(p.syscall(nr::READ, [fd, buf, 64, 0, 0, 0]), ret(17));
        let mut got = [0u8; 17];
        p.mm.read_user(buf, &mut got).unwrap();
        let pid = IDS.pid.to_le_bytes();
        assert_eq!(
            got,
            [&pid[..], &[2], b"hello", &pid[..], &[3], b"he"].concat()[..]
        );
        // Datagram sockets cannot reach it.
        let dgram = socket(&mut p, DGRAM);
        assert_eq!(
            p.syscall(nr::CONNECT, [dgram, scratch, len, 0, 0, 0]),
            err(Errno::EPROTOTYPE)
        );
        p.mm.write_user(scratch + 128, b"x").unwrap();
        assert_eq!(
            p.syscall(nr::SENDTO, [dgram, scratch + 128, 1, 0, scratch, len]),
            err(Errno::EPROTOTYPE)
        );
        // Nor sequenced-packet ones.
        let seq = socket(&mut p, SEQPACKET);
        assert_eq!(
            p.syscall(nr::CONNECT, [seq, scratch, len, 0, 0, 0]),
            err(Errno::EPROTOTYPE)
        );
        // Each connection is its own.
        let other = socket(&mut p, STREAM | SOCK_NONBLOCK);
        assert_eq!(
            p.syscall(nr::CONNECT, [other, scratch, len, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [other, scratch + 128, 1, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(p.syscall(nr::READ, [other, buf, 64, 0, 0, 0]), ret(6));
        p.mm.read_user(buf, &mut got[..6]).unwrap();
        assert_eq!(got[..6], [&pid[..], &[1], b"x"].concat()[..]);
    }

    #[test]
    fn sends_take_each_flag_that_changes_nothing_here() {
        let (mut p, scratch) = process();
        let (a, b) = pair(&mut p, DGRAM, scratch);
        p.mm.write_user(scratch + 64, b"x").unwrap();
        for flag in [MSG_DONTWAIT, MSG_EOR, MSG_CONFIRM, MSG_NOSIGNAL, MSG_MORE] {
            let sent = p.syscall(nr::SENDTO, [a, scratch + 64, 1, flag.into(), 0, 0]);
            assert_eq!(sent, ret(1), "{flag:#x}");
            assert_eq!(recv(&mut p, b, scratch + 128, 8), b"x");
        }
    }

    #[test]
    fn receives_take_the_flags_androids_local_sockets_give() {
        const FLAGS: u32 = MSG_CMSG_CLOEXEC | MSG_NOSIGNAL | MSG_TRUNC | MSG_CTRUNC;
        // A stream gives what fits and keeps the rest; a datagram's length
        // is all of it, for MSG_TRUNC, and the rest is lost.
        for (kind, result, returned) in [
            (STREAM, 4, MSG_CMSG_CLOEXEC),
            (DGRAM, 6, MSG_CMSG_CLOEXEC | MSG_TRUNC),
        ] {
            let (mut p, scratch) = process();
            let (a, b) = pair(&mut p, kind, scratch);
            p.mm.write_user(scratch + 64, b"zygote").unwrap();
            assert_eq!(p.syscall(nr::SENDTO, [a, scratch + 64, 6, 0, 0, 0]), ret(6));
            msghdr(&mut p, scratch + 128, (scratch + 256, 4), (0, 0), (0, 0));
            assert_eq!(
                p.syscall(nr::RECVMSG, [b, scratch + 128, u64::from(FLAGS), 0, 0, 0]),
                ret(result),
                "{kind}"
            );
            let mut got = [0; 4];
            p.mm.read_user(scratch + 256, &mut got).unwrap();
            assert_eq!(&got, b"zygo");
            // The flags that came back: none of those that do nothing.
            p.mm.read_user(scratch + 128 + 48, &mut got).unwrap();
            assert_eq!(u32::from_le_bytes(got), returned, "{kind}");
            let left = p.syscall(
                nr::RECVFROM,
                [
                    b,
                    scratch + 256,
                    4,
                    u64::from(MSG_DONTWAIT | MSG_NOSIGNAL),
                    0,
                    0,
                ],
            );
            assert_eq!(
                left,
                if kind == 1 {
                    ret(2)
                } else {
                    err(Errno::EAGAIN)
                }
            );
        }
    }

    #[test]
    fn accept_and_recvmsg_close_installed_fds_on_copyout_failure() {
        let (mut p, scratch) = process();
        // accept4 with an unwritable addr pointer must not leak the accepted fd.
        let listener = socket(&mut p, STREAM | SOCK_NONBLOCK);
        let addr_len = sockaddr(&mut p, scratch, b"\0leak-test");
        assert_eq!(
            p.syscall(nr::BIND, [listener, scratch, addr_len, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(p.syscall(nr::LISTEN, [listener, 4, 0, 0, 0, 0]), ret(0));
        let client = socket(&mut p, STREAM);
        assert_eq!(
            p.syscall(nr::CONNECT, [client, scratch, addr_len, 0, 0, 0]),
            ret(0)
        );
        let len_at = scratch + 128;
        p.mm.write_user(len_at, &16u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::ACCEPT4, [listener, 0x10, len_at, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // The next descriptor slot must still be free (no leaked fd).
        let probe = socket(&mut p, STREAM);
        assert_eq!(probe, client + 1);
        assert_eq!(p.syscall(nr::CLOSE, [probe, 0, 0, 0, 0, 0]), ret(0));

        // Helper to send 1 byte with SCM_RIGHTS carrying `client`.
        let (a, b) = pair(&mut p, DGRAM, scratch + 256);
        let payload = scratch + 512;
        p.mm.write_user(payload, b"x").unwrap();
        let iov = scratch + 528;
        p.mm.write_user(iov, &payload.to_le_bytes()).unwrap();
        p.mm.write_user(iov + 8, &1u64.to_le_bytes()).unwrap();
        let cmsg = scratch + 560;
        let mut cbuf = Vec::new();
        cbuf.extend_from_slice(&(CMSGHDR_SIZE as u64 + 4).to_le_bytes());
        cbuf.extend_from_slice(&1i32.to_le_bytes());
        cbuf.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
        cbuf.extend_from_slice(&i32::try_from(client).unwrap().to_le_bytes());
        cbuf.resize(cmsg_align(cbuf.len()), 0);
        p.mm.write_user(cmsg, &cbuf).unwrap();
        let send_msg = |p: &mut Process, control: u64, controllen: u64| {
            let hdr = scratch + 640;
            let mut raw = [0u8; MSGHDR_SIZE];
            raw[16..24].copy_from_slice(&iov.to_le_bytes());
            raw[24..32].copy_from_slice(&1u64.to_le_bytes());
            raw[32..40].copy_from_slice(&control.to_le_bytes());
            raw[40..48].copy_from_slice(&controllen.to_le_bytes());
            p.mm.write_user(hdr, &raw).unwrap();
            p.syscall(nr::SENDMSG, [a, hdr, 0, 0, 0, 0])
        };

        // sendmsg accepts controllen == OPTMEM_MAX and rejects OPTMEM_MAX + 1.
        assert_eq!(send_msg(&mut p, 0, OPTMEM_MAX), ret(1));
        assert_eq!(p.syscall(nr::RECVFROM, [b, payload, 1, 0, 0, 0]), ret(1));
        assert_eq!(send_msg(&mut p, cmsg, OPTMEM_MAX + 1), err(Errno::ENOBUFS));

        // Passing two fds with a non-CLOEXEC recv flag (MSG_DONTWAIT) verifies
        // cmsg_len scales by 4 * count and cloexec is not set spuriously.
        let cmsg2 = scratch + 800;
        let mut cbuf2 = Vec::new();
        cbuf2.extend_from_slice(&(CMSGHDR_SIZE as u64 + 8).to_le_bytes());
        cbuf2.extend_from_slice(&1i32.to_le_bytes());
        cbuf2.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
        cbuf2.extend_from_slice(&i32::try_from(client).unwrap().to_le_bytes());
        cbuf2.extend_from_slice(&i32::try_from(listener).unwrap().to_le_bytes());
        cbuf2.resize(cmsg_align(cbuf2.len()), 0);
        p.mm.write_user(cmsg2, &cbuf2).unwrap();
        assert_eq!(send_msg(&mut p, cmsg2, cbuf2.len() as u64), ret(1));
        let recv_hdr = scratch + 720;
        let write_recv_hdr = |p: &mut Process, control: u64, controllen: u64| {
            let mut raw = [0u8; MSGHDR_SIZE];
            raw[16..24].copy_from_slice(&iov.to_le_bytes());
            raw[24..32].copy_from_slice(&1u64.to_le_bytes());
            raw[32..40].copy_from_slice(&control.to_le_bytes());
            raw[40..48].copy_from_slice(&controllen.to_le_bytes());
            p.mm.write_user(recv_hdr, &raw).unwrap();
        };
        let recv_cmsg = scratch + 880;
        write_recv_hdr(&mut p, recv_cmsg, 64);
        assert_eq!(
            p.syscall(nr::RECVMSG, [b, recv_hdr, u64::from(MSG_DONTWAIT), 0, 0, 0]),
            ret(1)
        );
        let mut rlen = [0u8; 8];
        p.mm.read_user(recv_cmsg, &mut rlen).unwrap();
        assert_eq!(u64::from_le_bytes(rlen), CMSGHDR_SIZE as u64 + 8);
        let mut rfds = [0u8; 8];
        p.mm.read_user(recv_cmsg + CMSGHDR_SIZE as u64, &mut rfds)
            .unwrap();
        let fd0 = u64::from(u32::from_le_bytes(rfds[..4].try_into().unwrap()));
        let fd1 = u64::from(u32::from_le_bytes(rfds[4..].try_into().unwrap()));
        assert_eq!(p.syscall(nr::FCNTL, [fd0, 1, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::CLOSE, [fd0, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::CLOSE, [fd1, 0, 0, 0, 0, 0]), ret(0));

        // recvmsg with an unwritable control buffer must fail EFAULT and close
        // the installed SCM_RIGHTS fd.
        assert_eq!(send_msg(&mut p, cmsg, cbuf.len() as u64), ret(1));
        write_recv_hdr(&mut p, 0x10, 64);
        assert_eq!(
            p.syscall(nr::RECVMSG, [b, recv_hdr, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        let probe = socket(&mut p, STREAM);
        assert_eq!(probe, b + 1, "no fd leaked on recvmsg EFAULT");
        assert_eq!(p.syscall(nr::CLOSE, [probe, 0, 0, 0, 0, 0]), ret(0));

        // recvmsg with msg_control == NULL and non-zero (even > OPTMEM_MAX)
        // controllen succeeds, sets MSG_CTRUNC, and installs no fds.
        assert_eq!(send_msg(&mut p, cmsg, cbuf.len() as u64), ret(1));
        write_recv_hdr(&mut p, 0, OPTMEM_MAX + 64);
        assert_eq!(p.syscall(nr::RECVMSG, [b, recv_hdr, 0, 0, 0, 0]), ret(1));
        let mut out_len = [0u8; 8];
        let mut out_flags = [0u8; 4];
        p.mm.read_user(recv_hdr + 40, &mut out_len).unwrap();
        p.mm.read_user(recv_hdr + 48, &mut out_flags).unwrap();
        assert_eq!(u64::from_le_bytes(out_len), 0);
        assert_eq!(u32::from_le_bytes(out_flags) & MSG_CTRUNC, MSG_CTRUNC);
        let probe = socket(&mut p, STREAM);
        assert_eq!(probe, b + 1, "no fd installed when msg_control is NULL");
    }

    #[test]
    fn blocking_dgram_send_stays_parked_until_message_fits() {
        use crate::layout::PAGE_SIZE;
        let (mut p, scratch) = process();
        // Connected SOCK_SEQPACKET pair: shrink receive buffer, queue 10 bytes,
        // then send a message exceeding remaining room.
        let (a, b) = pair(&mut p, SEQPACKET, scratch);
        let peer_sock = p
            .fds
            .get(usize::try_from(b).unwrap())
            .unwrap()
            .as_socket()
            .unwrap();
        peer_sock.set_buffer(false, 1);
        let limit = peer_sock.buffers().1;
        let big = limit - 9;
        let big_buf =
            p.mm.map_anonymous(
                crate::mm::Placement::Hint(0),
                (big as u64).next_multiple_of(PAGE_SIZE),
                crate::vma::Prot::RW,
                crate::vma::VmaKind::Anonymous,
            )
            .unwrap();
        assert_eq!(send(&mut p, a, scratch, &[1; 10]), ret(10));
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::SENDTO, [a, big_buf, big as u64, 0, 0, 0])
        else {
            panic!("should block");
        };
        assert_eq!(block.waiter().ended(), None, "must not busy-spin");
        assert_eq!(
            p.syscall(nr::RECVFROM, [b, scratch + 64, 10, 0, 0, 0]),
            ret(10)
        );
        let end = block.waiter().ended().expect("woken after drain");
        assert_eq!(
            p.finish_block(&block, end),
            SyscallResult::Return(big as u64)
        );

        // Unconnected SOCK_DGRAM sendto to a bound peer also stays parked.
        let receiver = socket(&mut p, DGRAM);
        p.fds
            .get(usize::try_from(receiver).unwrap())
            .unwrap()
            .as_socket()
            .unwrap()
            .set_buffer(false, 1);
        let sender = socket(&mut p, DGRAM);
        let addr_len = sockaddr(&mut p, scratch + 128, b"\0dgram-room");
        assert_eq!(
            p.syscall(nr::BIND, [receiver, scratch + 128, addr_len, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(
                nr::SENDTO,
                [sender, scratch, 10, 0, scratch + 128, addr_len]
            ),
            ret(10)
        );
        let Ok(SyscallResult::Block(block)) = p.syscall(
            nr::SENDTO,
            [sender, big_buf, big as u64, 0, scratch + 128, addr_len],
        ) else {
            panic!("unconnected sendto should block");
        };
        assert_eq!(block.waiter().ended(), None, "unconnected must not spin");
        assert_eq!(
            p.syscall(nr::RECVFROM, [receiver, scratch + 64, 10, 0, 0, 0]),
            ret(10)
        );
        let end = block.waiter().ended().expect("woken after peer drain");
        assert_eq!(
            p.finish_block(&block, end),
            SyscallResult::Return(big as u64)
        );
    }

    #[test]
    fn send_and_recv_check_fd_before_flags() {
        let (mut p, scratch) = process();
        let bad_fd = (-460i64).cast_unsigned();
        let bad_flags = 0xffff_ff00u64;
        assert_eq!(
            p.syscall(nr::SENDTO, [bad_fd, scratch, 4, bad_flags, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::SENDMSG, [bad_fd, scratch, bad_flags, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::RECVFROM, [bad_fd, scratch, 4, bad_flags, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::RECVMSG, [bad_fd, scratch, bad_flags, 0, 0, 0]),
            err(Errno::EBADF)
        );
        // Non-socket fd (stdout = 1) returns ENOTSOCK before checking flags.
        assert_eq!(
            p.syscall(nr::SENDTO, [1, scratch, 4, bad_flags, 0, 0]),
            err(Errno::ENOTSOCK)
        );
    }
}
