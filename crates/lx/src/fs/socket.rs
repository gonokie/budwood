//! Unix domain sockets (`unix(7)`), implemented in the runtime: stream,
//! datagram and sequenced-packet sockets, bound to paths or abstract names,
//! connected in pairs or through a listening socket, carrying descriptors
//! (`SCM_RIGHTS`) and credentials.
//!
//! Each socket has a receive queue of messages; sending appends to the
//! peer's. A stream reads across message boundaries; the others read one
//! message at a time. Like the other runtime objects, operations never
//! block: they report `EAGAIN`, and the system call layer waits on the
//! socket's [`WaitQueue`] and tries again.
//!
//! Names live in a [`Namespace`], which can also hold the runtime's own
//! datagram services (such as Android's `logd`; see [`DatagramService`]).
//! Binding a path makes a socket file there, which names the socket by its
//! inode, as on Linux.
//!
//! Descriptors in queued messages can make cycles no descriptor reaches: a
//! socket sent to itself, or two sent to each other, and never received.
//! [`Namespace::collect`] finds and closes them as Linux's `unix_gc` does,
//! when a socket's descriptor closes.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use super::description::Description;
use super::socket_file::Node;
use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// `AF_UNIX`.
pub const AF_UNIX: u16 = 1;
/// Linux's default socket buffer size (`net.core.wmem_default`), also the
/// most `SO_SNDBUF` and `SO_RCVBUF` may ask for (`wmem_max`, `rmem_max`).
const DEFAULT_BUFFER: usize = 212_992;
/// The smallest send buffer (`SOCK_MIN_SNDBUF`).
const MIN_SEND_BUFFER: usize = 4608;
/// The smallest receive buffer (`SOCK_MIN_RCVBUF`).
const MIN_RECEIVE_BUFFER: usize = 2304;
/// How many datagrams wait for a reader that is not connected back to the
/// sender (`net.unix.max_dgram_qlen`).
const MAX_DATAGRAM_QUEUE: usize = 10;
/// The events of room to write.
const WRITABLE: u32 = events::OUT | events::WRNORM;
/// The longest a listen queue gets (`net.core.somaxconn`).
const SOMAXCONN: usize = 4096;
/// The most descriptors one message carries (`SCM_MAX_FD`).
pub const SCM_MAX_FD: usize = 253;

/// A socket's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketType {
    /// `SOCK_STREAM`: a byte stream.
    Stream,
    /// `SOCK_DGRAM`: unconnected messages.
    Datagram,
    /// `SOCK_SEQPACKET`: messages over a connection.
    SeqPacket,
}

impl SocketType {
    /// The type for a Linux `SOCK_*` value. `SOCK_RAW` is a datagram
    /// socket in the Unix domain.
    pub fn from_linux(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Stream),
            2 | 3 => Some(Self::Datagram),
            5 => Some(Self::SeqPacket),
            _ => None,
        }
    }

    /// The Linux `SOCK_*` value.
    pub fn linux(self) -> u32 {
        match self {
            Self::Stream => 1,
            Self::Datagram => 2,
            Self::SeqPacket => 5,
        }
    }

    fn connection_oriented(self) -> bool {
        self != Self::Datagram
    }
}

/// Who a socket belongs to, as `SO_PEERCRED` and `SCM_CREDENTIALS` report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ucred {
    /// The process ID.
    pub pid: u32,
    /// The user ID.
    pub uid: u32,
    /// The group ID.
    pub gid: u32,
}

/// A name in the [`Namespace`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Name {
    /// A socket file a socket was bound to (see [`super::create_socket_file`]).
    Node(Node),
    /// A path the runtime serves, canonical in the guest: it has no file.
    Path(Vec<u8>),
    /// An abstract name: `sun_path` after its leading NUL.
    Abstract(Vec<u8>),
}

/// A socket's address: its name and the `sun_path` bytes it was bound with,
/// which `getsockname` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// The name.
    pub name: Name,
    /// `sun_path` as bound: a path as given with its NUL, or a NUL and the
    /// abstract name.
    pub sun_path: Vec<u8>,
}

impl Address {
    /// The address as a `struct sockaddr_un`, as long as Linux reports it.
    pub fn sockaddr(&self) -> Vec<u8> {
        let mut raw = AF_UNIX.to_le_bytes().to_vec();
        raw.extend_from_slice(&self.sun_path);
        raw
    }
}

/// What a socket with data to read is.
const READABLE: u32 = events::IN | events::RDNORM;

/// A datagram endpoint the runtime implements, reached by connecting to or
/// sending to its name.
pub trait DatagramService: Send + Sync + fmt::Debug {
    /// Takes a datagram from a socket whose owner is `sender`.
    fn receive(&self, data: &[u8], sender: Ucred);
}

/// A connected endpoint the runtime implements, reached by connecting a
/// socket of its kind to its name. It answers what a client writes at once,
/// within the write.
pub trait StreamService: Send + Sync + fmt::Debug {
    /// What sockets connect to it: streams, or sequenced packets, which
    /// give it each message whole and take each answer as one.
    fn kind(&self) -> SocketType {
        SocketType::Stream
    }

    /// A new connection from a socket whose owner is `client`. What takes
    /// time to answer goes to `answers`, from any thread.
    fn connect(&self, client: Ucred, answers: Answers) -> Box<dyn StreamConnection>;
}

/// Where a [`StreamService`] sends one client what it did not answer at
/// once. By default, to nobody.
#[derive(Debug, Clone, Default)]
pub struct Answers(Weak<UnixSocket>);

impl Answers {
    /// Has the client read `data` next, unless it has gone.
    pub fn send(&self, data: Vec<u8>) {
        if let Some(client) = self.0.upgrade() {
            client.lock().take_answer(data);
        }
    }
}

/// One client's connection to a [`StreamService`].
pub trait StreamConnection: Send + fmt::Debug {
    /// Takes bytes the client wrote, and returns the bytes it reads back.
    fn receive(&mut self, data: &[u8]) -> Vec<u8>;
}

/// What a name leads to.
#[derive(Debug, Clone)]
pub enum Peer {
    /// A socket.
    Socket(Arc<UnixSocket>),
    /// One of the runtime's datagram services.
    Service(Arc<dyn DatagramService>),
    /// One of the runtime's stream services.
    Stream(Arc<dyn StreamService>),
}

#[derive(Debug, Clone)]
enum Endpoint {
    Socket(Weak<UnixSocket>),
    Service(Arc<dyn DatagramService>),
    Stream(Arc<dyn StreamService>),
}

/// The result of looking up a name.
#[derive(Debug)]
pub enum Lookup {
    /// A live socket or a service.
    Found(Peer),
    /// A socket that has been closed.
    Closed,
    /// Nothing.
    Missing,
}

/// The names sockets are bound to, and the sockets sent in messages.
#[derive(Debug, Default)]
pub struct Namespace {
    names: HashMap<Name, Endpoint>,
    /// Sockets that may be in queued messages, for [`Namespace::collect`].
    in_flight: Vec<Weak<Description>>,
}

impl Namespace {
    /// Makes `service` reachable at `name`.
    pub fn serve(&mut self, name: Name, service: Arc<dyn DatagramService>) {
        self.names.insert(name, Endpoint::Service(service));
    }

    /// Makes the stream service `service` reachable at `name`.
    pub fn serve_stream(&mut self, name: Name, service: Arc<dyn StreamService>) {
        self.names.insert(name, Endpoint::Stream(service));
    }

    /// Removes `name` from the namespace (for example, when its socket file is
    /// unlinked, so a later file reusing the inode can bind).
    pub fn unbind(&mut self, name: &Name) {
        self.names.remove(name);
    }

    /// What `name` leads to.
    pub fn lookup(&self, name: &Name) -> Lookup {
        match self.names.get(name) {
            None => Lookup::Missing,
            Some(Endpoint::Service(service)) => Lookup::Found(Peer::Service(Arc::clone(service))),
            Some(Endpoint::Stream(service)) => Lookup::Found(Peer::Stream(Arc::clone(service))),
            Some(Endpoint::Socket(socket)) => match socket.upgrade() {
                Some(socket) if !socket.lock().closed => Lookup::Found(Peer::Socket(socket)),
                _ => Lookup::Closed,
            },
        }
    }

    fn claim(&mut self, name: &Name, socket: &Arc<UnixSocket>) -> Result<(), Errno> {
        if let Lookup::Found(_) = self.lookup(name) {
            return Err(Errno::EADDRINUSE);
        }
        self.names
            .insert(name.clone(), Endpoint::Socket(Arc::downgrade(socket)));
        Ok(())
    }

    /// Records that `file`, if it is a socket, is being sent in a message.
    pub fn note_in_flight(&mut self, file: &Arc<Description>) {
        if file.as_socket().is_some() {
            self.in_flight.push(Arc::downgrade(file));
        }
    }

    /// Closes the sockets that only queued messages refer to, in queues of
    /// sockets that only queued messages refer to, and so on: nothing can
    /// receive them. This is Linux's `unix_gc`.
    ///
    /// A socket sent in a message whose only references are messages is a
    /// candidate. One a message in a queue outside the candidates refers
    /// to is alive, and so is everything in the queues of a live one. The
    /// rest are garbage, and closing them empties their queues, which
    /// breaks the cycles.
    pub fn collect(&mut self) {
        // The sockets still in flight, once each; `files` holds one
        // reference to each.
        let mut files: Vec<Arc<Description>> = Vec::new();
        for file in self.in_flight.drain(..).filter_map(|weak| weak.upgrade()) {
            if socket_of(&file).in_flight.load(Ordering::Relaxed) > 0
                && !files.iter().any(|f| Arc::ptr_eq(f, &file))
            {
                files.push(file);
            }
        }
        self.in_flight = files.iter().map(Arc::downgrade).collect();
        let in_flight = |file: &Arc<Description>| socket_of(file).in_flight.load(Ordering::Relaxed);
        let candidates: HashMap<*const Description, usize> = files
            .iter()
            .enumerate()
            .filter(|(_, file)| Arc::strong_count(file) - 1 == in_flight(file))
            .map(|(i, file)| (Arc::as_ptr(file), i))
            .collect();
        if candidates.is_empty() {
            return;
        }
        // The candidates each candidate's queues refer to.
        let children: HashMap<usize, Vec<usize>> = candidates
            .values()
            .map(|&i| {
                let kids = socket_of(&files[i])
                    .queued_files()
                    .into_iter()
                    .filter_map(|file| candidates.get(&file).copied())
                    .collect();
                (i, kids)
            })
            .collect();
        let mut from_candidates = vec![0; files.len()];
        for &kid in children.values().flatten() {
            from_candidates[kid] += 1;
        }
        let mut alive: Vec<bool> = vec![false; files.len()];
        let mut reached: Vec<usize> = candidates
            .values()
            .copied()
            .filter(|&i| in_flight(&files[i]) > from_candidates[i])
            .collect();
        while let Some(i) = reached.pop() {
            if !std::mem::replace(&mut alive[i], true) {
                reached.extend(&children[&i]);
            }
        }
        for &i in candidates.values() {
            if !alive[i] {
                socket_of(&files[i]).release();
            }
        }
        drop(files);
        self.in_flight.retain(|file| file.strong_count() > 0);
    }

    /// An unused abstract name for an unbound socket that needs one, as
    /// Linux makes them: five hex digits.
    fn autobind_name(&self) -> Address {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed) & 0xf_ffff;
            let name = format!("{n:05x}").into_bytes();
            let name = Name::Abstract(name);
            if let Lookup::Missing | Lookup::Closed = self.lookup(&name) {
                let Name::Abstract(bytes) = &name else {
                    unreachable!()
                };
                let mut sun_path = vec![0];
                sun_path.extend_from_slice(bytes);
                return Address { name, sun_path };
            }
        }
    }
}

/// The socket of a description known to be one.
fn socket_of(file: &Description) -> &Arc<UnixSocket> {
    file.as_socket().expect("only sockets are in flight")
}

/// A descriptor in a queued message, counted on its socket (if it is one)
/// for [`Namespace::collect`].
#[derive(Debug)]
struct InFlight(Arc<Description>);

impl InFlight {
    fn new(file: Arc<Description>) -> Self {
        if let Some(socket) = file.as_socket() {
            socket.in_flight.fetch_add(1, Ordering::Relaxed);
        }
        Self(file)
    }

    /// The descriptor, received.
    fn into_file(self) -> Arc<Description> {
        Arc::clone(&self.0)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(socket) = self.0.as_socket() {
            socket.in_flight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// A message in a receive queue.
#[derive(Debug)]
struct Message {
    data: Vec<u8>,
    /// How much of a stream message has been read.
    read: usize,
    rights: Vec<InFlight>,
    creds: Ucred,
    from: Option<Address>,
}

/// What a receive got.
#[derive(Debug, Default)]
pub struct Received {
    /// The bytes read.
    pub data: Vec<u8>,
    /// The whole message's length, which exceeds `data`'s for a truncated
    /// datagram.
    pub size: usize,
    /// Descriptors that came with it.
    pub rights: Vec<Arc<Description>>,
    /// The sender's credentials, if the socket asked for them
    /// (`SO_PASSCRED`).
    pub creds: Option<Ucred>,
    /// The sender's address, if it has one.
    pub from: Option<Address>,
    /// Or, of a sender that is not a Unix socket, its address as Linux has
    /// it. Empty if there is none to tell.
    pub address: Vec<u8>,
}

impl Received {
    /// Copies the bytes to the start of `buf`, which has room for them, and
    /// says how many there are.
    pub(super) fn copy_to(&self, buf: &mut [u8]) -> usize {
        buf[..self.data.len()].copy_from_slice(&self.data);
        self.data.len()
    }
}

/// How long receiving and sending on a socket may wait, if not forever.
#[derive(Debug, Default)]
pub(super) struct Timeouts(Mutex<(Option<Duration>, Option<Duration>)>);

impl Timeouts {
    /// Both.
    pub(super) fn get(&self) -> (Option<Duration>, Option<Duration>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes one of them: receiving's if `receive`.
    pub(super) fn set(&self, receive: bool, timeout: Option<Duration>) {
        let mut both = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if receive {
            both.0 = timeout;
        } else {
            both.1 = timeout;
        }
    }
}

#[derive(Debug)]
struct Listen {
    backlog: usize,
    pending: VecDeque<Arc<UnixSocket>>,
}

#[derive(Debug)]
struct State {
    address: Option<Address>,
    /// Where sends go: the connected peer.
    peer: Option<Peer>,
    /// The peer's address and credentials as of connecting.
    peer_address: Option<Address>,
    peer_creds: Option<Ucred>,
    /// A connection-oriented socket was connected (and stays so after its
    /// peer closes, reading end of file and writing `EPIPE`).
    connected: bool,
    listen: Option<Listen>,
    /// The connection to a stream service, if that is the peer.
    service: Option<Box<dyn StreamConnection>>,
    inbox: VecDeque<Message>,
    inbox_bytes: usize,
    /// Linux's `RCV_SHUTDOWN` and `SEND_SHUTDOWN`.
    shut_read: bool,
    shut_write: bool,
    closed: bool,
    pass_credentials: bool,
    /// `SO_REUSEADDR`, which changes nothing for Unix sockets.
    reuse_address: bool,
    /// `SO_LINGER`, which changes nothing for them either.
    linger: Option<i32>,
    send_buffer: usize,
    receive_buffer: usize,
    receive_timeout: Option<Duration>,
    send_timeout: Option<Duration>,
    queue: WaitQueue,
}

impl Default for State {
    fn default() -> Self {
        Self {
            address: None,
            peer: None,
            peer_address: None,
            peer_creds: None,
            connected: false,
            listen: None,
            service: None,
            inbox: VecDeque::new(),
            inbox_bytes: 0,
            shut_read: false,
            shut_write: false,
            closed: false,
            pass_credentials: false,
            reuse_address: false,
            linger: None,
            send_buffer: DEFAULT_BUFFER,
            receive_buffer: DEFAULT_BUFFER,
            receive_timeout: None,
            send_timeout: None,
            queue: WaitQueue::default(),
        }
    }
}

impl State {
    /// Queues what a stream service answered, to be read.
    fn take_answer(&mut self, data: Vec<u8>) {
        if data.is_empty() || self.closed {
            return;
        }
        self.inbox_bytes += data.len();
        self.inbox.push_back(Message {
            data,
            read: 0,
            rights: Vec::new(),
            creds: Ucred::default(),
            from: None,
        });
        self.queue.notify(READABLE);
    }
}

/// A Unix domain socket.
pub struct UnixSocket {
    kind: SocketType,
    /// Its owner, as its peer sees it.
    creds: Ucred,
    /// The inode number `fstat` and `/proc/self/fd` show.
    ino: u64,
    /// How many queued messages carry this socket.
    in_flight: AtomicUsize,
    state: Mutex<State>,
}

impl fmt::Debug for UnixSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not the state: peers refer to each other.
        f.debug_struct("UnixSocket")
            .field("kind", &self.kind)
            .field("ino", &self.ino)
            .finish_non_exhaustive()
    }
}

/// A socket held by descriptors: when the last one closes, so does the
/// socket.
#[derive(Debug)]
pub struct SocketHandle(Arc<UnixSocket>);

impl SocketHandle {
    /// Holds `socket` open.
    pub fn new(socket: Arc<UnixSocket>) -> Self {
        Self(socket)
    }

    /// The socket.
    pub fn socket(&self) -> &Arc<UnixSocket> {
        &self.0
    }
}

impl Deref for SocketHandle {
    type Target = UnixSocket;

    fn deref(&self) -> &UnixSocket {
        &self.0
    }
}

impl Drop for SocketHandle {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// How `shutdown` stops a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    /// `SHUT_RD`.
    Read,
    /// `SHUT_WR`.
    Write,
    /// `SHUT_RDWR`.
    Both,
}

/// A new socket's inode number, each socket's its own.
pub(super) fn next_ino() -> u64 {
    static NEXT_INO: AtomicU64 = AtomicU64::new(1);
    NEXT_INO.fetch_add(1, Ordering::Relaxed)
}

impl UnixSocket {
    /// An unbound, unconnected socket owned by `creds`.
    pub fn new(kind: SocketType, creds: Ucred) -> Arc<Self> {
        Arc::new(Self {
            kind,
            creds,
            ino: next_ino(),
            in_flight: AtomicUsize::new(0),
            state: Mutex::new(State::default()),
        })
    }

    /// Two sockets connected to each other (`socketpair`).
    pub fn pair(kind: SocketType, creds: Ucred) -> (Arc<Self>, Arc<Self>) {
        let (a, b) = (Self::new(kind, creds), Self::new(kind, creds));
        Self::join(&a, &b);
        (a, b)
    }

    /// Connects two new sockets of one type to each other.
    pub(super) fn join(a: &Arc<Self>, b: &Arc<Self>) {
        for (this, other) in [(a, b), (b, a)] {
            let mut state = this.lock();
            state.peer = Some(Peer::Socket(Arc::clone(other)));
            state.peer_creds = Some(other.creds);
            state.connected = this.kind.connection_oriented();
        }
    }

    /// Stops reading, as TCP does it: the peer is not told, and what it
    /// still sends can be read.
    pub(super) fn stop_reading(&self) {
        let mut state = self.lock();
        state.shut_read = true;
        state.queue.notify(u32::MAX);
    }

    /// How many bytes there are to read.
    pub(super) fn available(&self) -> usize {
        self.lock().inbox_bytes
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Its type.
    pub fn kind(&self) -> SocketType {
        self.kind
    }

    /// Its inode number.
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// The address it is bound to.
    pub fn address(&self) -> Option<Address> {
        self.lock().address.clone()
    }

    /// The address of its peer, which has none if it is unbound;
    /// `ENOTCONN` if it is not connected.
    pub fn peer_address(&self) -> Result<Option<Address>, Errno> {
        let state = self.lock();
        if state.peer.is_none() && !state.connected {
            return Err(Errno::ENOTCONN);
        }
        Ok(state.peer_address.clone())
    }

    /// The peer's credentials (`SO_PEERCRED`), if connected.
    pub fn peer_creds(&self) -> Option<Ucred> {
        self.lock().peer_creds
    }

    /// Whether it is listening (`SO_ACCEPTCONN`).
    pub fn is_listening(&self) -> bool {
        self.lock().listen.is_some()
    }

    /// Whether received messages carry credentials (`SO_PASSCRED`).
    pub fn passes_credentials(&self) -> bool {
        self.lock().pass_credentials
    }

    /// Sets `SO_PASSCRED`.
    pub fn set_pass_credentials(&self, on: bool) {
        self.lock().pass_credentials = on;
    }

    /// `SO_REUSEADDR`, as it was set.
    pub fn reuses_address(&self) -> bool {
        self.lock().reuse_address
    }

    /// Sets `SO_REUSEADDR`, only to be read back.
    pub fn set_reuse_address(&self, on: bool) {
        self.lock().reuse_address = on;
    }

    /// `SO_LINGER`, as it was set: for how many seconds, if at all.
    pub fn linger(&self) -> Option<i32> {
        self.lock().linger
    }

    /// Sets `SO_LINGER`, only to be read back.
    pub fn set_linger(&self, seconds: Option<i32>) {
        self.lock().linger = seconds;
    }

    /// The buffer sizes, send and receive (`SO_SNDBUF`, `SO_RCVBUF`).
    pub fn buffers(&self) -> (usize, usize) {
        let state = self.lock();
        (state.send_buffer, state.receive_buffer)
    }

    /// Sets the send or receive buffer from a requested size, as Linux
    /// does: capped, doubled for bookkeeping, and at least a minimum.
    pub fn set_buffer(&self, send: bool, requested: usize) {
        let size = requested.min(DEFAULT_BUFFER) * 2;
        let mut state = self.lock();
        if send {
            state.send_buffer = size.max(MIN_SEND_BUFFER);
        } else {
            state.receive_buffer = size.max(MIN_RECEIVE_BUFFER);
        }
    }

    /// The receive and send timeouts (`SO_RCVTIMEO`, `SO_SNDTIMEO`); `None`
    /// waits forever.
    pub fn timeouts(&self) -> (Option<Duration>, Option<Duration>) {
        let state = self.lock();
        (state.receive_timeout, state.send_timeout)
    }

    /// Sets a timeout.
    pub fn set_timeout(&self, receive: bool, timeout: Option<Duration>) {
        let mut state = self.lock();
        if receive {
            state.receive_timeout = timeout;
        } else {
            state.send_timeout = timeout;
        }
    }

    /// Binds it to `address` in `names` (or to a fresh abstract name if
    /// `address` is `None`, as for an empty `sockaddr_un`).
    pub fn bind(
        self: &Arc<Self>,
        names: &mut Namespace,
        address: Option<Address>,
    ) -> Result<(), Errno> {
        if self.lock().address.is_some() {
            return Err(Errno::EINVAL);
        }
        let address = address.unwrap_or_else(|| names.autobind_name());
        names.claim(&address.name, self)?;
        self.lock().address = Some(address);
        Ok(())
    }

    /// Starts listening, with room for `backlog` waiting connections
    /// (beyond the first, as on Linux).
    pub fn listen(&self, backlog: usize) -> Result<(), Errno> {
        if !self.kind.connection_oriented() {
            return Err(Errno::EOPNOTSUPP);
        }
        let mut state = self.lock();
        if state.address.is_none() || state.connected {
            return Err(Errno::EINVAL);
        }
        let backlog = backlog.min(SOMAXCONN);
        match &mut state.listen {
            Some(listen) => listen.backlog = backlog,
            None => {
                state.listen = Some(Listen {
                    backlog,
                    pending: VecDeque::new(),
                });
            }
        }
        Ok(())
    }

    /// Connects to `target`, found at `address`. A connection-oriented
    /// socket joins the target's listen queue (`EAGAIN` if full); a
    /// datagram socket only sets where its sends go.
    pub fn connect(self: &Arc<Self>, target: Peer, address: Address) -> Result<(), Errno> {
        if !self.kind.connection_oriented() {
            let creds = match &target {
                Peer::Socket(socket) if socket.kind != self.kind => {
                    return Err(Errno::EPROTOTYPE);
                }
                Peer::Socket(socket) => socket.creds,
                Peer::Service(_) => Ucred::default(),
                Peer::Stream(_) => return Err(Errno::EPROTOTYPE),
            };
            let mut state = self.lock();
            state.peer = Some(target);
            state.peer_address = Some(address);
            state.peer_creds = Some(creds);
            return Ok(());
        }
        {
            let state = self.lock();
            if state.connected {
                return Err(Errno::EISCONN);
            }
            if state.listen.is_some() {
                return Err(Errno::EINVAL);
            }
        }
        let listener = match target {
            Peer::Socket(listener) => listener,
            Peer::Stream(service) if self.kind == service.kind() => {
                let connection = service.connect(self.creds, Answers(Arc::downgrade(self)));
                let mut state = self.lock();
                state.service = Some(connection);
                state.peer = Some(Peer::Stream(service));
                state.peer_address = Some(address);
                // The runtime's services run as init.
                state.peer_creds = Some(Ucred::default());
                state.connected = true;
                return Ok(());
            }
            // The others take datagrams, or another kind of connection.
            Peer::Service(_) | Peer::Stream(_) => return Err(Errno::EPROTOTYPE),
        };
        if listener.kind != self.kind {
            return Err(Errno::EPROTOTYPE);
        }
        let server = Self::new(self.kind, listener.creds);
        let own_address = self.lock().address.clone();
        {
            let mut theirs = listener.lock();
            let closed = theirs.closed;
            let Some(listen) = theirs.listen.as_mut().filter(|_| !closed) else {
                return Err(Errno::ECONNREFUSED);
            };
            if listen.pending.len() > listen.backlog {
                return Err(Errno::EAGAIN);
            }
            let mut state = server.lock();
            state.address = theirs.address.clone();
            state.peer = Some(Peer::Socket(Arc::clone(self)));
            state.peer_address = own_address;
            state.peer_creds = Some(self.creds);
            state.connected = true;
            drop(state);
            let listen = theirs.listen.as_mut().expect("checked above");
            listen.pending.push_back(Arc::clone(&server));
            theirs.queue.notify(events::IN | events::RDNORM);
        }
        let mut state = self.lock();
        state.peer = Some(Peer::Socket(server));
        state.peer_address = Some(address);
        state.peer_creds = Some(listener.creds);
        state.connected = true;
        Ok(())
    }

    /// Disconnects a datagram socket (`connect` with `AF_UNSPEC`).
    pub fn disconnect(&self) {
        if !self.kind.connection_oriented() {
            let mut state = self.lock();
            state.peer = None;
            state.peer_address = None;
            state.peer_creds = None;
        }
    }

    /// Takes a waiting connection: `EAGAIN` if none, `EINVAL` if not
    /// listening.
    pub fn accept(&self) -> Result<Arc<Self>, Errno> {
        if !self.kind.connection_oriented() {
            return Err(Errno::EOPNOTSUPP);
        }
        let mut state = self.lock();
        let listen = state.listen.as_mut().ok_or(Errno::EINVAL)?;
        let server = listen.pending.pop_front().ok_or(Errno::EAGAIN)?;
        // Room for another connection.
        state.queue.notify(events::OUT | events::WRNORM);
        Ok(server)
    }

    /// Sends `data` with `rights`, to `to` or else the connected peer.
    /// Returns how much was sent: all of it but for a stream, which takes
    /// what fits. `EAGAIN` if nothing fits.
    pub fn send(
        self: &Arc<Self>,
        data: &[u8],
        rights: Vec<Arc<Description>>,
        to: Option<Peer>,
    ) -> Result<usize, Errno> {
        let (peer, from) = {
            let state = self.lock();
            if state.shut_write {
                return Err(Errno::EPIPE);
            }
            let peer = match (self.kind, to) {
                (SocketType::Stream, Some(_)) => {
                    return Err(if state.connected {
                        Errno::EISCONN
                    } else {
                        Errno::EOPNOTSUPP
                    });
                }
                // A sequenced-packet socket ignores an address.
                (SocketType::Stream | SocketType::SeqPacket, _) => match &state.peer {
                    Some(peer) => peer.clone(),
                    None if state.connected => return Err(Errno::EPIPE),
                    None => return Err(Errno::ENOTCONN),
                },
                (SocketType::Datagram, Some(to)) => to,
                (SocketType::Datagram, None) => state.peer.clone().ok_or(Errno::ENOTCONN)?,
            };
            (peer, state.address.clone())
        };
        if self.kind != SocketType::Stream && data.len() + 32 > self.lock().send_buffer {
            return Err(Errno::EMSGSIZE);
        }
        match peer {
            Peer::Service(service) => {
                service.receive(data, self.creds);
                Ok(data.len())
            }
            Peer::Stream(_) => {
                // Sent to a stream service by address, or answered at once.
                let mut state = self.lock();
                let Some(connection) = state.service.as_mut() else {
                    return Err(Errno::EPROTOTYPE);
                };
                let reply = connection.receive(data);
                state.take_answer(reply);
                Ok(data.len())
            }
            Peer::Socket(peer) => peer.deliver(self, data, rights, from),
        }
    }

    /// Puts a message from `sender` in this socket's queue.
    fn deliver(
        &self,
        sender: &Arc<Self>,
        data: &[u8],
        rights: Vec<Arc<Description>>,
        from: Option<Address>,
    ) -> Result<usize, Errno> {
        let mut state = self.lock();
        if state.closed {
            return Err(if self.kind.connection_oriented() {
                Errno::EPIPE
            } else {
                Errno::ECONNREFUSED
            });
        }
        if self.kind != sender.kind {
            return Err(Errno::EPROTOTYPE);
        }
        let len = match self.kind {
            SocketType::Stream => {
                if data.is_empty() {
                    return Ok(0);
                }
                let room = state.receive_buffer.saturating_sub(state.inbox_bytes);
                if room == 0 {
                    return Err(Errno::EAGAIN);
                }
                data.len().min(room)
            }
            SocketType::SeqPacket | SocketType::Datagram => {
                if state.shut_read {
                    return Err(Errno::EPIPE);
                }
                let peer_is_sender = matches!(
                    &state.peer,
                    Some(Peer::Socket(peer)) if Arc::ptr_eq(peer, sender)
                );
                if self.kind == SocketType::Datagram && state.peer.is_some() && !peer_is_sender {
                    // Connected elsewhere: it takes datagrams only from there.
                    return Err(Errno::EPERM);
                }
                // A reader connected back to the sender is limited by bytes
                // alone; others hold a few datagrams.
                let queue_full = self.kind == SocketType::Datagram
                    && !peer_is_sender
                    && state.inbox.len() >= MAX_DATAGRAM_QUEUE;
                let bytes_full = !state.inbox.is_empty()
                    && state.inbox_bytes + data.len() > state.receive_buffer;
                if queue_full || bytes_full {
                    return Err(Errno::EAGAIN);
                }
                data.len()
            }
        };
        state.inbox.push_back(Message {
            data: data[..len].to_vec(),
            read: 0,
            rights: rights.into_iter().map(InFlight::new).collect(),
            creds: sender.creds,
            from,
        });
        state.inbox_bytes += len;
        state.queue.notify(events::IN | events::RDNORM);
        Ok(len)
    }

    /// Receives up to `len` bytes: from a stream, across messages up to one
    /// carrying descriptors; otherwise one message, truncated to `len`.
    /// With `peek`, nothing is taken. At end of file, nothing is read;
    /// `EAGAIN` if nothing is there yet.
    pub fn recv(&self, len: usize, peek: bool) -> Result<Received, Errno> {
        let mut state = self.lock();
        match self.kind {
            SocketType::Stream if !state.connected => return Err(Errno::EINVAL),
            SocketType::SeqPacket if !state.connected => return Err(Errno::ENOTCONN),
            _ => {}
        }
        if state.inbox.is_empty() {
            return if state.shut_read {
                Ok(Received::default())
            } else {
                Err(Errno::EAGAIN)
            };
        }
        let creds = state.pass_credentials.then(|| state.inbox[0].creds);
        let received = if self.kind == SocketType::Stream {
            Self::read_stream(&mut state, len, peek)
        } else {
            let message = &state.inbox[0];
            let take = len.min(message.data.len());
            let mut received = Received {
                data: message.data[..take].to_vec(),
                size: message.data.len(),
                from: message.from.clone(),
                ..Received::default()
            };
            if peek {
                received.rights = message.rights.iter().map(|r| Arc::clone(&r.0)).collect();
            } else {
                let message = state.inbox.pop_front().expect("not empty");
                state.inbox_bytes -= message.data.len();
                received.rights = message
                    .rights
                    .into_iter()
                    .map(InFlight::into_file)
                    .collect();
            }
            received
        };
        if !peek {
            // Room for the senders.
            state.queue.notify(events::OUT | events::WRNORM);
        }
        Ok(Received { creds, ..received })
    }

    fn read_stream(state: &mut State, len: usize, peek: bool) -> Received {
        let mut received = Received {
            from: state.inbox[0].from.clone(),
            ..Received::default()
        };
        let mut index = 0;
        while received.data.len() < len {
            let Some(message) = state.inbox.get_mut(index) else {
                break;
            };
            // Descriptors come with the first byte of their message, which
            // starts a read of its own.
            if !received.data.is_empty() && !message.rights.is_empty() {
                break;
            }
            let take = (len - received.data.len()).min(message.data.len() - message.read);
            received
                .data
                .extend_from_slice(&message.data[message.read..message.read + take]);
            let with_rights = !message.rights.is_empty();
            if peek {
                received
                    .rights
                    .extend(message.rights.iter().map(|r| Arc::clone(&r.0)));
                index += 1;
            } else {
                received
                    .rights
                    .extend(message.rights.drain(..).map(InFlight::into_file));
                message.read += take;
                if message.read == message.data.len() {
                    state.inbox.pop_front();
                }
                state.inbox_bytes -= take;
            }
            if with_rights {
                break;
            }
        }
        received.size = received.data.len();
        received
    }

    /// Stops reading, writing or both. The peer of a connection reads end
    /// of file once this side stops writing, and gets `EPIPE` writing once
    /// it stops reading.
    pub fn shutdown(&self, how: Shutdown) {
        let (read, write) = match how {
            Shutdown::Read => (true, false),
            Shutdown::Write => (false, true),
            Shutdown::Both => (true, true),
        };
        let peer = {
            let mut state = self.lock();
            state.shut_read |= read;
            state.shut_write |= write;
            state.queue.notify(u32::MAX);
            state.peer.clone()
        };
        if let Some(Peer::Socket(peer)) = peer
            && self.kind.connection_oriented()
        {
            let mut theirs = peer.lock();
            theirs.shut_read |= write;
            theirs.shut_write |= read;
            theirs.queue.notify(u32::MAX);
        }
    }

    /// The readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        let (mut ready, peer) = {
            let state = self.lock();
            if let Some(listen) = &state.listen {
                return if listen.pending.is_empty() {
                    0
                } else {
                    events::IN | events::RDNORM
                };
            }
            let mut ready = 0;
            if !state.inbox.is_empty() {
                ready |= events::IN | events::RDNORM;
            }
            if state.shut_read {
                ready |= events::RDHUP | events::IN | events::RDNORM;
            }
            if state.shut_read && state.shut_write {
                ready |= events::HUP;
            }
            if self.kind.connection_oriented() && !state.connected {
                ready |= events::HUP;
            }
            (ready, state.peer.clone())
        };
        let writable = match peer {
            Some(Peer::Socket(peer)) => peer.has_room_for(self, 1),
            _ => true,
        };
        if writable {
            ready |= events::OUT | events::WRNORM;
        }
        ready
    }

    /// Whether a message of `needed` bytes from `sender` would fit in the
    /// queue now, or for a listener, another connection.
    fn has_room_for(&self, sender: &Self, needed: usize) -> bool {
        let state = self.lock();
        if state.closed || state.shut_read {
            return true; // Sending reports the error at once.
        }
        if let Some(listen) = &state.listen {
            return listen.pending.len() <= listen.backlog;
        }
        let replies = matches!(&state.peer, Some(Peer::Socket(peer)) if std::ptr::eq(Arc::as_ptr(peer), sender));
        if self.kind == SocketType::Datagram && !replies && state.inbox.len() >= MAX_DATAGRAM_QUEUE
        {
            return false;
        }
        if self.kind == SocketType::Stream {
            return state.inbox_bytes < state.receive_buffer;
        }
        state.inbox.is_empty() || state.inbox_bytes.saturating_add(needed) <= state.receive_buffer
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has: the caller looked before queueing it, and a peer
    /// in another process may have changed the socket in between,
    /// notifying no one.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.wait_with_room(waiter, wanted, 1);
    }

    /// Like [`UnixSocket::wait`] for `events::OUT`, checking for at least
    /// `needed` bytes of room in a peer's receive buffer so blocking datagram
    /// or seqpacket sends stay parked until their message fits.
    pub fn wait_for_write(&self, waiter: &Arc<Waiter>, needed: usize) {
        self.wait_with_room(waiter, events::OUT, needed);
    }

    fn wait_with_room(&self, waiter: &Arc<Waiter>, wanted: u32, needed: usize) {
        let (peer, watched) = self.watch_peer(waiter, wanted);
        // Room to write is looked at for this sender only: `poll` counts a
        // socket with no peer as writable, while a send to another address
        // may still find no room.
        let mut ready = self.poll() & !WRITABLE;
        if let Some(Peer::Socket(peer)) = peer
            && peer.has_room_for(self, needed)
        {
            ready |= WRITABLE;
        }
        if ready & watched != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.watch_peer(waiter, wanted);
    }

    /// Queues `waiter`, and returns the peer and what it watches. Room to
    /// write is made by the peer's reader, so a writer also waits there.
    fn watch_peer(&self, waiter: &Arc<Waiter>, wanted: u32) -> (Option<Peer>, u32) {
        let watched = events::watched(wanted);
        let peer = {
            let mut state = self.lock();
            state.queue.add(waiter, watched);
            state.peer.clone()
        };
        if wanted & events::OUT != 0
            && let Some(Peer::Socket(peer)) = &peer
        {
            peer.watch_for_room(waiter);
        }
        (peer, watched)
    }

    /// Wakes `waiter` when this socket's queue has room again for `needed`
    /// bytes from `sender`, or for a listener, room for another connection;
    /// at once if it already has.
    pub fn wait_for_room(&self, waiter: &Arc<Waiter>, sender: &Self, needed: usize) {
        self.watch_for_room(waiter);
        if self.has_room_for(sender, needed) {
            waiter.wake();
        }
    }

    fn watch_for_room(&self, waiter: &Arc<Waiter>) {
        self.lock().queue.add(waiter, WRITABLE);
    }

    /// Closes it: its peer sees end of file and `EPIPE`, connections
    /// waiting to be accepted are closed, and queued messages are dropped.
    /// The descriptions in this socket's queue, and in the queues of the
    /// connections waiting for it to accept them.
    fn queued_files(&self) -> Vec<*const Description> {
        let (mut files, pending) = {
            let state = self.lock();
            let files = Self::files_in(&state);
            let pending: Vec<_> = state
                .listen
                .iter()
                .flat_map(|listen| listen.pending.iter().cloned())
                .collect();
            (files, pending)
        };
        for server in pending {
            files.extend(Self::files_in(&server.lock()));
        }
        files
    }

    fn files_in(state: &State) -> Vec<*const Description> {
        state
            .inbox
            .iter()
            .flat_map(|message| &message.rights)
            .map(|right| Arc::as_ptr(&right.0))
            .collect()
    }

    fn release(&self) {
        let (peer, pending, inbox) = {
            let mut state = self.lock();
            state.closed = true;
            state.shut_read = true;
            state.shut_write = true;
            state.queue.notify(u32::MAX);
            let pending = state.listen.take().map(|listen| listen.pending);
            (state.peer.take(), pending, std::mem::take(&mut state.inbox))
        };
        // Dropped with no lock held: a descriptor in the queue may be the
        // last of another socket, which closes in turn.
        drop(inbox);
        for server in pending.into_iter().flatten() {
            server.release();
        }
        if let Some(Peer::Socket(peer)) = peer
            && self.kind.connection_oriented()
        {
            let mut theirs = peer.lock();
            theirs.shut_read = true;
            theirs.shut_write = true;
            // Breaks the cycle between the two.
            theirs.peer = None;
            theirs.queue.notify(u32::MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::EventFd;
    use crate::wait::WaitEnd;

    const CREDS: Ucred = Ucred {
        pid: 42,
        uid: 1000,
        gid: 1000,
    };

    fn pair(kind: SocketType) -> (SocketHandle, SocketHandle) {
        let (a, b) = UnixSocket::pair(kind, CREDS);
        (SocketHandle::new(a), SocketHandle::new(b))
    }

    fn send(socket: &SocketHandle, data: &[u8]) -> Result<usize, Errno> {
        socket.socket().send(data, Vec::new(), None)
    }

    fn recv(socket: &SocketHandle, len: usize) -> Result<Vec<u8>, Errno> {
        socket.recv(len, false).map(|r| r.data)
    }

    fn abstract_address(name: &[u8]) -> Address {
        let mut sun_path = vec![0];
        sun_path.extend_from_slice(name);
        Address {
            name: Name::Abstract(name.to_vec()),
            sun_path,
        }
    }

    #[test]
    fn streams_join_writes_and_end_when_the_peer_closes() {
        let (a, b) = pair(SocketType::Stream);
        assert_eq!(recv(&b, 8), Err(Errno::EAGAIN));
        assert_eq!(send(&a, b"hel"), Ok(3));
        assert_eq!(send(&a, b"lo"), Ok(2));
        assert_eq!(recv(&b, 4), Ok(b"hell".to_vec()));
        assert_eq!(recv(&b, 4), Ok(b"o".to_vec()));
        assert_eq!(send(&b, b"back"), Ok(4), "both ways");
        assert_eq!(recv(&a, 8), Ok(b"back".to_vec()));
        drop(a);
        assert_eq!(recv(&b, 4), Ok(Vec::new()), "end of file");
        assert_eq!(send(&b, b"x"), Err(Errno::EPIPE));
        assert_eq!(b.poll() & events::HUP, events::HUP);
    }

    #[test]
    fn message_sockets_keep_boundaries_and_truncate() {
        for kind in [SocketType::Datagram, SocketType::SeqPacket] {
            let (a, b) = pair(kind);
            assert_eq!(send(&a, b"first"), Ok(5));
            assert_eq!(send(&a, b""), Ok(0), "empty messages count");
            assert_eq!(send(&a, b"second"), Ok(6));
            let got = b.recv(3, false).unwrap();
            assert_eq!((got.data, got.size), (b"fir".to_vec(), 5), "{kind:?}");
            assert_eq!(recv(&b, 64), Ok(Vec::new()));
            assert_eq!(recv(&b, 64), Ok(b"second".to_vec()));
            assert_eq!(recv(&b, 64), Err(Errno::EAGAIN));
        }
    }

    #[test]
    fn streams_fill_up_and_take_what_fits() {
        let (a, b) = pair(SocketType::Stream);
        let big = vec![1u8; DEFAULT_BUFFER + 10];
        assert_eq!(send(&a, &big), Ok(DEFAULT_BUFFER));
        assert_eq!(a.poll() & events::OUT, 0, "full");
        assert_eq!(send(&a, b"x"), Err(Errno::EAGAIN));
        let waiter = Arc::new(Waiter::new());
        a.wait(&waiter, events::OUT);
        assert_eq!(recv(&b, 10).unwrap().len(), 10);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken), "reading made room");
        assert_eq!(send(&a, &big), Ok(10));
    }

    #[test]
    fn datagram_queues_are_short_for_strangers() {
        let mut names = Namespace::default();
        let server = SocketHandle::new(UnixSocket::new(SocketType::Datagram, CREDS));
        let address = abstract_address(b"server");
        server
            .socket()
            .bind(&mut names, Some(address.clone()))
            .unwrap();
        let client = SocketHandle::new(UnixSocket::new(SocketType::Datagram, CREDS));
        let Lookup::Found(peer) = names.lookup(&address.name) else {
            panic!("bound");
        };
        for _ in 0..MAX_DATAGRAM_QUEUE {
            assert_eq!(
                client.socket().send(b"m", Vec::new(), Some(peer.clone())),
                Ok(1)
            );
        }
        assert_eq!(
            client.socket().send(b"m", Vec::new(), Some(peer.clone())),
            Err(Errno::EAGAIN)
        );
        let got = server.recv(8, false).unwrap();
        assert_eq!(got.from, None, "an unbound sender");
        drop(server);
        assert_eq!(
            client.socket().send(b"m", Vec::new(), Some(peer)),
            Err(Errno::ECONNREFUSED)
        );
        assert!(matches!(names.lookup(&address.name), Lookup::Closed));
    }

    #[test]
    fn readiness_follows_linux() {
        let out = events::OUT | events::WRNORM;
        let lone = UnixSocket::new(SocketType::Stream, CREDS);
        assert_eq!(lone.poll(), out | events::HUP, "an unconnected stream");
        assert_eq!(UnixSocket::new(SocketType::Datagram, CREDS).poll(), out);
        let (a, b) = UnixSocket::pair(SocketType::Stream, CREDS);
        let a = SocketHandle::new(a);
        assert_eq!(a.socket().poll(), out);
        a.socket().send(b"x", Vec::new(), None).unwrap();
        assert_eq!(b.poll(), out | events::IN | events::RDNORM);
        a.socket().shutdown(Shutdown::Write);
        let ended = events::IN | events::RDNORM | events::RDHUP;
        assert_eq!(b.poll(), out | ended);
        drop(a);
        assert_eq!(b.poll(), out | ended | events::HUP);
    }

    #[test]
    fn listeners_queue_connections_until_accepted() {
        let mut names = Namespace::default();
        let listener = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        let address = abstract_address(b"listen");
        assert_eq!(listener.listen(1), Err(Errno::EINVAL), "unbound");
        listener
            .socket()
            .bind(&mut names, Some(address.clone()))
            .unwrap();
        assert_eq!(
            listener.socket().bind(&mut names, Some(address.clone())),
            Err(Errno::EINVAL),
            "already bound"
        );
        let other = UnixSocket::new(SocketType::Stream, CREDS);
        assert_eq!(
            other.bind(&mut names, Some(address.clone())),
            Err(Errno::EADDRINUSE)
        );
        let client = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        let Lookup::Found(peer) = names.lookup(&address.name) else {
            panic!("bound");
        };
        assert_eq!(
            client.socket().connect(peer.clone(), address.clone()),
            Err(Errno::ECONNREFUSED),
            "not listening"
        );
        listener.listen(0).unwrap();
        assert_eq!(listener.accept().map(|_| ()), Err(Errno::EAGAIN));
        client
            .socket()
            .connect(peer.clone(), address.clone())
            .unwrap();
        assert_eq!(
            client.socket().connect(peer.clone(), address.clone()),
            Err(Errno::EISCONN)
        );
        assert_eq!(listener.poll(), events::IN | events::RDNORM);
        // A backlog of 0 holds one connection.
        let second = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        assert_eq!(
            second.socket().connect(peer.clone(), address.clone()),
            Err(Errno::EAGAIN)
        );
        let server = SocketHandle::new(listener.accept().unwrap());
        assert_eq!(
            server.address(),
            Some(address.clone()),
            "the listener's address"
        );
        assert_eq!(client.peer_address(), Ok(Some(address)));
        assert_eq!(
            send(&client, b"hi"),
            Ok(2),
            "sent before or after accepting"
        );
        assert_eq!(recv(&server, 8), Ok(b"hi".to_vec()));
        // A datagram socket cannot connect to a stream listener.
        let datagram = UnixSocket::new(SocketType::Datagram, CREDS);
        assert_eq!(
            datagram.connect(peer, abstract_address(b"listen")),
            Err(Errno::EPROTOTYPE)
        );
    }

    #[test]
    fn closing_a_listener_closes_its_waiting_connections() {
        let mut names = Namespace::default();
        let listener = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        let address = abstract_address(b"gone");
        listener
            .socket()
            .bind(&mut names, Some(address.clone()))
            .unwrap();
        listener.listen(4).unwrap();
        let client = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        let Lookup::Found(peer) = names.lookup(&address.name) else {
            panic!("bound");
        };
        client.socket().connect(peer, address).unwrap();
        drop(listener);
        assert_eq!(recv(&client, 4), Ok(Vec::new()));
        assert_eq!(send(&client, b"x"), Err(Errno::EPIPE));
    }

    #[test]
    fn descriptors_travel_with_their_bytes() {
        let (a, b) = pair(SocketType::Stream);
        let file = Arc::new(Description::eventfd(EventFd::new(0, false), 0));
        assert_eq!(send(&a, b"ab"), Ok(2));
        assert_eq!(a.socket().send(b"cd", vec![Arc::clone(&file)], None), Ok(2));
        assert_eq!(send(&a, b"ef"), Ok(2));
        // The read stops before the message with the descriptor...
        let got = b.recv(64, false).unwrap();
        assert_eq!((got.data, got.rights.len()), (b"ab".to_vec(), 0));
        // ...which comes with its first byte, and ends that read.
        let got = b.recv(64, true).unwrap();
        assert_eq!((got.data, got.rights.len()), (b"cd".to_vec(), 1), "peeked");
        let got = b.recv(64, false).unwrap();
        assert!(Arc::ptr_eq(&got.rights[0], &file));
        assert_eq!(recv(&b, 64), Ok(b"ef".to_vec()));
    }

    /// Two connected sockets, as descriptions.
    fn described_pair(kind: SocketType) -> (Arc<Description>, Arc<Description>) {
        let (a, b) = UnixSocket::pair(kind, CREDS);
        (
            Arc::new(Description::socket(a, 0)),
            Arc::new(Description::socket(b, 0)),
        )
    }

    /// Sends `file` from `from` to its peer, noting it for the collector.
    fn pass(names: &mut Namespace, from: &Description, file: &Arc<Description>) {
        names.note_in_flight(file);
        let sent = from
            .as_socket()
            .unwrap()
            .send(b"x", vec![Arc::clone(file)], None);
        assert_eq!(sent, Ok(1));
    }

    #[test]
    fn sockets_only_their_own_queues_hold_are_collected() {
        let mut names = Namespace::default();
        // A socket in its own queue: sent to b, through a.
        let (a, b) = described_pair(SocketType::Stream);
        pass(&mut names, &a, &b);
        let b_weak = Arc::downgrade(&b);
        drop((a, b));
        assert!(b_weak.upgrade().is_some(), "leaked until collected");
        names.collect();
        assert!(b_weak.upgrade().is_none());
        // Two sockets, each in the other's queue.
        let (a1, b1) = described_pair(SocketType::Datagram);
        let (a2, b2) = described_pair(SocketType::SeqPacket);
        pass(&mut names, &a1, &b2);
        pass(&mut names, &a2, &b1);
        let weak = [Arc::downgrade(&b1), Arc::downgrade(&b2)];
        drop((a1, b1, a2, b2));
        assert!(weak.iter().all(|w| w.upgrade().is_some()));
        names.collect();
        assert!(weak.iter().all(|w| w.upgrade().is_none()));
        assert!(names.in_flight.is_empty(), "nothing left to look at");
    }

    #[test]
    fn sockets_a_descriptor_reaches_are_not_collected() {
        let mut names = Namespace::default();
        // b is in its own queue, but a descriptor still refers to it.
        let (a, b) = described_pair(SocketType::Stream);
        pass(&mut names, &a, &b);
        drop(a);
        names.collect();
        assert!(!b.as_socket().unwrap().lock().closed);
        assert_eq!(
            b.as_socket().unwrap().recv(8, false).unwrap().rights.len(),
            1
        );
        // A held socket's queue reaches x, x's queue reaches y, and y's
        // reaches x: all alive, y only through x.
        let (holder_end, held) = described_pair(SocketType::Stream);
        let (x_end, x) = described_pair(SocketType::Stream);
        let (y_end, y) = described_pair(SocketType::Stream);
        pass(&mut names, &holder_end, &x);
        pass(&mut names, &x_end, &y);
        pass(&mut names, &y_end, &x);
        let (x_weak, y_weak) = (Arc::downgrade(&x), Arc::downgrade(&y));
        drop((holder_end, x_end, y_end, x, y));
        names.collect();
        let y = y_weak.upgrade().expect("reached through x");
        assert!(!y.as_socket().unwrap().lock().closed);
        drop(y);
        // Once the holder goes, the rest is garbage.
        drop(held);
        names.collect();
        assert!(x_weak.upgrade().is_none() && y_weak.upgrade().is_none());
    }

    #[test]
    fn a_listener_in_its_own_waiting_connection_is_collected() {
        let mut names = Namespace::default();
        let listener = UnixSocket::new(SocketType::Stream, CREDS);
        let address = abstract_address(b"gc");
        listener.bind(&mut names, Some(address.clone())).unwrap();
        listener.listen(1).unwrap();
        let listener = Arc::new(Description::socket(listener, 0));
        let client = Arc::new(Description::socket(
            UnixSocket::new(SocketType::Stream, CREDS),
            0,
        ));
        let target = Peer::Socket(Arc::clone(listener.as_socket().unwrap()));
        client
            .as_socket()
            .unwrap()
            .connect(target, address)
            .unwrap();
        // The client sends the listener to the connection not yet accepted.
        pass(&mut names, &client, &listener);
        let weak = Arc::downgrade(&listener);
        drop((listener, client));
        assert!(weak.upgrade().is_some());
        names.collect();
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn shutting_down_one_way() {
        let (a, b) = pair(SocketType::Stream);
        assert_eq!(send(&a, b"last"), Ok(4));
        a.shutdown(Shutdown::Write);
        assert_eq!(send(&a, b"x"), Err(Errno::EPIPE));
        assert_eq!(recv(&b, 8), Ok(b"last".to_vec()), "what was sent arrives");
        assert_eq!(recv(&b, 8), Ok(Vec::new()), "then end of file");
        assert_ne!(b.poll() & events::RDHUP, 0);
        assert_eq!(send(&b, b"reply"), Ok(5), "the other way stays open");
        assert_eq!(recv(&a, 8), Ok(b"reply".to_vec()));
    }

    #[test]
    fn credentials_come_when_asked_for() {
        let (a, b) = pair(SocketType::Datagram);
        b.set_pass_credentials(true);
        send(&a, b"x").unwrap();
        assert_eq!(b.recv(8, false).unwrap().creds, Some(CREDS));
        assert_eq!(a.peer_creds(), Some(CREDS));
    }

    #[test]
    fn services_take_datagrams() {
        #[derive(Debug, Default)]
        struct Collect(Mutex<Vec<(Vec<u8>, Ucred)>>);
        impl DatagramService for Collect {
            fn receive(&self, data: &[u8], sender: Ucred) {
                self.0.lock().unwrap().push((data.to_vec(), sender));
            }
        }
        let service = Arc::new(Collect::default());
        let mut names = Namespace::default();
        let name = Name::Path(b"/dev/socket/logdw".to_vec());
        names.serve(name.clone(), service.clone());
        let Lookup::Found(peer) = names.lookup(&name) else {
            panic!("served");
        };
        let address = Address {
            name,
            sun_path: b"/dev/socket/logdw\0".to_vec(),
        };
        let stream = UnixSocket::new(SocketType::Stream, CREDS);
        assert_eq!(
            stream.connect(peer.clone(), address.clone()),
            Err(Errno::EPROTOTYPE)
        );
        let socket = SocketHandle::new(UnixSocket::new(SocketType::Datagram, CREDS));
        socket.socket().connect(peer, address).unwrap();
        assert_eq!(send(&socket, b"log"), Ok(3));
        assert_eq!(*service.0.lock().unwrap(), [(b"log".to_vec(), CREDS)]);
    }

    #[test]
    fn stream_services_answer_their_clients_in_place() {
        #[derive(Debug)]
        struct Upper;
        #[derive(Debug)]
        struct Shout(Ucred);
        impl StreamService for Upper {
            fn connect(&self, client: Ucred, _answers: Answers) -> Box<dyn StreamConnection> {
                Box::new(Shout(client))
            }
        }
        impl StreamConnection for Shout {
            fn receive(&mut self, data: &[u8]) -> Vec<u8> {
                assert_eq!(self.0, CREDS, "the client's own");
                data.to_ascii_uppercase()
            }
        }
        let mut names = Namespace::default();
        let name = Name::Path(b"/dev/socket/property_service".to_vec());
        names.serve_stream(name.clone(), Arc::new(Upper));
        let Lookup::Found(peer) = names.lookup(&name) else {
            panic!("served");
        };
        let address = Address {
            name,
            sun_path: b"/dev/socket/property_service\0".to_vec(),
        };
        let client = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        client.socket().connect(peer, address.clone()).unwrap();
        assert_eq!(client.peer_creds(), Some(Ucred::default()), "as init");
        assert_eq!(client.peer_address().unwrap(), Some(address));
        // Pollers of either reading event hear of the answer.
        let (any, normal) = (Arc::new(Waiter::new()), Arc::new(Waiter::new()));
        client.watch(&any, events::IN);
        client.watch(&normal, events::RDNORM);
        assert_eq!(client.poll() & events::IN, 0);
        assert_eq!(send(&client, b"hey"), Ok(3));
        assert_eq!(any.ended(), Some(WaitEnd::Woken));
        assert_eq!(normal.ended(), Some(WaitEnd::Woken));
        assert_ne!(client.poll() & events::IN, 0);
        assert_eq!(recv(&client, 10), Ok(b"HEY".to_vec()));
    }

    #[test]
    fn a_stream_service_may_answer_later() {
        #[derive(Debug, Default)]
        struct Later(Mutex<Answers>);
        impl StreamService for Later {
            fn connect(&self, _: Ucred, answers: Answers) -> Box<dyn StreamConnection> {
                *self.0.lock().unwrap() = answers;
                Box::new(Taken)
            }
        }
        #[derive(Debug)]
        struct Taken;
        impl StreamConnection for Taken {
            fn receive(&mut self, _data: &[u8]) -> Vec<u8> {
                Vec::new()
            }
        }
        let service = Arc::new(Later::default());
        let address = Address {
            name: Name::Path(b"/dev/socket/dnsproxyd".to_vec()),
            sun_path: b"/dev/socket/dnsproxyd\0".to_vec(),
        };
        let client = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        let peer = Peer::Stream(Arc::clone(&service) as Arc<dyn StreamService>);
        client.socket().connect(peer, address).unwrap();
        assert_eq!(send(&client, b"what?"), Ok(5));
        let waiter = Arc::new(Waiter::new());
        client.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None);
        let answers = service.0.lock().unwrap().clone();
        answers.send(Vec::new());
        assert_eq!(waiter.ended(), None, "nothing yet");
        answers.send(b"that".to_vec());
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        assert_eq!(recv(&client, 2), Ok(b"th".to_vec()));
        assert_eq!(recv(&client, 9), Ok(b"at".to_vec()));
        assert_eq!(recv(&client, 9), Err(Errno::EAGAIN));
        // Nor does it matter if the client has gone.
        let socket = Arc::clone(client.socket());
        drop(client);
        answers.send(b"late".to_vec());
        assert_eq!(socket.lock().inbox_bytes, 0);
        drop(socket);
        answers.send(b"later".to_vec());
    }

    #[test]
    fn packet_services_answer_message_by_message() {
        #[derive(Debug)]
        struct Echo;
        impl StreamService for Echo {
            fn kind(&self) -> SocketType {
                SocketType::SeqPacket
            }
            fn connect(&self, _: Ucred, _: Answers) -> Box<dyn StreamConnection> {
                Box::new(Echo)
            }
        }
        impl StreamConnection for Echo {
            fn receive(&mut self, data: &[u8]) -> Vec<u8> {
                data.to_vec()
            }
        }
        let address = Address {
            name: Name::Path(b"/dev/socket/lmkd".to_vec()),
            sun_path: b"/dev/socket/lmkd\0".to_vec(),
        };
        let connect = |kind| {
            let client = SocketHandle::new(UnixSocket::new(kind, CREDS));
            let peer = Peer::Stream(Arc::new(Echo));
            client.socket().connect(peer, address.clone())?;
            Ok(client)
        };
        assert_eq!(connect(SocketType::Stream).err(), Some(Errno::EPROTOTYPE));
        let client = connect(SocketType::SeqPacket).unwrap();
        assert_eq!(send(&client, b"one"), Ok(3));
        assert_eq!(send(&client, b"two"), Ok(3));
        assert_eq!(recv(&client, 10), Ok(b"one".to_vec()));
        assert_eq!(recv(&client, 10), Ok(b"two".to_vec()));
    }

    #[test]
    fn datagram_sockets_connect_to_their_own_kind() {
        let address = Address {
            name: Name::Path(b"/tmp/peer".to_vec()),
            sun_path: b"/tmp/peer\0".to_vec(),
        };
        let other = UnixSocket::new(SocketType::Datagram, CREDS);
        let socket = UnixSocket::new(SocketType::Datagram, CREDS);
        socket
            .connect(Peer::Socket(Arc::clone(&other)), address.clone())
            .unwrap();
        assert_eq!(socket.peer_creds(), Some(CREDS));
        let stream = UnixSocket::new(SocketType::Stream, CREDS);
        assert_eq!(
            socket.connect(Peer::Socket(stream), address),
            Err(Errno::EPROTOTYPE)
        );
    }

    #[test]
    fn autobound_names_are_abstract_and_distinct() {
        let mut names = Namespace::default();
        let a = UnixSocket::new(SocketType::Datagram, CREDS);
        let b = UnixSocket::new(SocketType::Datagram, CREDS);
        a.bind(&mut names, None).unwrap();
        b.bind(&mut names, None).unwrap();
        let (a, b) = (a.address().unwrap(), b.address().unwrap());
        assert_ne!(a, b);
        assert!(matches!(&a.name, Name::Abstract(name) if name.len() == 5));
        assert_eq!(a.sockaddr().len(), 2 + 6);
    }

    #[test]
    fn buffer_sizes_follow_linux() {
        let socket = UnixSocket::new(SocketType::Stream, CREDS);
        assert_eq!(socket.buffers(), (DEFAULT_BUFFER, DEFAULT_BUFFER));
        socket.set_buffer(true, 1000);
        socket.set_buffer(false, 1);
        assert_eq!(socket.buffers(), (MIN_SEND_BUFFER, MIN_RECEIVE_BUFFER));
        socket.set_buffer(true, usize::MAX);
        assert_eq!(socket.buffers().0, 2 * DEFAULT_BUFFER);
    }

    #[test]
    fn a_waiter_queued_after_a_change_is_woken_at_once() {
        // Data sent between the receiver's try and its wait.
        let (a, b) = pair(SocketType::Stream);
        send(&a, b"x").unwrap();
        let reader = Arc::new(Waiter::new());
        b.watch(&reader, events::IN);
        assert_eq!(reader.ended(), None, "watching sees changes only");
        b.wait(&reader, events::IN);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));

        // Room made between the sender's try and its wait.
        let big = vec![1u8; DEFAULT_BUFFER];
        send(&a, &big).unwrap();
        let writer = Arc::new(Waiter::new());
        a.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), None, "full");
        recv(&b, DEFAULT_BUFFER).unwrap();
        let writer = Arc::new(Waiter::new());
        a.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), Some(WaitEnd::Woken), "room came first");

        // A reader does not wait for room at its peer.
        send(&a, b"y").unwrap();
        let reader = Arc::new(Waiter::new());
        a.watch(&reader, events::IN);
        recv(&b, 1).unwrap();
        assert_eq!(reader.ended(), None, "room made for a's sends");
        send(&b, b"z").unwrap();
        assert_eq!(reader.ended(), Some(WaitEnd::Woken), "data for a");

        // A peer closed first.
        drop(a);
        let reader = Arc::new(Waiter::new());
        b.wait(&reader, events::IN);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken), "end of file");

        // An unconnected datagram socket waits for room at its target, not
        // at once for the room `poll` reports with no peer.
        let lone = UnixSocket::new(SocketType::Datagram, CREDS);
        let writer = Arc::new(Waiter::new());
        lone.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), None);
    }

    #[test]
    fn a_connection_queued_after_an_accept_is_woken_at_once() {
        let mut names = Namespace::default();
        let listener = SocketHandle::new(UnixSocket::new(SocketType::Stream, CREDS));
        let address = abstract_address(b"room");
        listener
            .socket()
            .bind(&mut names, Some(address.clone()))
            .unwrap();
        listener.listen(0).unwrap();
        let Lookup::Found(peer) = names.lookup(&address.name) else {
            panic!("bound");
        };
        let first = UnixSocket::new(SocketType::Stream, CREDS);
        first.connect(peer.clone(), address.clone()).unwrap();
        let second = UnixSocket::new(SocketType::Stream, CREDS);
        assert_eq!(
            second.connect(peer.clone(), address.clone()),
            Err(Errno::EAGAIN)
        );
        let connecting = Arc::new(Waiter::new());
        listener.wait_for_room(&connecting, &second, 1);
        assert_eq!(connecting.ended(), None, "backlog full");
        let _server = listener.accept().unwrap();
        assert_eq!(connecting.ended(), Some(WaitEnd::Woken));
        let connecting = Arc::new(Waiter::new());
        listener.wait_for_room(&connecting, &second, 1);
        assert_eq!(connecting.ended(), Some(WaitEnd::Woken), "accepted first");
    }

    #[test]
    fn datagram_and_seqpacket_writers_wait_for_their_message_size() {
        for kind in [SocketType::Datagram, SocketType::SeqPacket] {
            let (a, b) = UnixSocket::pair(kind, CREDS);
            b.set_buffer(false, 1);
            let limit = b.buffers().1;
            // Empty inbox accepts an oversized message at once.
            let oversized = Arc::new(Waiter::new());
            a.wait_for_write(&oversized, limit + 16);
            assert_eq!(oversized.ended(), Some(WaitEnd::Woken));

            // Queue a small message so remaining room is `limit - 10`.
            assert_eq!(a.send(&[1; 10], Vec::new(), None), Ok(10));
            // Exact remaining room wakes immediately.
            let fits = Arc::new(Waiter::new());
            a.wait_for_write(&fits, limit - 10);
            assert_eq!(fits.ended(), Some(WaitEnd::Woken));
            // One byte more than remaining room stays parked until receiver drains.
            let too_big = Arc::new(Waiter::new());
            a.wait_for_write(&too_big, limit - 9);
            assert_eq!(too_big.ended(), None);
            assert_eq!(
                a.send(&vec![2; limit - 9], Vec::new(), None),
                Err(Errno::EAGAIN)
            );
            // Draining wakes the parked sender.
            assert_eq!(b.recv(10, false).unwrap().data.len(), 10);
            assert_eq!(too_big.ended(), Some(WaitEnd::Woken));

            // Peer shutdown(SHUT_RD) also wakes a parked sender immediately.
            assert_eq!(a.send(&[3; 10], Vec::new(), None), Ok(10));
            b.shutdown(Shutdown::Read);
            let shut = Arc::new(Waiter::new());
            a.wait_for_write(&shut, limit - 9);
            assert_eq!(shut.ended(), Some(WaitEnd::Woken));
        }

        // Stream sockets take partial writes, so 1 byte of remaining room suffices.
        let (sa, sb) = UnixSocket::pair(SocketType::Stream, CREDS);
        sb.set_buffer(false, 1);
        let limit = sb.buffers().1;
        assert_eq!(
            sa.send(&vec![1; limit - 1], Vec::new(), None),
            Ok(limit - 1)
        );
        let partial = Arc::new(Waiter::new());
        sa.wait_for_write(&partial, 100);
        assert_eq!(partial.ended(), Some(WaitEnd::Woken));
    }
}
