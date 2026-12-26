//! What a file descriptor refers to: an open host file, or an object the
//! runtime implements itself (a pipe end, an eventfd, a timerfd, an epoll
//! instance, a Unix socket, a userfaultfd, a Binder device).
//!
//! Runtime objects never block: an operation that would reports `EAGAIN`,
//! and the system call layer either returns that (`O_NONBLOCK`) or waits on
//! the object with [`Description::wait`] and tries again.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use super::epoll::Epoll;
use super::eventfd::EventFd;
use super::file::{OpenFile, OpenFlags, STAT_SIZE};
use super::ids::IdMap;
use super::inotify::Inotify;
use super::internet::InternetSocket;
use super::pidfd::Ending;
use super::pipe::PipeEnd;
use super::socket::{SocketHandle, UnixSocket};
use super::timerfd::TimerFd;
use crate::binder::Binder;
use crate::cgroup::ControlFile;
use crate::errno::Errno;
use crate::network::own_addresses;
use crate::selinux::{AttrFile, ContextQuery};
use crate::userfaultfd::Userfaultfd;
use crate::wait::{Waiter, events};

/// An open file description, shared by duplicated descriptors.
#[derive(Debug)]
pub enum Description {
    /// A host file.
    Host(Arc<OpenFile>),
    /// An object the runtime implements.
    Object {
        /// The object.
        object: Object,
        /// Its status flags (`F_GETFL`).
        status: Mutex<u32>,
    },
}

/// The objects the runtime implements.
#[derive(Debug)]
pub enum Object {
    /// One end of a pipe.
    Pipe(PipeEnd),
    /// An eventfd.
    EventFd(EventFd),
    /// An inotify instance, which the kernel also holds to tell it of
    /// changes.
    Inotify(Arc<Inotify>),
    /// A timerfd.
    Timer(TimerFd),
    /// A process (`pidfd_open`).
    Pid(Arc<Ending>),
    /// An epoll instance.
    Epoll(Epoll),
    /// A Unix domain socket.
    Socket(SocketHandle),
    /// A TCP or UDP socket.
    Internet(Box<InternetSocket>),
    /// A userfaultfd.
    Userfaultfd(Arc<Userfaultfd>),
    /// An open Binder device.
    Binder(Binder),
    /// An open `/proc/<pid>/attr/<name>` file.
    Attr(AttrFile),
    /// An open selinuxfs `context` file.
    Context(ContextQuery),
    /// A BPF map or program.
    Bpf(crate::bpf::Object),
    /// A `PF_KEY` socket.
    KeySocket(super::KeySocket),
    /// A netlink socket for routes.
    Route(super::RouteSocket),
    /// A control group's file.
    Cgroup(ControlFile),
    /// An open input device.
    Input(crate::input::Handle),
    /// The `/dev/fuse` of a program that keeps a file system.
    Fuse(crate::fuse::Device),
    /// The heap that buffers devices share are allocated from.
    DmaHeap,
}

/// `S_IFIFO`.
const S_IFIFO: u32 = 0o010_000;
/// `S_IFSOCK`.
const S_IFSOCK: u32 = 0o140_000;
/// `S_IFCHR`.
const S_IFCHR: u32 = 0o020_000;
/// `S_IFREG`.
const S_IFREG: u32 = 0o100_000;

/// The status flags a [`Description::special`] file keeps from its open.
const SPECIAL_FLAGS: u32 = OpenFlags::ACCMODE | OpenFlags::NONBLOCK;

/// `DEFAULT_POLLMASK`: a file that is always ready, as Linux's are.
pub(crate) const DEFAULT_POLLMASK: u32 = {
    use crate::wait::events;
    events::IN | events::OUT | events::RDNORM | events::WRNORM
};

impl From<OpenFile> for Description {
    fn from(file: OpenFile) -> Self {
        Self::Host(Arc::new(file))
    }
}

impl Description {
    /// A pipe end, open for reading or writing as the end is, with
    /// `O_NONBLOCK` from `flags`.
    pub fn pipe(end: PipeEnd, flags: u32) -> Self {
        let access = if end.is_write_end() {
            OpenFlags::WRONLY
        } else {
            OpenFlags::RDONLY
        };
        Self::object(Object::Pipe(end), access | flags & OpenFlags::NONBLOCK)
    }

    /// An end of a named pipe, whose file was opened as it is to be.
    pub(crate) fn fifo(end: PipeEnd) -> Self {
        let status = end.file().map_or(0, |file| file.status_flags());
        Self::object(Object::Pipe(end), status)
    }

    /// An inotify instance, with `O_NONBLOCK` from `flags`.
    pub fn inotify(inotify: Arc<Inotify>, flags: u32) -> Self {
        Self::object(
            Object::Inotify(inotify),
            OpenFlags::RDONLY | flags & OpenFlags::NONBLOCK,
        )
    }

    /// An eventfd, with `O_NONBLOCK` from `flags`.
    pub fn eventfd(eventfd: EventFd, flags: u32) -> Self {
        Self::object(
            Object::EventFd(eventfd),
            OpenFlags::RDWR | flags & OpenFlags::NONBLOCK,
        )
    }

    /// A timerfd, with `O_NONBLOCK` from `flags`.
    pub fn timer(timer: TimerFd, flags: u32) -> Self {
        Self::object(
            Object::Timer(timer),
            OpenFlags::RDWR | flags & OpenFlags::NONBLOCK,
        )
    }

    /// A process, with `O_NONBLOCK` from `flags`.
    pub(crate) fn pid(ending: Arc<Ending>, flags: u32) -> Self {
        Self::object(
            Object::Pid(ending),
            OpenFlags::RDWR + (flags & OpenFlags::NONBLOCK),
        )
    }

    /// A userfaultfd, read-only as on Linux, with `O_NONBLOCK` from
    /// `flags`.
    pub fn userfaultfd(uffd: Arc<Userfaultfd>, flags: u32) -> Self {
        Self::object(
            Object::Userfaultfd(uffd),
            OpenFlags::RDONLY | flags & OpenFlags::NONBLOCK,
        )
    }

    /// An open Binder device, with `O_NONBLOCK` from `flags`.
    pub fn binder(binder: Binder, flags: u32) -> Self {
        Self::object(
            Object::Binder(binder),
            OpenFlags::RDWR | flags & OpenFlags::NONBLOCK,
        )
    }

    /// An open input device, as `flags` says.
    pub fn input(device: crate::input::Handle, flags: u32) -> Self {
        Self::object(Object::Input(device), flags & SPECIAL_FLAGS)
    }

    /// The open `/dev/fuse` of a program that keeps a file system.
    pub fn fuse(device: crate::fuse::Device) -> Self {
        Self::object(Object::Fuse(device), OpenFlags::RDWR)
    }

    /// Whether each write to it is a message, which must come whole.
    pub(crate) fn takes_messages(&self) -> bool {
        matches!(self.object_ref(), Some(Object::Fuse(_)))
    }

    /// A file the runtime makes on the fly, such as a thread's SELinux
    /// context, open as `flags` says.
    pub fn special(object: Object, flags: u32) -> Self {
        Self::object(object, flags & SPECIAL_FLAGS)
    }

    /// A BPF map or program, open for `access` (`O_RDONLY`, `O_WRONLY` or
    /// `O_RDWR`), as `BPF_OBJ_GET` opens a map for reading or writing
    /// alone.
    pub fn bpf(object: crate::bpf::Object, access: u32) -> Self {
        Self::object(Object::Bpf(object), access & OpenFlags::ACCMODE)
    }

    /// An epoll instance.
    pub fn epoll(epoll: Epoll) -> Self {
        Self::object(Object::Epoll(epoll), OpenFlags::RDWR)
    }

    /// A socket, with `O_NONBLOCK` from `flags`.
    pub fn socket(socket: Arc<UnixSocket>, flags: u32) -> Self {
        Self::object(
            Object::Socket(SocketHandle::new(socket)),
            OpenFlags::RDWR | flags & OpenFlags::NONBLOCK,
        )
    }

    /// A TCP or UDP socket, with `O_NONBLOCK` from `flags`.
    pub fn internet(socket: InternetSocket, flags: u32) -> Self {
        Self::object(
            Object::Internet(Box::new(socket)),
            OpenFlags::RDWR + (flags & OpenFlags::NONBLOCK),
        )
    }

    /// A `PF_KEY` socket, with `O_NONBLOCK` from `flags`.
    pub fn key_socket(flags: u32) -> Self {
        Self::object(
            Object::KeySocket(super::KeySocket::new()),
            OpenFlags::RDWR | flags & OpenFlags::NONBLOCK,
        )
    }

    /// A netlink socket for routes, of process `pid`, with `O_NONBLOCK` from
    /// `flags`.
    pub fn route_socket(pid: u32, flags: u32) -> Self {
        Self::object(
            Object::Route(super::RouteSocket::new(pid)),
            OpenFlags::RDWR + (flags & OpenFlags::NONBLOCK),
        )
    }

    /// The socket, if it is one.
    pub fn as_socket(&self) -> Option<&Arc<UnixSocket>> {
        match self.object_ref() {
            Some(Object::Socket(handle)) => Some(handle.socket()),
            _ => None,
        }
    }

    /// The TCP or UDP socket, if it is one.
    pub fn as_internet(&self) -> Option<&InternetSocket> {
        match self.object_ref() {
            Some(Object::Internet(socket)) => Some(socket),
            _ => None,
        }
    }

    /// The netlink socket, if it is one.
    pub fn as_route(&self) -> Option<&super::RouteSocket> {
        match self.object_ref() {
            Some(Object::Route(socket)) => Some(socket),
            _ => None,
        }
    }

    /// Whether it is a socket that messages can go through.
    pub fn is_socket(&self) -> bool {
        self.as_socket().is_some() || self.as_internet().is_some() || self.as_route().is_some()
    }

    /// The runtime object, if it is one.
    pub fn object_ref(&self) -> Option<&Object> {
        match self {
            Self::Host(_) => None,
            Self::Object { object, .. } => Some(object),
        }
    }

    fn object(object: Object, status: u32) -> Self {
        Self::Object {
            object,
            status: Mutex::new(status),
        }
    }

    /// The host file, if it is one.
    pub fn host(&self) -> Option<&Arc<OpenFile>> {
        match self {
            Self::Host(file) => Some(file),
            Self::Object { .. } => None,
        }
    }

    /// The host file, or the one that names the pipe this is.
    pub fn file(&self) -> Option<&Arc<OpenFile>> {
        match self.object_ref() {
            Some(Object::Pipe(end)) => end.file(),
            _ => self.host(),
        }
    }

    /// The host file, or `errno` for a runtime object.
    pub fn host_or(&self, errno: Errno) -> Result<&Arc<OpenFile>, Errno> {
        self.host().ok_or(errno)
    }

    /// What `/proc/self/fd/N` links to: the path, or Linux's name for an
    /// object without one.
    pub fn path(&self) -> Vec<u8> {
        match self {
            Self::Host(file) => file.path().to_vec(),
            Self::Object { object, .. } => match object {
                Object::Pipe(end) => match end.file() {
                    Some(file) => file.path().to_vec(),
                    None => format!("pipe:[{}]", end.ino()).into_bytes(),
                },
                Object::EventFd(_) => b"anon_inode:[eventfd]".to_vec(),
                Object::Inotify(_) => b"anon_inode:inotify".to_vec(),
                Object::Timer(_) => b"anon_inode:[timerfd]".to_vec(),
                Object::Pid(_) => b"anon_inode:[pidfd]".to_vec(),
                Object::Epoll(_) => b"anon_inode:[eventpoll]".to_vec(),
                Object::Userfaultfd(_) => b"anon_inode:[userfaultfd]".to_vec(),
                Object::Socket(socket) => format!("socket:[{}]", socket.ino()).into_bytes(),
                Object::Internet(socket) => format!("socket:[{}]", socket.ino()).into_bytes(),
                Object::Binder(binder) => binder.path().to_vec(),
                Object::Input(device) => device.path().to_vec(),
                Object::Fuse(_) => b"/dev/fuse".to_vec(),
                Object::DmaHeap => crate::syscall::DMA_HEAP.to_vec(),
                Object::Attr(attr) => attr.path().to_vec(),
                Object::Cgroup(file) => file.path().to_vec(),
                Object::Context(_) => b"/sys/fs/selinux/context".to_vec(),
                Object::Bpf(object) => object.path().to_vec(),
                Object::Route(socket) => format!("socket:[{}]", socket.ino()).into_bytes(),
                Object::KeySocket(socket) => format!("socket:[{}]", socket.ino()).into_bytes(),
            },
        }
    }

    fn status(status: &Mutex<u32>) -> MutexGuard<'_, u32> {
        // A plain value, valid even if a holder panicked.
        status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The Linux status flags (`F_GETFL`).
    pub fn status_flags(&self) -> u32 {
        match self {
            Self::Host(file) => file.status_flags(),
            Self::Object { status, .. } => *Self::status(status),
        }
    }

    /// Changes the settable status flags (`F_SETFL`).
    pub fn set_status_flags(&self, flags: u32) -> Result<(), Errno> {
        match self {
            Self::Host(file) => file.set_status_flags(flags),
            Self::Object { status, .. } => {
                let mut status = Self::status(status);
                *status = *status & !OpenFlags::SETTABLE | flags & OpenFlags::SETTABLE;
                Ok(())
            }
        }
    }

    /// Whether operations that would block fail with `EAGAIN` instead.
    pub fn is_nonblocking(&self) -> bool {
        OpenFlags(self.status_flags()).has(OpenFlags::NONBLOCK)
    }

    /// The metadata as a Linux `struct stat`, with owners shown through
    /// `ids`. Runtime objects belong to the user running the runtime.
    pub fn stat(&self, ids: IdMap) -> Result<[u8; STAT_SIZE], Errno> {
        if let Some(file) = self.file() {
            return file.stat(ids);
        }
        let Self::Object { object, .. } = self else {
            unreachable!("a host file is one");
        };
        // SAFETY: an all-zero `stat` is a valid value of this plain C struct.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        #[allow(clippy::useless_conversion)] // mode_t is u16 on macOS, u32 on Linux
        let to_mode = |bits: u32| libc::mode_t::try_from(bits).expect("fits");
        (st.st_mode, st.st_ino) = match object {
            Object::Pipe(end) => (to_mode(S_IFIFO + 0o600), end.ino()),
            // An anonymous inode has no file type bits.
            Object::EventFd(_)
            | Object::Inotify(_)
            | Object::Timer(_)
            | Object::Pid(_)
            | Object::Epoll(_)
            | Object::Userfaultfd(_)
            | Object::Bpf(_) => (0o600, 0),
            Object::Socket(socket) => (to_mode(S_IFSOCK + 0o777), socket.ino()),
            Object::Internet(socket) => (to_mode(S_IFSOCK + 0o777), socket.ino()),
            Object::Route(socket) => (to_mode(S_IFSOCK + 0o777), socket.ino()),
            Object::KeySocket(socket) => (to_mode(S_IFSOCK + 0o777), socket.ino()),
            // Android's `/dev/binder` and `/dev/fuse` are open to everyone.
            Object::Binder(_) | Object::Fuse(_) => (to_mode(S_IFCHR + 0o666), 0),
            Object::Input(_) => (to_mode(S_IFCHR + 0o660), 0),
            Object::DmaHeap => (to_mode(S_IFCHR + 0o444), 0),
            Object::Attr(_) | Object::Context(_) => (to_mode(S_IFREG + 0o666), 0),
            Object::Cgroup(_) => (to_mode(S_IFREG + 0o644), 0),
        };
        st.st_nlink = 1;
        // SAFETY: getuid cannot fail.
        st.st_uid = unsafe { libc::getuid() };
        // SAFETY: getgid cannot fail.
        st.st_gid = unsafe { libc::getgid() };
        st.st_blksize = 4096;
        Ok(super::file::linux_stat(&st, ids))
    }

    /// Reads into `buf`, from the file offset for a host file.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.check_access(false)?;
        match self {
            Self::Host(file) => file.read(buf),
            Self::Object { object, .. } => match object {
                Object::Pipe(end) => end.read(buf),
                Object::EventFd(eventfd) => eventfd.read(buf),
                Object::Inotify(inotify) => inotify.read(buf),
                Object::Timer(timer) => timer.read(buf),
                Object::Input(device) => device.read(buf),
                Object::Fuse(device) => device.read(buf),
                Object::Userfaultfd(uffd) => uffd.read(buf),
                Object::Epoll(_)
                | Object::Pid(_)
                | Object::Binder(_)
                | Object::Bpf(_)
                | Object::DmaHeap => Err(Errno::EINVAL),
                Object::KeySocket(socket) => socket.message(),
                Object::Attr(attr) => Ok(attr.read(buf)),
                Object::Cgroup(file) => file.read(buf),
                Object::Context(query) => Ok(query.read(buf)),
                // Descriptors that came with the bytes are dropped.
                Object::Socket(socket) => Ok(socket.recv(buf.len(), false)?.copy_to(buf)),
                Object::Internet(socket) => Ok(socket.recv(buf.len(), false)?.copy_to(buf)),
                Object::Route(socket) => Ok(socket.recv(buf.len(), false)?.copy_to(buf)),
            },
        }
    }

    /// Writes from `data`. An `atomic` write to a pipe goes in whole or not
    /// at all.
    pub fn write(&self, data: &[u8], atomic: bool) -> Result<usize, Errno> {
        self.check_access(true)?;
        match self {
            Self::Host(file) => file.write(data),
            Self::Object { object, .. } => match object {
                Object::Pipe(end) => end.write(data, atomic),
                Object::EventFd(eventfd) => eventfd.write(data),
                Object::Input(device) => device.write(data),
                Object::Fuse(device) => device.write(data),
                Object::Timer(_)
                | Object::Pid(_)
                | Object::Inotify(_)
                | Object::Epoll(_)
                | Object::Userfaultfd(_)
                | Object::Binder(_)
                | Object::DmaHeap
                | Object::Bpf(_) => Err(Errno::EINVAL),
                Object::Socket(socket) => socket.socket().send(data, Vec::new(), None),
                Object::Internet(socket) => socket.send(data, None),
                Object::Route(socket) => Ok(socket.send(data, &own_addresses()?)),
                Object::KeySocket(socket) => socket.message(),
                Object::Attr(attr) => attr.write(data),
                Object::Cgroup(file) => file.write(data),
                Object::Context(query) => query.write(data),
            },
        }
    }

    /// Whether it was opened for reading.
    pub fn is_readable(&self) -> bool {
        match self {
            Self::Host(file) => file.is_readable(),
            Self::Object { .. } => self.check_access(false).is_ok(),
        }
    }

    /// Whether it was opened for writing.
    pub fn is_writable(&self) -> bool {
        match self {
            Self::Host(file) => file.is_writable(),
            Self::Object { .. } => self.check_access(true).is_ok(),
        }
    }

    fn check_access(&self, write: bool) -> Result<(), Errno> {
        if self.host().is_some() {
            // The host file checks its own access mode.
            return Ok(());
        }
        let allowed = match self.status_flags() & OpenFlags::ACCMODE {
            OpenFlags::RDONLY => !write,
            OpenFlags::WRONLY => write,
            _ => true,
        };
        if allowed { Ok(()) } else { Err(Errno::EBADF) }
    }

    /// The readiness, as `poll` reports it. An epoll instance is readable
    /// when one of its entries is ready.
    pub fn poll(&self) -> u32 {
        match self {
            Self::Host(file) => file.poll(),
            Self::Object { object, .. } => match object {
                Object::Pipe(end) => end.poll(),
                Object::EventFd(eventfd) => eventfd.poll(),
                Object::Inotify(inotify) => inotify.poll(),
                Object::Timer(timer) => timer.poll(),
                Object::Pid(ending) => ending.poll(),
                Object::Epoll(epoll) => epoll.poll(),
                Object::Socket(socket) => socket.poll(),
                Object::Internet(socket) => socket.poll(),
                Object::Route(socket) => socket.poll(),
                Object::Userfaultfd(uffd) => uffd.poll(self.is_nonblocking()),
                Object::Binder(binder) => binder.poll(),
                Object::Input(device) => device.poll(),
                Object::Fuse(device) => device.poll(),
                Object::Cgroup(file) => file.poll(),
                Object::Attr(_)
                | Object::Context(_)
                | Object::Bpf(_)
                | Object::KeySocket(_)
                | Object::DmaHeap => DEFAULT_POLLMASK,
            },
        }
    }

    /// Wakes `waiter` when any of `events` may have happened, for the
    /// runtime's objects other than epoll instances: at once if one
    /// already has, since the caller looked before queueing it and another
    /// process may have changed the object in between. Nothing reports
    /// changes to host files or to what an epoll instance watches: see
    /// [`Description::changes_unseen`].
    pub fn wait(&self, waiter: &Arc<Waiter>, events: u32) {
        match self.object_ref() {
            Some(Object::Pipe(end)) => end.wait(waiter, events),
            Some(Object::EventFd(eventfd)) => eventfd.wait(waiter, events),
            Some(Object::Inotify(inotify)) => inotify.wait(waiter, events),
            Some(Object::Timer(timer)) => timer.wait(waiter, events),
            Some(Object::Pid(ending)) => ending.wait(waiter, events),
            Some(Object::Socket(socket)) => socket.wait(waiter, events),
            Some(Object::Internet(socket)) => socket.wait(waiter, events),
            Some(Object::Route(socket)) => socket.wait(waiter, events),
            Some(Object::Userfaultfd(uffd)) => uffd.wait(waiter, events),
            Some(Object::Binder(binder)) => binder.wait(waiter, events),
            Some(Object::Input(device)) => device.wait(waiter, events),
            Some(Object::Fuse(device)) => device.wait(waiter, events),
            Some(Object::Cgroup(file)) => file.wait(waiter, events),
            Some(Object::Epoll(_) | Object::Attr(_) | Object::Context(_))
            | Some(Object::Bpf(_) | Object::KeySocket(_) | Object::DmaHeap)
            | None => {}
        }
    }

    /// Like [`Description::wait`] for `events::OUT`, checking for at least
    /// `needed` bytes of room on a pipe write end or Unix socket peer so
    /// atomic writes and datagram/seqpacket sends do not wake early.
    pub fn wait_for_write(&self, waiter: &Arc<Waiter>, needed: usize) {
        match self.object_ref() {
            Some(Object::Pipe(end)) => end.wait_for_room(waiter, events::OUT, needed),
            Some(Object::Socket(socket)) => socket.wait_for_write(waiter, needed),
            _ => self.wait(waiter, events::OUT),
        }
    }

    /// Like [`Description::wait`], but wakes `waiter` only for changes from
    /// now on, not for what is ready already: for an edge-triggered epoll
    /// entry, which reports changes.
    pub fn watch(&self, waiter: &Arc<Waiter>, events: u32) {
        match self.object_ref() {
            Some(Object::Pipe(end)) => end.watch(waiter, events),
            Some(Object::EventFd(eventfd)) => eventfd.watch(waiter, events),
            Some(Object::Inotify(inotify)) => inotify.watch(waiter, events),
            Some(Object::Timer(timer)) => timer.watch(waiter, events),
            Some(Object::Pid(ending)) => ending.watch(waiter, events),
            Some(Object::Socket(socket)) => {
                socket.watch(waiter, events);
            }
            Some(Object::Internet(socket)) => socket.watch(waiter, events),
            Some(Object::Route(socket)) => socket.watch(waiter, events),
            Some(Object::Userfaultfd(uffd)) => uffd.watch(waiter, events),
            Some(Object::Binder(binder)) => binder.watch(waiter, events),
            Some(Object::Input(device)) => device.watch(waiter, events),
            Some(Object::Fuse(device)) => device.watch(waiter, events),
            Some(Object::Cgroup(file)) => file.watch(waiter, events),
            // Nothing it watches changes.
            None
            | Some(Object::KeySocket(_) | Object::Bpf(_) | Object::Context(_))
            | Some(Object::Attr(_) | Object::Epoll(_) | Object::DmaHeap) => {}
        }
    }

    /// Whether its readiness can change without [`Description::wait`]
    /// hearing of it, so that a waiter must look again from time to time:
    /// true of an epoll instance (polled itself, not through
    /// `epoll_wait`) and of host files other than regular files and
    /// directories, which are always ready.
    pub fn changes_unseen(&self) -> bool {
        match self {
            Self::Host(file) => !file.is_regular_or_directory(),
            Self::Object { object, .. } => matches!(object, Object::Epoll(_)),
        }
    }

    /// When a waiter must look again even if nothing woke it: when a timer
    /// next expires.
    pub fn next_instant(&self) -> Option<Instant> {
        match self.object_ref() {
            Some(Object::Timer(timer)) => timer.next_instant(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::socket::{SocketType, Ucred};

    #[test]
    fn socket_stat_reports_socket_mode() {
        let creds = Ucred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let desc = Description::socket(UnixSocket::new(SocketType::Stream, creds), 0);
        let st = desc.stat(IdMap::Identity).unwrap();
        let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
        assert_eq!(mode, S_IFSOCK | 0o777);
    }
}
