//! Files: guest path resolution, open files and the descriptor table.

pub(crate) mod access;
mod description;
mod epoll;
mod eventfd;
mod file;
mod ids;
pub(crate) mod inotify;
mod internet;
mod key_socket;
mod loopback;
mod owner;
mod path;
mod pidfd;
mod pipe;
pub(crate) mod record_lock;
mod route_socket;
mod socket;
mod socket_file;
mod table;
mod timerfd;
pub(crate) mod xattr;

pub(crate) use description::DEFAULT_POLLMASK;
pub use description::{Description, Object};
pub use epoll::{EPOLLET, EPOLLONESHOT, Epoll, earliest};
pub use eventfd::EventFd;
pub use inotify::Inotify;

/// Which host file: its device and inode.
pub(crate) type FileId = (u64, u64);

/// The host file `st` describes.
pub(crate) fn file_id(st: &libc::stat) -> FileId {
    (crate::platform::stat_fields(st).0, st.st_ino)
}
pub use crate::platform::no_links;
pub use file::{
    DirEntry, Listing, Lock, OpenFile, OpenFlags, STAT_SIZE, SYNCED, host_stat, linux_stat,
    stat_path, statx_of,
};
pub(crate) use file::{seal, unlinked_temp_file};
pub use ids::{IdMap, OVERFLOW_ID};
pub use internet::{InternetSocket, TCP_INFO_SIZE};
pub use key_socket::KeySocket;
pub(crate) use loopback::among_programs;
pub use loopback::{Loopback, OWN_V4, OWN_V6};
pub use owner::chown_path;
pub use path::{Follow, PATH_MAX, Resolved, Root, Tmpfs};
pub(crate) use pidfd::Ending;
pub(crate) use pipe::{CAPACITY as PIPE_CAPACITY, MAX_CAPACITY as MAX_PIPE_CAPACITY};
pub(crate) use pipe::{Fifo, Opening};
pub use pipe::{PIPE_BUF, PipeEnd, pipe};
pub use route_socket::{
    AF_NETLINK, IFREQ, RouteSocket, SIOCGIFCONF, ask_interface, asks_of_interface,
    interface_addresses,
};
pub use socket::{
    AF_UNIX, Address, Answers, DatagramService, Lookup, Name, Namespace, Peer, Received,
    SCM_MAX_FD, Shutdown, SocketType, StreamConnection, StreamService, Ucred, UnixSocket,
};
pub use socket_file::{Node, create_socket_file, socket_at};
pub use table::{FdTable, MAX_FDS, fd_arg};
pub use timerfd::{TimerFd, TimerSetting};
pub use xattr::set_label;

#[cfg(test)]
pub(crate) mod testing {
    use std::cell::Cell;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    thread_local! {
        /// How many syncs to stable storage this thread has made: what a
        /// test can see of a flush.
        pub(crate) static SYNCS: Cell<u32> = const { Cell::new(0) };
    }

    /// How many syncs this thread has made.
    pub(crate) fn syncs() -> u32 {
        SYNCS.get()
    }

    /// A uniquely named directory under the system temporary directory,
    /// removed with its contents on drop.
    #[derive(Debug)]
    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "lx-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir(&path).unwrap();
            // Canonical, so tests can compare against resolved host paths.
            Self(crate::platform::no_links(path.canonicalize().unwrap()))
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // Best effort: a leftover directory must not fail a test.
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
