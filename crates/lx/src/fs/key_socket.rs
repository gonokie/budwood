//! `PF_KEY` sockets, for what closing one does.
//!
//! On Linux a `PF_KEY` socket manages IPsec's security associations, and
//! closing one waits for an RCU grace period. Android's BPF code opens and
//! closes one for that wait alone (`synchronizeKernelRCU`), so that no
//! reader still sees a map it is about to read. lx's maps are read and
//! written under locks, with no grace period to wait for, so closing is
//! all a key socket does. Its messages are refused: the Mac's IPsec is
//! not Android's to manage.

use crate::errno::Errno;

use super::socket::next_ino;

/// A `PF_KEY_V2` socket.
#[derive(Debug)]
pub struct KeySocket {
    ino: u64,
}

impl KeySocket {
    /// A new socket.
    pub fn new() -> Self {
        Self { ino: next_ino() }
    }

    /// Its inode number, from the same count as other sockets'.
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// Sending or receiving a key management message: refused.
    pub fn message(&self) -> Result<usize, Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

impl Default for KeySocket {
    fn default() -> Self {
        Self::new()
    }
}
