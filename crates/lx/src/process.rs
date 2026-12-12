//! A guest process: its address space and identity.

use crate::mm::AddressSpace;

/// A single-threaded guest process.
#[derive(Debug)]
pub struct Process {
    /// The address space.
    pub mm: AddressSpace,
    pid: u32,
    ppid: u32,
}

impl Process {
    /// Creates a process with the given address space and IDs. The runtime
    /// reports its own host IDs, so tools such as `ps` agree with the guest.
    pub fn new(mm: AddressSpace, pid: u32, ppid: u32) -> Self {
        Self { mm, pid, ppid }
    }

    /// The process ID (also the thread ID of its only thread).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The parent's process ID.
    pub fn ppid(&self) -> u32 {
        self.ppid
    }
}
