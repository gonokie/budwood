//! A Binder process's receive buffer: allocations for what is sent to it,
//! first-fit, written through the host file the guest maps read-only.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::objects::Hold;
use crate::errno::Errno;
use crate::fs::OpenFile;

/// A process's receive buffer.
#[derive(Debug)]
pub(super) struct Buffer {
    file: Arc<OpenFile>,
    /// Its guest address.
    pub(super) guest: u64,
    size: u64,
    /// Its allocations, by offset.
    pub(super) used: BTreeMap<u64, Allocation>,
    /// Room left for one-way calls: half the buffer, as on Linux, so that
    /// a flood of them leaves room for calls that wait.
    pub(super) free_async: u64,
}

#[derive(Debug)]
pub(super) struct Allocation {
    pub(super) size: u64,
    /// For a one-way call: freeing it lets the node's next one through.
    pub(super) oneway: bool,
    /// The node a call went to.
    pub(super) node: Option<u64>,
    /// Received, so that the process may free it.
    pub(super) delivered: bool,
    /// The references the Binder objects in it hold, released with it.
    pub(super) holds: Vec<Hold>,
}

impl Buffer {
    pub(super) fn new(file: Arc<OpenFile>, guest: u64, size: u64) -> Self {
        Self {
            file,
            guest,
            size,
            used: BTreeMap::new(),
            free_async: size / 2,
        }
    }

    /// Allocates `len` bytes (at least 8, rounded up to 8): the first gap
    /// that fits, as an offset. `ENOSPC` if there is none, or if a one-way
    /// call would take more than its share.
    pub(super) fn alloc(&mut self, len: u64, oneway: bool) -> Result<u64, Errno> {
        let size = len
            .max(8)
            .checked_next_multiple_of(8)
            .ok_or(Errno::ENOSPC)?;
        if oneway && size > self.free_async {
            return Err(Errno::ENOSPC);
        }
        let mut start = 0;
        for (&offset, allocation) in &self.used {
            if offset - start >= size {
                break;
            }
            start = offset + allocation.size;
        }
        if self.size.checked_sub(start).is_none_or(|room| room < size) {
            return Err(Errno::ENOSPC);
        }
        if oneway {
            self.free_async -= size;
        }
        self.used.insert(
            start,
            Allocation {
                size,
                oneway,
                node: None,
                delivered: false,
                holds: Vec::new(),
            },
        );
        Ok(start)
    }

    /// Frees the delivered allocation at guest address `addr`, if there is
    /// one, and returns it.
    pub(super) fn free(&mut self, addr: u64) -> Option<Allocation> {
        let offset = addr.checked_sub(self.guest)?;
        if !self.used.get(&offset)?.delivered {
            return None;
        }
        self.unalloc(offset)
    }

    /// Frees the allocation at `offset`, delivered or not.
    pub(super) fn unalloc(&mut self, offset: u64) -> Option<Allocation> {
        let allocation = self.used.remove(&offset)?;
        if allocation.oneway {
            self.free_async += allocation.size;
        }
        Some(allocation)
    }

    /// Allocates room for `data` and copies it there: its offset.
    pub(super) fn put(&mut self, data: &[u8], oneway: bool) -> Result<u64, Errno> {
        let offset = self.alloc(data.len() as u64, oneway)?;
        if let Err(errno) = self.write(offset, data) {
            self.unalloc(offset);
            return Err(errno);
        }
        Ok(offset)
    }

    /// Writes `data` at `offset`.
    pub(super) fn write(&self, offset: u64, data: &[u8]) -> Result<(), Errno> {
        // Room was allocated: only a host out of space writes less.
        if self.file.pwrite(data, offset)? == data.len() {
            Ok(())
        } else {
            Err(Errno::ENOSPC)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_are_first_fit() {
        let file = Arc::new(OpenFile::shared_anonymous(64).unwrap());
        let mut buffer = Buffer::new(file, 0x1000, 64);
        assert_eq!(buffer.alloc(0, false), Ok(0), "at least eight bytes");
        assert_eq!(buffer.alloc(9, false), Ok(8), "rounded up");
        assert_eq!(buffer.alloc(40, false), Ok(24));
        assert_eq!(buffer.alloc(1, false), Err(Errno::ENOSPC));
        assert!(buffer.free(0x1008).is_none(), "not received");
        for allocation in buffer.used.values_mut() {
            allocation.delivered = true;
        }
        assert_eq!(buffer.free(0x1008).map(|a| a.size), Some(16));
        assert_eq!(buffer.free(0x1008).map(|a| a.size), None, "twice");
        assert_eq!(buffer.free(0x0fff).map(|a| a.size), None);
        assert_eq!(buffer.alloc(16, true), Ok(8));
        assert_eq!(buffer.free_async, 16);
        assert_eq!(buffer.alloc(u64::MAX, false), Err(Errno::ENOSPC));
        assert_eq!(
            buffer.alloc(17, true),
            Err(Errno::ENOSPC),
            "half for one-way calls"
        );
        buffer.used.get_mut(&8).unwrap().delivered = true;
        assert!(buffer.free(0x1008).is_some_and(|a| a.oneway));
        assert_eq!(buffer.free_async, 32);
    }
}
