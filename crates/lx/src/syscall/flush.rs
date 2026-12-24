//! Writing files to stable storage, away from the process.
//!
//! It takes milliseconds, in which the program's other threads must go on.
//! So a call that flushes only finds what to flush, and the runtime does it
//! with the process unlocked. The files stay open until then, whatever
//! closes them.

use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::OpenFile;
use crate::shared::Window;

/// One thing to flush.
#[derive(Debug, Clone)]
pub(super) enum Dirty {
    /// A file.
    File(Arc<OpenFile>),
    /// A file, unless it is of a kind that cannot be flushed.
    FileIfAny(Arc<OpenFile>),
    /// The part of a file that is mapped here, and the file.
    Window(Arc<Window>),
}

impl Dirty {
    fn flush(&self) -> Result<(), Errno> {
        match self {
            Self::File(file) => file.sync(),
            Self::FileIfAny(file) => match file.sync() {
                Err(Errno::EINVAL) => Ok(()),
                result => result,
            },
            Self::Window(window) => window.sync(),
        }
    }
}

impl PartialEq for Dirty {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::File(a), Self::File(b)) | (Self::FileIfAny(a), Self::FileIfAny(b)) => {
                Arc::ptr_eq(a, b)
            }
            (Self::Window(a), Self::Window(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for Dirty {}

/// The last part of a call, which waits for the disk and needs no lock.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Flush {
    dirty: Vec<Dirty>,
    /// What the call returns once all is flushed.
    then: u64,
}

impl Flush {
    pub(super) fn new(dirty: Vec<Dirty>, then: u64) -> Self {
        Self { dirty, then }
    }

    /// Flushes, and gives what the call returns: the first error, if any.
    pub fn run(&self) -> u64 {
        match self.dirty.iter().try_for_each(Dirty::flush) {
            Ok(()) => self.then,
            Err(errno) => errno.as_syscall_return(),
        }
    }
}
