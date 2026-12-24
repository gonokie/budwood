//! Emptying the drive's cache as budwood ends.
//!
//! A program's `fsync` only hands its data to the drive, in order
//! ([`lx::fs::OpenFile::sync`]). One `F_FULLFSYNC` makes certain of all that
//! was flushed to the same drive before.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

/// A directory on the drive.
static DRIVE: OnceLock<File> = OnceLock::new();

extern "C" fn settle() {
    if !lx::fs::SYNCED.load(Ordering::Relaxed) {
        return;
    }
    if let Some(drive) = DRIVE.get() {
        // Nobody is left to tell if it fails.
        // SAFETY: `F_FULLFSYNC` takes no argument.
        unsafe { libc::fcntl(drive.as_raw_fd(), libc::F_FULLFSYNC) };
    }
}

/// Has the drive that `directory` is on empty its cache when this process
/// exits, if a program flushed a file. A signal that kills it, such as
/// Control-C's, skips that.
pub fn at_exit(directory: &Path) {
    // Without it, the drive empties its cache in its own time.
    if let Ok(drive) = File::open(directory)
        && DRIVE.set(drive).is_ok()
    {
        // SAFETY: `settle` takes and returns nothing, and never unwinds.
        unsafe { libc::atexit(settle) };
    }
}
