//! Reading much of a file at once, away from the process.
//!
//! The disk can take milliseconds, in which the program's other threads must
//! go on. So a call that reads much only checks its arguments, the runtime
//! reads with the process unlocked, and the call then puts what was read in
//! the program's memory.

use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::OpenFile;
use crate::process::Process;
use crate::vma::Access;

/// How much is read so: less takes no longer than unlocking the process
/// does, if it is in the host's cache, and more is more than a program's
/// call should have budwood hold.
const SIZES: std::ops::RangeInclusive<u64> = 16 << 10..=16 << 20;

/// A read for the runtime to do with the process unlocked.
#[derive(Debug, Clone)]
#[must_use]
pub struct Reading {
    file: Arc<OpenFile>,
    offset: u64,
    /// Where in the program's memory it goes, and how much.
    to: u64,
    len: u64,
}

impl Reading {
    /// Reads. Give [`Process::finish_reading`] what this gives.
    pub fn run(&self) -> Result<Vec<u8>, Errno> {
        let len = usize::try_from(self.len).map_err(|_| Errno::EINVAL)?;
        let mut bytes = vec![0; len];
        let read = self.file.pread(&mut bytes, self.offset)?;
        bytes.truncate(read);
        Ok(bytes)
    }
}

impl PartialEq for Reading {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.file, &other.file)
            && (self.offset, self.to, self.len) == (other.offset, other.to, other.len)
    }
}

impl Eq for Reading {}

impl Process {
    /// The read of `len` bytes at `offset` of `file` to `to`, if it is to be
    /// done with the process unlocked.
    pub(super) fn reading(
        &mut self,
        file: &Arc<OpenFile>,
        offset: u64,
        (to, len): (u64, u64),
    ) -> Option<Reading> {
        let fits = SIZES.contains(&len) && self.accessible_prefix(to, len, Access::Write) == len;
        fits.then(|| Reading {
            file: Arc::clone(file),
            offset,
            to,
            len,
        })
    }

    /// Puts what `reading` read in the program's memory, and gives what the
    /// call returns.
    pub fn finish_reading(&mut self, reading: &Reading, read: Result<Vec<u8>, Errno>) -> u64 {
        let finished = read.and_then(|bytes| {
            self.read_into(&[(reading.to, reading.len)], |chunk, at| {
                let rest = usize::try_from(at).ok().and_then(|at| bytes.get(at..));
                let rest = rest.unwrap_or_default();
                let len = chunk.len().min(rest.len());
                chunk[..len].copy_from_slice(&rest[..len]);
                Ok(len)
            })
        });
        finished.unwrap_or_else(Errno::as_syscall_return)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{process_with_file, ret};

    const BIG: u64 = 64 << 10;

    /// More than is read without the process.
    const ROOM: u64 = 17 << 20;

    fn room(p: &mut Process) -> u64 {
        let args = [0, ROOM, 3, 0x22, u64::MAX, 0];
        match p.syscall(nr::MMAP, args) {
            Ok(SyscallResult::Return(at)) => at,
            other => panic!("{other:?}"),
        }
    }

    fn reading(p: &mut Process, args: [u64; 4]) -> Reading {
        let [fd, to, len, offset] = args;
        match p.syscall(nr::PREAD64, [fd, to, len, offset, 0, 0]) {
            Ok(SyscallResult::Read(reading)) => reading,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn much_is_read_without_the_process() {
        let contents: Vec<u8> = (0..BIG + 10).map(|i| (i % 251) as u8).collect();
        let (mut p, _, fd, _dir) = process_with_file(&contents);
        let to = room(&mut p);
        for (offset, len) in [(3, BIG), (20, BIG - 10), (BIG + 10, 0)] {
            let reading = reading(&mut p, [fd, to, BIG, offset]);
            // It is read even if the program closes the file meanwhile.
            let read = reading.run();
            assert_eq!(p.finish_reading(&reading, read), len);
            let mut got = vec![0; usize::try_from(len).unwrap()];
            p.mm.read_user(to, &mut got).unwrap();
            let from = usize::try_from(offset).unwrap();
            assert!(got == contents[from..from + got.len()], "from {offset}");
        }
        let one = reading(&mut p, [fd, to, BIG, 0]);
        assert_eq!(one, one.clone());
        for other in [[fd, to, BIG, 1], [fd, to + 1, BIG, 0], [fd, to, BIG - 1, 0]] {
            assert_ne!(one, reading(&mut p, other));
        }
    }

    #[test]
    fn little_and_too_much_are_read_at_once() {
        let (mut p, _, fd, _dir) = process_with_file(b"file");
        let to = room(&mut p);
        for len in [4, (16 << 10) - 1, (16 << 20) + 1] {
            assert_eq!(p.syscall(nr::PREAD64, [fd, to, len, 0, 0, 0]), ret(4));
        }
        let _ = reading(&mut p, [fd, to, 16 << 10, 0]);
        // As is what does not all fit.
        assert_eq!(p.syscall(nr::MUNMAP, [to + BIG, 4096, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::PREAD64, [fd, to, 2 * BIG, 0, 0, 0]), ret(4));
    }

    #[test]
    fn memory_that_goes_meanwhile_is_not_written() {
        let (mut p, _, fd, _dir) = process_with_file(&[7; 64 << 10]);
        let to = room(&mut p);
        let reading = reading(&mut p, [fd, to, BIG, 0]);
        let read = reading.run();
        assert_eq!(
            p.syscall(nr::MUNMAP, [to + 4096, ROOM - 4096, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(p.finish_reading(&reading, read.clone()), 4096);
        assert_eq!(p.syscall(nr::MUNMAP, [to, 4096, 0, 0, 0, 0]), ret(0));
        let fault = Errno::EFAULT.as_syscall_return();
        assert_eq!(p.finish_reading(&reading, read), fault);
        let failed = Err(Errno::EIO);
        let error = Errno::EIO.as_syscall_return();
        assert_eq!(p.finish_reading(&reading, failed), error);
    }
}
