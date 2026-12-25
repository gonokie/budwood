//! System calls for the libraries a device's vendor supplies.
//!
//! Such a library talks to its kernel driver. budwood's libraries make
//! system calls that Linux does not have, and the runtime answers them.

use std::fmt;
use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::{FdTable, OpenFile};
use crate::gralloc::{Buffer, HEADER_SIZE};
use crate::layout::{HOST_PAGE_SIZE, align_up};
use crate::mm::{AddressSpace, Placement};
use crate::shared::{HostMapping, SharedFile as _};
use crate::syscall::gralloc::buffer_at;
use crate::vma::Prot;

/// The first call's number: past every one of Linux's, and of
/// [`crate::syscall::gralloc`]'s.
pub const FIRST: u32 = 0x6278_0000;
/// How many there may be.
pub const COUNT: u32 = 0x1_0000;

/// What answers the calls.
pub trait Vendor: Send + Sync + fmt::Debug {
    /// Starts to answer a process, at its first call. What this gives is
    /// dropped when the process exits or runs another program. A forked
    /// child starts anew.
    fn connect(&self) -> Box<dyn VendorProcess>;
}

/// What answers one process's calls.
pub trait VendorProcess: Send + fmt::Debug {
    /// Does the call numbered [`FIRST`]` + number`, and gives what it
    /// returns.
    fn call(&mut self, caller: Caller<'_>, number: u32, args: [u64; 6]) -> Answer;

    /// Finishes a call whose [`Later::finishes`], and gives what it returns.
    /// `value` is what [`Later::run`] gave.
    fn finish(&mut self, _caller: Caller<'_>, value: u64) -> u64 {
        value
    }
}

/// What a call gives.
#[derive(Debug)]
pub enum Answer {
    /// This, now.
    Now(u64),
    /// What this gives, once it has waited.
    Later(Arc<dyn Later>),
}

/// The last part of a call, which waits for something and needs nothing of
/// the process's.
pub trait Later: Send + Sync + fmt::Debug {
    /// Waits, and gives what the call returns.
    fn run(&self) -> u64;

    /// Whether [`VendorProcess::finish`] is to finish the call after, with
    /// what this gives.
    fn finishes(&self) -> bool {
        false
    }

    /// The process whose threads, which may be running, are to leave the
    /// program for a moment after: to look at their memory anew, as it was
    /// written, or to stop.
    fn disturbs(&self) -> Option<u32> {
        None
    }
}

/// A [`Later`] for the runtime to run with the process unlocked.
#[derive(Debug, Clone)]
pub struct Rest(pub(crate) Arc<dyn Later>);

impl Rest {
    /// Waits, and gives what the call returns.
    pub fn run(&self) -> u64 {
        self.0.run()
    }

    /// Whether [`Process::finish_vendor_call`] is to finish the call after.
    ///
    /// [`Process::finish_vendor_call`]: crate::process::Process::finish_vendor_call
    pub fn finishes(&self) -> bool {
        self.0.finishes()
    }

    /// The process whose threads are to leave the program for a moment after.
    pub fn disturbs(&self) -> Option<u32> {
        self.0.disturbs()
    }
}

impl PartialEq for Rest {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Rest {}

/// A process that makes a call.
#[derive(Debug)]
pub struct Caller<'a> {
    /// Its memory.
    pub mm: &'a mut AddressSpace,
    pub(crate) fds: &'a FdTable,
}

impl Caller<'_> {
    /// Maps `size` bytes, in whole pages of the host's, that start as 0 and
    /// that the host has too. Gives where the process has them, and the
    /// host's own mapping, which lasts whatever the process does.
    pub fn share(&mut self, size: u64) -> Result<(u64, HostMapping), Errno> {
        let size = align_up(size, HOST_PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        // The GPU may use it, so it must be no file on a disk.
        let file = Arc::new(OpenFile::memory_object(b"vendor", size)?);
        let host = file.map_host(0, size, true)?;
        let anywhere = Placement::Hint(0);
        let at = self
            .mm
            .map_shared(anywhere, size, Prot::RW, file, 0, true)?;
        Ok((at, host))
    }

    /// The graphics buffer whose `native_handle_t` is at `handle`, and the
    /// host's own mapping of it from its first pixel on.
    pub fn buffer(&mut self, handle: u64) -> Option<(Buffer, HostMapping)> {
        let (buffer, file) = buffer_at(self.mm, self.fds, handle)?;
        let size = buffer.reserved_offset() - HEADER_SIZE;
        let host = file.map_host(HEADER_SIZE, size, true).ok()?;
        Some((buffer, host))
    }
}

/// The call numbered `number`, counted from [`FIRST`], if it is one.
pub(crate) fn call(number: u64) -> Option<u32> {
    let number = u32::try_from(number.checked_sub(FIRST.into())?).ok()?;
    (number < COUNT).then_some(number)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::fs::Description;
    use crate::gralloc::{Descriptor, format};
    use crate::process::Process;
    use crate::syscall::gralloc::{HANDLE_INTS, buffer_file};
    use crate::syscall::testing::process;
    use crate::syscall::{SyscallError, SyscallResult, name};

    /// Counts the processes it answers, and each one's calls.
    #[derive(Debug, Default)]
    struct Counting {
        connected: AtomicU32,
        gone: Arc<AtomicU32>,
    }

    #[derive(Debug)]
    struct Counted {
        calls: u64,
        gone: Arc<AtomicU32>,
    }

    impl Vendor for Counting {
        fn connect(&self) -> Box<dyn VendorProcess> {
            self.connected.fetch_add(1, Ordering::Relaxed);
            Box::new(Counted {
                calls: 0,
                gone: Arc::clone(&self.gone),
            })
        }
    }

    impl VendorProcess for Counted {
        fn call(&mut self, caller: Caller<'_>, number: u32, args: [u64; 6]) -> Answer {
            self.calls += 1;
            if number == 2 {
                return Answer::Later(Arc::new(Finished));
            }
            if number == 1 {
                return Answer::Later(Arc::new(Doubles(args[5])));
            }
            caller
                .mm
                .write_user(args[0], &number.to_le_bytes())
                .unwrap();
            Answer::Now(100 * self.calls + args[5])
        }

        fn finish(&mut self, caller: Caller<'_>, value: u64) -> u64 {
            let mut at = [0; 8];
            caller.mm.read_user(value, &mut at).unwrap();
            u64::from_le_bytes(at) + self.calls
        }
    }

    #[derive(Debug)]
    struct Doubles(u64);

    impl Later for Doubles {
        fn run(&self) -> u64 {
            2 * self.0
        }
    }

    /// Finished with what is at the start of the program's memory.
    #[derive(Debug)]
    struct Finished;

    impl Later for Finished {
        fn run(&self) -> u64 {
            START.load(Ordering::Relaxed)
        }

        fn finishes(&self) -> bool {
            true
        }
    }

    static START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    impl Drop for Counted {
        fn drop(&mut self) {
            self.gone.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn calls_reach_what_answers_the_process() {
        let (mut p, scratch) = process();
        let first = u64::from(FIRST);
        let args = [scratch, 0, 0, 0, 0, 7];
        assert!(matches!(
            p.syscall(first, args),
            Err(SyscallError::Unimplemented)
        ));
        let vendor = Arc::new(Counting::default());
        p.kernel().set_vendor(vendor.clone());
        assert_eq!(vendor.connected.load(Ordering::Relaxed), 0);
        for (number, value) in [(first, 107), (first + 0xffff, 207)] {
            match p.syscall(number, args) {
                Ok(SyscallResult::Return(returned)) => assert_eq!(returned, value),
                other => panic!("{other:?}"),
            }
        }
        let mut number = [0; 4];
        p.mm.read_user(scratch, &mut number).unwrap();
        assert_eq!(u32::from_le_bytes(number), 0xffff);
        assert_eq!(vendor.connected.load(Ordering::Relaxed), 1);
        // A child is another process.
        let mut child = p.fork_process(None, 0).unwrap();
        assert!(matches!(child.vendor_call(0, args), Some(Answer::Now(107))));
        assert_eq!(vendor.connected.load(Ordering::Relaxed), 2);
        // The rest of a call is the runtime's to do.
        let mut later = || match child.syscall(first + 1, args) {
            Ok(SyscallResult::Wait(rest)) => rest,
            other => panic!("{other:?}"),
        };
        let (one, other) = (later(), later());
        assert!(one == one.clone() && one != other);
        assert_eq!((one.run(), one.disturbs()), (14, None));
        assert!(!one.finishes());
        // And the end of some is the vendor's again: its fourth call.
        START.store(scratch, Ordering::Relaxed);
        child.mm.write_user(scratch, &50u64.to_le_bytes()).unwrap();
        let Ok(SyscallResult::Wait(rest)) = child.syscall(first + 2, args) else {
            panic!("it finishes later");
        };
        assert!(rest.finishes());
        let value = rest.run();
        assert_eq!(child.finish_vendor_call(value), 54);
        drop(child);
        assert_eq!(vendor.gone.load(Ordering::Relaxed), 1);
    }

    fn caller(p: &mut Process) -> Caller<'_> {
        Caller {
            mm: &mut p.mm,
            fds: &p.fds,
        }
    }

    /// The number at `at` in the host's mapping.
    fn cell(host: &HostMapping, at: usize) -> &AtomicU32 {
        assert!(at + 4 <= host.len());
        // SAFETY: it is in the mapping.
        let at = unsafe { host.base().as_ptr().add(at) };
        // SAFETY: it is aligned, and in the mapping, which outlives the
        // reference; every use of it here is atomic or the guest's.
        unsafe { AtomicU32::from_ptr(at.cast()) }
    }

    #[test]
    fn memory_is_shared_with_the_host() {
        let (mut p, _) = process();
        let (at, host) = caller(&mut p).share(HOST_PAGE_SIZE + 1).unwrap();
        assert_eq!(host.len() as u64, 2 * HOST_PAGE_SIZE);
        p.mm.write_user(at + 20, &7u32.to_le_bytes()).unwrap();
        assert_eq!(cell(&host, 20).load(Ordering::Relaxed), 7);
        cell(&host, 24).store(8, Ordering::Relaxed);
        let mut seen = [0; 8];
        p.mm.read_user(at + 24, &mut seen).unwrap();
        assert_eq!(seen, [8, 0, 0, 0, 0, 0, 0, 0]);
        // The host's stays when the program's goes.
        p.mm.unmap(at, 2 * HOST_PAGE_SIZE).unwrap();
        assert_eq!(cell(&host, 20).load(Ordering::Relaxed), 7);
        for none in [0, u64::MAX] {
            assert!(caller(&mut p).share(none).is_err());
        }
    }

    #[test]
    fn the_host_has_a_buffers_pixels() {
        let (mut p, scratch) = process();
        let descriptor = Descriptor {
            name: b"window".to_vec(),
            width: 100,
            height: 50,
            layers: 1,
            format: format::RGBA_8888,
            usage: 0x303,
            reserved: 10,
        };
        let buffer = Buffer::new(1, descriptor).unwrap();
        assert_eq!(buffer.row_size(), 400);
        let file = Arc::new(buffer_file(&buffer).unwrap());
        file.pwrite(&9u32.to_le_bytes(), HEADER_SIZE + 4).unwrap();
        let fd = p
            .fds
            .insert(Arc::new(Description::Host(Arc::clone(&file))), true);
        let fd = i32::try_from(fd.unwrap()).unwrap();
        let handle: Vec<u8> = [12, 1, 1, fd, HANDLE_INTS[0]]
            .iter()
            .flat_map(|word: &i32| word.to_le_bytes())
            .collect();
        p.mm.write_user(scratch, &handle).unwrap();
        let (found, host) = caller(&mut p).buffer(scratch).unwrap();
        assert_eq!(found, buffer);
        // Its rows, in whole pages, but not what the client reserved.
        assert_eq!(host.len() as u64, 2 * HOST_PAGE_SIZE);
        assert_eq!(cell(&host, 4).load(Ordering::Relaxed), 9);
        assert!(caller(&mut p).buffer(scratch + 4).is_none());
        // Another file is no buffer.
        let other = Arc::new(OpenFile::memfd(b"x", 0o600, 0).unwrap());
        let other = p.fds.insert(Arc::new(Description::Host(other)), true);
        let other = i32::try_from(other.unwrap()).unwrap();
        p.mm.write_user(scratch + 12, &other.to_le_bytes()).unwrap();
        assert!(caller(&mut p).buffer(scratch).is_none());
    }

    #[test]
    fn only_their_numbers_are_theirs() {
        assert_eq!(name(FIRST.into()), Some("budwood_vendor"));
        assert_eq!(name(u64::from(FIRST) - 1), None);
        assert_eq!(name(u64::from(FIRST) + u64::from(COUNT)), None);
        assert_eq!(call(1 << 32 | u64::from(FIRST)), None);
    }
}
