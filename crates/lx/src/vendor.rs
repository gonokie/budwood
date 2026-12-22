//! System calls for the libraries a device's vendor supplies.
//!
//! Such a library talks to its kernel driver. budwood's libraries make
//! system calls that Linux does not have, and the runtime answers them.

use std::fmt;

use crate::mm::AddressSpace;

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
    fn call(&mut self, mm: &mut AddressSpace, number: u32, args: [u64; 6]) -> u64;
}

/// The call numbered `number`, counted from [`FIRST`], if it is one.
pub(crate) fn call(number: u64) -> Option<u32> {
    let number = u32::try_from(number.checked_sub(FIRST.into())?).ok()?;
    (number < COUNT).then_some(number)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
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
        fn call(&mut self, mm: &mut AddressSpace, number: u32, args: [u64; 6]) -> u64 {
            self.calls += 1;
            mm.write_user(args[0], &number.to_le_bytes()).unwrap();
            100 * self.calls + args[5]
        }
    }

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
        assert_eq!(child.vendor_call(0, args), Some(107));
        assert_eq!(vendor.connected.load(Ordering::Relaxed), 2);
        drop(child);
        assert_eq!(vendor.gone.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn only_their_numbers_are_theirs() {
        assert_eq!(name(FIRST.into()), Some("budwood_vendor"));
        assert_eq!(name(u64::from(FIRST) - 1), None);
        assert_eq!(name(u64::from(FIRST) + u64::from(COUNT)), None);
        assert_eq!(call(1 << 32 | u64::from(FIRST)), None);
    }
}
