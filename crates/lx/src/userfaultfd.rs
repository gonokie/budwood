//! `userfaultfd` objects: a process takes over the page faults on missing
//! pages in ranges it registers, as `userfaultfd(2)` describes. ART's
//! concurrent compacting collector moves the heap's pages away and
//! fills them back in on demand this way.
//!
//! A fault on a missing page in a registered range does one of two things.
//! With `UFFD_FEATURE_SIGBUS` the faulting thread gets `SIGBUS`, and its
//! handler fills the page in; that is the mode ART uses. Otherwise the
//! thread waits, and a message about the fault is queued for `read`, until
//! `UFFDIO_COPY`, `UFFDIO_ZEROPAGE` or `UFFDIO_WAKE` wakes it to try again.
//!
//! Which ranges are registered is recorded in their VMAs, as on Linux: see
//! [`Registration`]. A VMA refers to its context weakly, so when the last
//! descriptor closes, its ranges are registered no more.
//!
//! A system call that touches a missing page fails with `EFAULT`, as with
//! `UFFD_USER_MODE_ONLY` (which ART asks for); without that flag Linux
//! would make the call wait too.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::errno::Errno;
use crate::layout::{PAGE_SIZE, align_down};
use crate::wait::{WaitQueue, Waiter, events};

/// The only API version (`UFFD_API`).
pub const API: u64 = 0xaa;

/// `userfaultfd` flag: system calls touching missing pages fail with
/// `EFAULT` instead of waiting (`UFFD_USER_MODE_ONLY`).
pub const USER_MODE_ONLY: u32 = 1;

/// Optional features (`UFFD_FEATURE_*`).
pub mod feature {
    /// Faults raise `SIGBUS` instead of waiting.
    pub const SIGBUS: u64 = 1 << 7;
    /// Fault messages carry the faulting thread's id.
    pub const THREAD_ID: u64 = 1 << 8;
    /// Fault messages carry the exact address, not its page.
    pub const EXACT_ADDRESS: u64 = 1 << 11;
}

/// The features this implementation has.
pub const FEATURES: u64 = feature::SIGBUS | feature::THREAD_ID | feature::EXACT_ADDRESS;

/// The size of a `struct uffd_msg`.
pub const MESSAGE_SIZE: usize = 32;

/// `UFFD_EVENT_PAGEFAULT`.
const EVENT_PAGEFAULT: u8 = 0x12;
/// `UFFD_PAGEFAULT_FLAG_WRITE`.
const PAGEFAULT_FLAG_WRITE: u64 = 1;

/// A thread waiting for a page.
#[derive(Debug)]
struct Fault {
    waiter: Arc<Waiter>,
    page: u64,
    message: [u8; MESSAGE_SIZE],
    /// Whether `read` has returned the message.
    read: bool,
}

#[derive(Debug, Default)]
struct State {
    /// The features asked for, once `UFFDIO_API` has been called.
    features: Option<u64>,
    faults: Vec<Fault>,
    /// Readers waiting for fault messages.
    readers: WaitQueue,
}

impl State {
    /// Forgets the faults whose threads stopped waiting (a signal came):
    /// their messages are gone, as on Linux.
    fn prune(&mut self) {
        self.faults.retain(|fault| fault.waiter.ended().is_none());
    }
}

/// A userfaultfd context.
#[derive(Debug)]
pub struct Userfaultfd {
    state: Mutex<State>,
}

impl PartialEq for Userfaultfd {
    /// Contexts are equal only to themselves.
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Userfaultfd {}

impl Userfaultfd {
    /// A context, unusable until [`Userfaultfd::handshake`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `UFFDIO_API`: enables the `requested` features and returns all the
    /// features there are. Once only, and only for API version [`API`].
    pub fn handshake(&self, api: u64, requested: u64) -> Result<u64, Errno> {
        let mut state = self.lock();
        if api != API || requested & !FEATURES != 0 || state.features.is_some() {
            return Err(Errno::EINVAL);
        }
        state.features = Some(requested);
        Ok(FEATURES)
    }

    /// Whether [`Userfaultfd::handshake`] has been done.
    pub fn is_ready(&self) -> bool {
        self.lock().features.is_some()
    }

    /// Whether faults raise `SIGBUS` instead of waiting.
    pub fn raises_sigbus(&self) -> bool {
        self.lock()
            .features
            .is_some_and(|f| f & feature::SIGBUS != 0)
    }

    /// Queues a message for thread `tid`'s fault at `addr`, which `waiter`
    /// waits on until the page's range is woken.
    pub fn add_fault(&self, waiter: &Arc<Waiter>, addr: u64, write: bool, tid: u32) {
        let mut state = self.lock();
        let features = state.features.unwrap_or(0);
        let page = align_down(addr, PAGE_SIZE);
        let address = if features & feature::EXACT_ADDRESS != 0 {
            addr
        } else {
            page
        };
        let flags = if write { PAGEFAULT_FLAG_WRITE } else { 0 };
        let tid = if features & feature::THREAD_ID != 0 {
            tid
        } else {
            0
        };
        let mut message = [0; MESSAGE_SIZE];
        message[0] = EVENT_PAGEFAULT;
        message[8..16].copy_from_slice(&flags.to_le_bytes());
        message[16..24].copy_from_slice(&address.to_le_bytes());
        message[24..28].copy_from_slice(&tid.to_le_bytes());
        state.prune();
        state.faults.push(Fault {
            waiter: Arc::clone(waiter),
            page,
            message,
            read: false,
        });
        state.readers.notify(events::IN | events::RDNORM);
    }

    /// Wakes the threads waiting for pages in `start..end`.
    pub fn wake(&self, start: u64, end: u64) {
        self.lock().faults.retain(|fault| {
            let inside = (start..end).contains(&fault.page);
            if inside {
                fault.waiter.wake();
            }
            !inside
        });
    }

    /// Reads as many unread fault messages as fit in `buf`: `EAGAIN` if
    /// there are none, `EINVAL` before the handshake or if not even one
    /// fits.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut state = self.lock();
        if state.features.is_none() || buf.len() < MESSAGE_SIZE {
            return Err(Errno::EINVAL);
        }
        state.prune();
        let mut done = 0;
        for (fault, out) in state
            .faults
            .iter_mut()
            .filter(|fault| !fault.read)
            .zip(buf.as_chunks_mut::<MESSAGE_SIZE>().0)
        {
            *out = fault.message;
            fault.read = true;
            done += MESSAGE_SIZE;
        }
        if done == 0 {
            Err(Errno::EAGAIN)
        } else {
            Ok(done)
        }
    }

    /// Its readiness, as `poll` reports it: an error before the handshake
    /// and for a descriptor that is not `nonblocking`, since a fault may be
    /// woken before it is read.
    pub fn poll(&self, nonblocking: bool) -> u32 {
        let mut state = self.lock();
        if state.features.is_none() || !nonblocking {
            return events::ERR;
        }
        state.prune();
        if state.faults.iter().any(|fault| !fault.read) {
            events::IN | events::RDNORM
        } else {
            0
        }
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if a
    /// fault is already waiting to be read: the caller looked before
    /// queueing it, and a fault may have come in between.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut state = self.lock();
        state.readers.add(waiter, wanted);
        state.prune();
        if wanted & events::IN != 0 && state.faults.iter().any(|fault| !fault.read) {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.lock().readers.add(waiter, wanted);
    }
}

impl Drop for Userfaultfd {
    /// Its ranges are registered no more: the waiting threads try again.
    fn drop(&mut self) {
        for fault in &self.lock().faults {
            fault.waiter.wake();
        }
    }
}

/// The context a VMA is registered with, if any. It refers to the context
/// weakly: a closed context registers nothing.
#[derive(Debug, Clone, Default)]
pub struct Registration(Option<Weak<Userfaultfd>>);

impl Registration {
    /// Registered with `context`.
    pub fn to(context: &Arc<Userfaultfd>) -> Self {
        Self(Some(Arc::downgrade(context)))
    }

    /// The context, if it is still open.
    pub fn context(&self) -> Option<Arc<Userfaultfd>> {
        self.0.as_ref().and_then(Weak::upgrade)
    }

    /// Whether registered with `context`.
    pub fn is(&self, context: &Userfaultfd) -> bool {
        self.context()
            .is_some_and(|c| std::ptr::eq(Arc::as_ptr(&c), context))
    }
}

impl PartialEq for Registration {
    /// The same open context, or none: a closed one counts as none.
    fn eq(&self, other: &Self) -> bool {
        match (self.context(), other.context()) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
            _ => false,
        }
    }
}

impl Eq for Registration {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    fn ready(features: u64) -> Arc<Userfaultfd> {
        let uffd = Userfaultfd::new();
        assert_eq!(uffd.handshake(API, features), Ok(FEATURES));
        uffd
    }

    fn field(message: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(message[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn the_handshake_comes_first_and_once() {
        let uffd = Userfaultfd::new();
        assert!(!uffd.is_ready());
        assert_eq!(uffd.read(&mut [0; 64]), Err(Errno::EINVAL));
        assert_eq!(uffd.poll(true), events::ERR);
        assert_eq!(uffd.handshake(0xab, 0), Err(Errno::EINVAL), "API version");
        let unknown = 1 << 1;
        assert_eq!(uffd.handshake(API, unknown), Err(Errno::EINVAL));
        assert!(!uffd.is_ready(), "a refused handshake changes nothing");
        assert_eq!(uffd.handshake(API, 0), Ok(FEATURES));
        assert!(uffd.is_ready() && !uffd.raises_sigbus());
        assert_eq!(uffd.handshake(API, 0), Err(Errno::EINVAL), "twice");
        assert!(ready(feature::SIGBUS).raises_sigbus());
    }

    #[test]
    fn faults_are_read_once_and_woken_by_range() {
        let uffd = ready(0);
        let (a, b) = (Arc::new(Waiter::new()), Arc::new(Waiter::new()));
        let reader = Arc::new(Waiter::new());
        uffd.wait(&reader, events::IN);
        assert_eq!(uffd.poll(true), 0);
        uffd.add_fault(&a, 0x1_0123, true, 7);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));
        uffd.add_fault(&b, 0x5_0000, false, 8);
        assert_eq!(uffd.poll(true), events::IN | events::RDNORM);
        assert_eq!(uffd.poll(false), events::ERR, "poll needs O_NONBLOCK");
        // One fits; the other waits for the next read.
        let mut buf = [0; MESSAGE_SIZE + 8];
        assert_eq!(uffd.read(&mut buf), Ok(MESSAGE_SIZE));
        assert_eq!(buf[0], EVENT_PAGEFAULT);
        assert_eq!(field(&buf, 8), PAGEFAULT_FLAG_WRITE);
        assert_eq!(field(&buf, 16), 0x1_0000, "the page, without EXACT_ADDRESS");
        assert_eq!(field(&buf, 24), 0, "no thread id without THREAD_ID");
        let mut buf = [0; 2 * MESSAGE_SIZE];
        assert_eq!(uffd.read(&mut buf), Ok(MESSAGE_SIZE));
        assert_eq!(field(&buf, 8), 0, "a read");
        assert_eq!(uffd.read(&mut buf), Err(Errno::EAGAIN), "each is read once");
        assert_eq!(uffd.read(&mut [0; MESSAGE_SIZE - 1]), Err(Errno::EINVAL));
        uffd.wake(0x1_0000, 0x2_0000);
        assert_eq!((a.ended(), b.ended()), (Some(WaitEnd::Woken), None));
        uffd.wake(0x5_0000, 0x5_1000);
        assert_eq!(b.ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn features_shape_the_message() {
        let uffd = ready(feature::THREAD_ID | feature::EXACT_ADDRESS);
        uffd.add_fault(&Arc::new(Waiter::new()), 0x1_0123, false, 7);
        let mut buf = [0; MESSAGE_SIZE];
        assert_eq!(uffd.read(&mut buf), Ok(MESSAGE_SIZE));
        assert_eq!((field(&buf, 16), field(&buf, 24)), (0x1_0123, 7));
    }

    #[test]
    fn interrupted_faults_vanish_and_closing_wakes_the_rest() {
        let uffd = ready(0);
        let (gone, stays) = (Arc::new(Waiter::new()), Arc::new(Waiter::new()));
        uffd.add_fault(&gone, 0x1_0000, false, 1);
        uffd.add_fault(&stays, 0x2_0000, false, 2);
        gone.interrupt();
        let mut buf = [0; 2 * MESSAGE_SIZE];
        assert_eq!(
            uffd.read(&mut buf),
            Ok(MESSAGE_SIZE),
            "the signalled one is gone"
        );
        assert_eq!(field(&buf, 16), 0x2_0000);
        drop(uffd);
        assert_eq!(stays.ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn registrations_lapse_when_the_context_closes() {
        let uffd = ready(0);
        let other = ready(0);
        let registered = Registration::to(&uffd);
        assert!(registered.is(&uffd) && !registered.is(&other));
        assert_eq!(registered, Registration::to(&uffd));
        assert_ne!(registered, Registration::to(&other));
        assert_ne!(registered, Registration::default());
        drop(uffd);
        assert!(registered.context().is_none());
        assert_eq!(registered, Registration::default(), "closed is none");
    }

    #[test]
    fn a_reader_queued_after_a_fault_is_woken_at_once() {
        let uffd = ready(0);
        let reader = Arc::new(Waiter::new());
        uffd.wait(&reader, events::IN);
        assert_eq!(reader.ended(), None, "no fault yet");
        let reader = Arc::new(Waiter::new());
        uffd.add_fault(&Arc::new(Waiter::new()), 0x1_0000, false, 7);
        uffd.watch(&reader, events::IN);
        assert_eq!(reader.ended(), None, "watching sees changes only");
        uffd.wait(&reader, events::OUT);
        assert_eq!(reader.ended(), None, "not what it waits for");
        uffd.wait(&reader, events::IN);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken), "the fault came first");
    }
}
