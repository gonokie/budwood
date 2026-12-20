//! Waiting for descriptors: `ppoll`, and epoll (`epoll_create1`,
//! `epoll_ctl`, `epoll_pwait`, `epoll_pwait2`).
//!
//! A wait looks at its descriptors and returns what is ready. If nothing
//! is and there is time left, the thread sleeps on every object until one
//! changes, a timer among them expires, or the time runs out, and then
//! looks again: a wake can be spurious (another thread may read the data
//! first).
//!
//! Changes to host files other than regular files and directories (which
//! are always ready) are not reported, so a wait on one looks again every
//! [`RECHECK`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::thread::Block;
use super::{SysError, SyscallResult};
use crate::clock::Deadline;
use crate::errno::Errno;
use crate::fs::{Description, EPOLLET, Epoll, Object, earliest, fd_arg};
use crate::process::Process;
use crate::vma::Access;
use crate::wait::{WaitEnd, Waiter, events};

/// How often a wait on a host file looks again.
const RECHECK: Duration = Duration::from_millis(10);
/// The size of a `struct pollfd`.
const POLLFD_SIZE: u64 = 8;
/// The size of a `struct epoll_event` on arm64, which is not packed.
const EPOLL_EVENT_SIZE: u64 = 16;
/// Linux's cap on `epoll_wait`'s `maxevents`.
const EP_MAX_EVENTS: u64 = i32::MAX as u64 / EPOLL_EVENT_SIZE;
/// `epoll_ctl` operations.
const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;
/// `epoll_ctl` flags.
const EPOLLEXCLUSIVE: u32 = 1 << 28;
const EPOLLWAKEUP: u32 = 1 << 29;
/// The events `EPOLLEXCLUSIVE` may come with.
const EXCLUSIVE_OK: u32 =
    events::IN | events::OUT | events::ERR | events::HUP | EPOLLWAKEUP | EPOLLET | EPOLLEXCLUSIVE;

/// One `struct pollfd`: the descriptor and the events asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PollFd {
    fd: i32,
    events: u16,
}

/// A wait in progress, which a sleep may interrupt and a wake resumes.
#[derive(Debug, Clone)]
pub(super) struct Poll {
    kind: Kind,
    /// When the caller's timeout ends; `None` for never (including
    /// timeouts too long to represent).
    until: Option<Instant>,
}

#[derive(Debug, Clone)]
enum Kind {
    /// `ppoll` on the `pollfd` array at `addr`, which reports the time left
    /// at `timeout` (unless null).
    Fds {
        addr: u64,
        entries: Vec<PollFd>,
        timeout: u64,
    },
    /// `epoll_pwait` on `epoll`, into `max` events at `out`.
    Epoll {
        epoll: Arc<Description>,
        out: u64,
        max: usize,
    },
}

impl PartialEq for Poll {
    fn eq(&self, other: &Self) -> bool {
        self.until == other.until
            && match (&self.kind, &other.kind) {
                (
                    Kind::Fds {
                        addr: a,
                        entries: e,
                        timeout: t,
                    },
                    Kind::Fds {
                        addr,
                        entries,
                        timeout,
                    },
                ) => (a, e, t) == (addr, entries, timeout),
                (
                    Kind::Epoll {
                        epoll: e,
                        out: o,
                        max: m,
                    },
                    Kind::Epoll { epoll, out, max },
                ) => Arc::ptr_eq(e, epoll) && (o, m) == (out, max),
                _ => false,
            }
    }
}

impl Eq for Poll {}

/// The epoll instance a description is, or `EINVAL`.
fn epoll_of(file: &Description) -> Result<&Epoll, Errno> {
    match file.object_ref() {
        Some(Object::Epoll(epoll)) => Ok(epoll),
        _ => Err(Errno::EINVAL),
    }
}

/// Whether `until` has passed.
fn expired(until: Option<Instant>) -> bool {
    until.is_some_and(|until| Instant::now() >= until)
}

impl Process {
    /// `ppoll(fds, nfds, timeout, sigmask, sigsetsize)`.
    pub(super) fn sys_ppoll(
        &mut self,
        addr: u64,
        count: u64,
        timeout: u64,
        sigmask: u64,
    ) -> Result<SyscallResult, SysError> {
        if sigmask != 0 {
            return Err(SysError::Unsupported("ppoll with a signal mask".into()));
        }
        // Linux reads the timeout first.
        let until = if timeout == 0 {
            None
        } else {
            Deadline::After(self.read_timespec(timeout)?).instant()
        };
        if count > self.limits.open_files() {
            return Err(Errno::EINVAL.into());
        }
        let mut raw = vec![0u8; usize::try_from(count * POLLFD_SIZE).expect("small")];
        self.mm.read_user(addr, &mut raw)?;
        let entries = raw
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| PollFd {
                fd: i32::from_le_bytes(entry[..4].try_into().expect("4 bytes")),
                events: u16::from_le_bytes(entry[4..6].try_into().expect("2 bytes")),
            })
            .collect();
        self.poll(Poll {
            kind: Kind::Fds {
                addr,
                entries,
                timeout,
            },
            until,
        })
    }

    /// `epoll_create1(flags)`.
    pub(super) fn sys_epoll_create1(&mut self, flags: u64) -> Result<u64, SysError> {
        let cloexec = u64::from(crate::fs::OpenFlags::CLOEXEC);
        if flags & !cloexec != 0 {
            return Err(Errno::EINVAL.into());
        }
        let epoll = Arc::new(Description::epoll(Epoll::new()));
        Ok(self.fds.insert(epoll, flags != 0)? as u64)
    }

    /// `epoll_ctl(epfd, op, fd, event)`.
    pub(super) fn sys_epoll_ctl(
        &mut self,
        epfd: u64,
        op: u64,
        fd: u64,
        event: u64,
    ) -> Result<u64, SysError> {
        let (events, data) = if op == EPOLL_CTL_DEL {
            (0, 0)
        } else {
            let mut raw = [0u8; 16];
            self.mm.read_user(event, &mut raw)?;
            (
                u32::from_le_bytes(raw[..4].try_into().expect("4 bytes")),
                u64::from_le_bytes(raw[8..].try_into().expect("8 bytes")),
            )
        };
        let (epfd, fd) = (fd_arg(epfd)?, fd_arg(fd)?);
        let epoll_file = Arc::clone(self.fds.get(epfd)?);
        let target = Arc::clone(self.fds.get(fd)?);
        if let Some(host) = target.host() {
            // Linux cannot poll regular files and directories in epoll.
            if host.is_regular_or_directory() {
                return Err(Errno::EPERM.into());
            }
            return Err(SysError::Unsupported("epoll on a host file".into()));
        }
        let epoll = epoll_of(&epoll_file)?;
        if fd == epfd {
            return Err(Errno::EINVAL.into());
        }
        let nested = matches!(target.object_ref(), Some(Object::Epoll(_)));
        if events & EPOLLEXCLUSIVE != 0
            && (op == EPOLL_CTL_MOD
                || (op == EPOLL_CTL_ADD && (nested || events & !EXCLUSIVE_OK != 0)))
        {
            return Err(Errno::EINVAL.into());
        }
        if nested {
            return Err(SysError::Unsupported(
                "epoll instances watching others".into(),
            ));
        }
        // Without CAP_BLOCK_SUSPEND, Linux drops EPOLLWAKEUP; and as every
        // waiter is woken, EPOLLEXCLUSIVE only saves wakes.
        let events = events & !(EPOLLWAKEUP | EPOLLEXCLUSIVE);
        match op {
            EPOLL_CTL_ADD => epoll.add(fd, &target, events, data)?,
            EPOLL_CTL_DEL => epoll.remove(fd, &target)?,
            EPOLL_CTL_MOD => epoll.modify(fd, &target, events, data)?,
            _ => return Err(Errno::EINVAL.into()),
        }
        Ok(0)
    }

    /// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)`
    /// with `timeout` in milliseconds, negative for none; or `epoll_pwait2`,
    /// with `timeout` a `struct timespec`, null for none.
    pub(super) fn sys_epoll_pwait(
        &mut self,
        epfd: u64,
        out: u64,
        max: u64,
        timeout: Timeout,
        sigmask: u64,
    ) -> Result<SyscallResult, SysError> {
        if sigmask != 0 {
            return Err(SysError::Unsupported(
                "epoll_pwait with a signal mask".into(),
            ));
        }
        // `maxevents` is a C `int`.
        let max = u64::from((max & 0xffff_ffff) as u32);
        if max == 0 || max > EP_MAX_EVENTS {
            return Err(Errno::EINVAL.into());
        }
        self.mm
            .check_user(out, max * EPOLL_EVENT_SIZE, Access::Write)?;
        let epoll = Arc::clone(self.fds.get(fd_arg(epfd)?)?);
        epoll_of(&epoll)?;
        let until = match timeout {
            Timeout::Millis(ms) => {
                let ms = ((ms & 0xffff_ffff) as u32).cast_signed();
                u64::try_from(ms)
                    .ok()
                    .and_then(|ms| Deadline::After(Duration::from_millis(ms)).instant())
            }
            Timeout::Timespec(0) => None,
            Timeout::Timespec(addr) => Deadline::After(self.read_timespec(addr)?).instant(),
        };
        self.poll(Poll {
            kind: Kind::Epoll {
                epoll,
                out,
                max: usize::try_from(max).expect("at most EP_MAX_EVENTS"),
            },
            until,
        })
    }

    /// Looks at what `poll` waits for: returns what is ready, or 0 when the
    /// time is up, or else sleeps until something may have changed.
    pub(super) fn poll(&mut self, poll: Poll) -> Result<SyscallResult, SysError> {
        let ready = self.report_ready(&poll)?;
        if ready > 0 || expired(poll.until) {
            self.report_time_left(&poll);
            return Ok(SyscallResult::Return(ready));
        }
        if self.has_deliverable_signal() {
            return Ok(self.poll_interrupted(&poll));
        }
        let waiter = Arc::new(Waiter::new());
        let mut wake_by = poll.until;
        match &poll.kind {
            Kind::Fds { entries, .. } => {
                for entry in entries.iter().filter(|entry| entry.fd >= 0) {
                    let Ok(file) = self.fds.get(entry_fd(entry)) else {
                        continue;
                    };
                    file.wait(&waiter, u32::from(entry.events) | events::ERR | events::HUP);
                    wake_by = earliest(wake_by, file.next_instant());
                    if file.changes_unseen() {
                        wake_by = earliest(wake_by, Instant::now().checked_add(RECHECK));
                    }
                }
            }
            Kind::Epoll { epoll, .. } => {
                let epoll = epoll_of(epoll).expect("checked when the wait began");
                wake_by = earliest(wake_by, epoll.wait(&waiter));
            }
        }
        self.block_on(&waiter);
        Ok(SyscallResult::Block(Block::for_poll(waiter, wake_by, poll)))
    }

    /// Writes what is ready to the caller's buffer and returns how many
    /// descriptors (`ppoll`) or events (epoll) that is.
    fn report_ready(&mut self, poll: &Poll) -> Result<u64, Errno> {
        match &poll.kind {
            Kind::Fds { addr, entries, .. } => {
                let mut ready = 0;
                for (index, entry) in entries.iter().enumerate() {
                    let revents = if entry.fd < 0 {
                        0
                    } else {
                        self.fds.get(entry_fd(entry)).map_or(events::NVAL, |file| {
                            file.poll() & (u32::from(entry.events) | events::ERR | events::HUP)
                        })
                    };
                    if revents != 0 {
                        ready += 1;
                    }
                    let revents = u16::try_from(revents).expect("poll bits fit in 16");
                    let at = addr + index as u64 * POLLFD_SIZE + 6;
                    self.mm.write_user(at, &revents.to_le_bytes())?;
                }
                Ok(ready)
            }
            Kind::Epoll { epoll, out, max } => {
                let ready = epoll_of(epoll)
                    .expect("checked when the wait began")
                    .collect(*max);
                let mut raw = Vec::with_capacity(ready.len() * 16);
                for (events, data) in &ready {
                    raw.extend_from_slice(&events.to_le_bytes());
                    raw.extend_from_slice(&[0; 4]);
                    raw.extend_from_slice(&data.to_le_bytes());
                }
                self.mm.write_user(*out, &raw)?;
                Ok(ready.len() as u64)
            }
        }
    }

    /// For `ppoll`, writes the time left to the caller's timeout, as Linux
    /// does. Like Linux, a timeout in memory that cannot be written is
    /// left alone: the wait itself succeeded.
    fn report_time_left(&mut self, poll: &Poll) {
        if let Kind::Fds { timeout, .. } = poll.kind
            && timeout != 0
            && let Some(until) = poll.until
        {
            let left = until.saturating_duration_since(Instant::now());
            let _ = self.write_timespec(timeout, left);
        }
    }

    /// A wait cut short by a signal, after reporting the time left. As on
    /// Linux, `ppoll` runs again unless a handler runs, whatever its
    /// `SA_RESTART`; an epoll wait fails with `EINTR`.
    fn poll_interrupted(&mut self, poll: &Poll) -> SyscallResult {
        self.report_time_left(poll);
        let errno = match poll.kind {
            Kind::Fds { .. } => Errno::ERESTARTNOHAND,
            Kind::Epoll { .. } => Errno::EINTR,
        };
        SyscallResult::Return(errno.as_syscall_return())
    }

    /// Ends a wait that slept: looks again unless it was interrupted.
    pub(super) fn finish_poll(&mut self, poll: Poll, end: WaitEnd) -> SyscallResult {
        if end == WaitEnd::Interrupted {
            return self.poll_interrupted(&poll);
        }
        match self.poll(poll) {
            Ok(result) => result,
            Err(SysError::Errno(errno)) => SyscallResult::Return(errno.as_syscall_return()),
            Err(SysError::Unsupported(what)) => unreachable!("a resumed wait: {what}"),
        }
    }
}

/// An `epoll_pwait` or `epoll_pwait2` timeout argument.
#[derive(Debug, Clone, Copy)]
pub(super) enum Timeout {
    /// Milliseconds, a C `int`; negative for none.
    Millis(u64),
    /// The address of a `struct timespec`, or null for none.
    Timespec(u64),
}

/// A `pollfd`'s descriptor, which is not negative.
fn entry_fd(entry: &PollFd) -> usize {
    usize::try_from(entry.fd).expect("negative descriptors are skipped")
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use crate::errno::Errno;
    use crate::fs::{EPOLLET, EPOLLONESHOT};
    use crate::process::Process;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, process_with_file, ret, run_blocking};
    use crate::wait::{WaitEnd, events};

    const IN: u64 = events::IN as u64;
    const OUT: u64 = events::OUT as u64;

    /// Writes `pollfd`s for `(fd, events)` at `addr`, with `revents` set
    /// to garbage that a call must overwrite.
    fn pollfds(p: &mut Process, addr: u64, entries: &[(i64, u64)]) {
        let mut raw = Vec::new();
        for &(fd, events) in entries {
            raw.extend_from_slice(&i32::try_from(fd).unwrap().to_le_bytes());
            raw.extend_from_slice(&u16::try_from(events).unwrap().to_le_bytes());
            raw.extend_from_slice(&0xffffu16.to_le_bytes());
        }
        p.mm.write_user(addr, &raw).unwrap();
    }

    fn revents(p: &mut Process, addr: u64, count: usize) -> Vec<u32> {
        (0..count)
            .map(|i| {
                let mut raw = [0u8; 2];
                p.mm.read_user(addr + i as u64 * 8 + 6, &mut raw).unwrap();
                u32::from(u16::from_le_bytes(raw))
            })
            .collect()
    }

    fn timespec(p: &mut Process, addr: u64, time: Duration) {
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&time.as_secs().to_le_bytes());
        raw[8..].copy_from_slice(&u64::from(time.subsec_nanos()).to_le_bytes());
        p.mm.write_user(addr, &raw).unwrap();
    }

    fn eventfd(p: &mut Process) -> u64 {
        let Ok(SyscallResult::Return(fd)) = p.syscall(nr::EVENTFD2, [0, 0, 0, 0, 0, 0]) else {
            panic!("eventfd2");
        };
        fd
    }

    fn signal(p: &mut Process, fd: u64, buf: u64) {
        p.mm.write_user(buf, &1u64.to_le_bytes()).unwrap();
        assert_eq!(p.syscall(nr::WRITE, [fd, buf, 8, 0, 0, 0]), ret(8));
    }

    fn epoll_add(p: &mut Process, epfd: u64, fd: u64, events: u64, data: u64, buf: u64) {
        let mut raw = [0u8; 16];
        raw[..4].copy_from_slice(&u32::try_from(events).unwrap().to_le_bytes());
        raw[8..].copy_from_slice(&data.to_le_bytes());
        p.mm.write_user(buf, &raw).unwrap();
        assert_eq!(p.syscall(nr::EPOLL_CTL, [epfd, 1, fd, buf, 0, 0]), ret(0));
    }

    fn epoll_events(p: &mut Process, addr: u64, count: usize) -> Vec<(u32, u64)> {
        (0..count)
            .map(|i| {
                let mut raw = [0u8; 16];
                p.mm.read_user(addr + i as u64 * 16, &mut raw).unwrap();
                (
                    u32::from_le_bytes(raw[..4].try_into().unwrap()),
                    u64::from_le_bytes(raw[8..].try_into().unwrap()),
                )
            })
            .collect()
    }

    #[test]
    fn ppoll_reports_what_is_ready() {
        let (mut p, scratch, file, _dir) = process_with_file(b"data");
        let efd = eventfd(&mut p);
        let fds = scratch + 256;
        let entries = [
            (file.cast_signed(), IN | OUT),
            (efd.cast_signed(), IN),
            (-1, IN),
            (99, IN),
        ];
        pollfds(&mut p, fds, &entries);
        // A zero timeout looks and returns.
        timespec(&mut p, scratch, Duration::ZERO);
        assert_eq!(p.syscall(nr::PPOLL, [fds, 4, scratch, 0, 8, 0]), ret(2));
        // Only what was asked for (and errors) is reported.
        let ready = events::IN | events::OUT;
        assert_eq!(revents(&mut p, fds, 4), [ready, 0, 0, events::NVAL]);
        signal(&mut p, efd, scratch + 64);
        assert_eq!(p.syscall(nr::PPOLL, [fds, 4, scratch, 0, 8, 0]), ret(3));
        assert_eq!(revents(&mut p, fds, 4)[1], events::IN);
    }

    #[test]
    fn ppoll_checks_its_arguments() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::PPOLL, [0x10, 1, 0, 0, 8, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::PPOLL, [scratch, 40_000, 0, 0, 8, 0]),
            err(Errno::EINVAL)
        );
        timespec(&mut p, scratch, Duration::ZERO);
        p.mm.write_user(scratch + 8, &(-1i64).to_le_bytes())
            .unwrap();
        assert_eq!(
            p.syscall(nr::PPOLL, [scratch + 64, 0, scratch, 0, 8, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn ppoll_sleeps_until_ready_or_out_of_time() {
        let (mut p, scratch) = process();
        let efd = eventfd(&mut p);
        let fds = scratch + 256;
        pollfds(&mut p, fds, &[(efd.cast_signed(), IN)]);
        // Nothing comes: it times out after 20 ms, with no time left.
        timespec(&mut p, scratch, Duration::from_millis(20));
        let start = Instant::now();
        assert_eq!(
            run_blocking(&mut p, nr::PPOLL, [fds, 1, scratch, 0, 8, 0]),
            ret(0)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
        let mut left = [0u8; 16];
        p.mm.read_user(scratch, &mut left).unwrap();
        assert_eq!(left, [0; 16], "no time left");
        // Another thread's write wakes it.
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::PPOLL, [fds, 1, 0, 0, 8, 0]) else {
            panic!("nothing is ready");
        };
        signal(&mut p, efd, scratch + 64);
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(1)
        );
        // A signal ends it.
        p.syscall(nr::READ, [efd, scratch + 64, 8, 0, 0, 0])
            .unwrap();
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::PPOLL, [fds, 1, 0, 0, 8, 0]) else {
            panic!("nothing is ready");
        };
        assert_eq!(
            p.finish_block(&block, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTNOHAND.as_syscall_return())
        );
    }

    #[test]
    fn a_spurious_wake_sleeps_again() {
        let (mut p, scratch) = process();
        let efd = eventfd(&mut p);
        let fds = scratch + 256;
        pollfds(&mut p, fds, &[(efd.cast_signed(), IN)]);
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::PPOLL, [fds, 1, 0, 0, 8, 0]) else {
            panic!("nothing is ready");
        };
        // Written and read again before the waiter looks.
        signal(&mut p, efd, scratch + 64);
        p.syscall(nr::READ, [efd, scratch + 64, 8, 0, 0, 0])
            .unwrap();
        assert!(matches!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Block(_)
        ));
        p.unblock();
    }

    #[test]
    fn epoll_reports_ready_entries_with_their_data() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(3));
        let (a, b) = (eventfd(&mut p), eventfd(&mut p));
        epoll_add(&mut p, 3, a, IN, 0xa, scratch);
        epoll_add(&mut p, 3, b, IN | EPOLLONESHOT as u64, 0xb, scratch);
        let out = scratch + 512;
        assert_eq!(
            p.syscall(nr::EPOLL_PWAIT, [3, out, 8, 0, 0, 8]),
            ret(0),
            "nothing yet"
        );
        signal(&mut p, a, scratch + 64);
        signal(&mut p, b, scratch + 64);
        assert_eq!(p.syscall(nr::EPOLL_PWAIT, [3, out, 8, 0, 0, 8]), ret(2));
        assert_eq!(
            epoll_events(&mut p, out, 2),
            [(events::IN, 0xa), (events::IN, 0xb)]
        );
        // `b` was one-shot; `a` stays ready.
        assert_eq!(p.syscall(nr::EPOLL_PWAIT, [3, out, 8, 0, 0, 8]), ret(1));
        assert_eq!(epoll_events(&mut p, out, 1), [(events::IN, 0xa)]);
        // Deleted, it is not reported.
        assert_eq!(p.syscall(nr::EPOLL_CTL, [3, 2, a, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::EPOLL_PWAIT, [3, out, 8, 0, 0, 8]), ret(0));
    }

    #[test]
    fn edge_triggered_waits_wake_for_news_only() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(3));
        let efd = eventfd(&mut p);
        epoll_add(&mut p, 3, efd, IN | u64::from(EPOLLET), 5, scratch);
        let out = scratch + 512;
        signal(&mut p, efd, scratch + 64);
        assert_eq!(p.syscall(nr::EPOLL_PWAIT, [3, out, 8, 0, 0, 8]), ret(1));
        assert_eq!(epoll_events(&mut p, out, 1), [(events::IN, 5)]);
        // Still readable, so a level-triggered wait would return; this
        // one sleeps until the next write.
        let infinite = u64::from(u32::MAX);
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::EPOLL_PWAIT, [3, out, 8, infinite, 0, 8])
        else {
            panic!("nothing is new");
        };
        assert_eq!(block.waiter().ended(), None);
        signal(&mut p, efd, scratch + 64);
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(1)
        );
    }

    #[test]
    fn edge_triggered_timers_report_each_expiry() {
        let (mut p, scratch) = process();
        let timer = 3;
        assert_eq!(
            p.syscall(nr::TIMERFD_CREATE, [1, 0, 0, 0, 0, 0]),
            ret(timer)
        );
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(4));
        epoll_add(&mut p, 4, timer, IN | u64::from(EPOLLET), 1, scratch);
        // Expiries at 5 ms and every 100 ms after. Each round looks about
        // 10 ms after one; a round that a slow machine runs into the next
        // expiry shows nothing, and the next round looks again.
        let (first, period) = (Duration::from_millis(5), Duration::from_millis(100));
        let spec = scratch + 64;
        timespec(&mut p, spec, period);
        timespec(&mut p, spec + 16, first);
        let start = Instant::now();
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [timer, 0, spec, 0, 0, 0]),
            ret(0)
        );
        // The last expiry by `at`.
        let expiry = |at: Instant| {
            let since = at.saturating_duration_since(start + first);
            u32::try_from(since.as_millis() / period.as_millis()).expect("a short test")
        };
        let out = scratch + 512;
        let infinite = u64::from(u32::MAX);
        let look = |p: &mut Process| p.syscall(nr::EPOLL_PWAIT, [4, out, 4, 0, 0, 8]);
        // Nothing wakes a timer's queue when it expires: the wait looks
        // again when it is due.
        assert_eq!(
            run_blocking(&mut p, nr::EPOLL_PWAIT, [4, out, 4, infinite, 0, 8]),
            ret(1)
        );
        let again = look(&mut p);
        // Whether the timer was read before a round: unknown after one that
        // ran into the next expiry.
        let mut read = (expiry(Instant::now()) == 0).then_some(false);
        if read.is_some() {
            assert_eq!(again, ret(0), "seen once");
        }
        // Every expiry is news, as on Linux: one while the last is unread,
        // and one after a read before the next look.
        let (mut unread, mut after_read) = (false, false);
        for n in 1..=20 {
            let at = start + first + period * n + Duration::from_millis(10);
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            let before = Instant::now();
            let (news, none) = (look(&mut p), look(&mut p));
            let in_time = expiry(before) == n && expiry(Instant::now()) == n;
            if in_time && let Some(read) = read {
                assert_eq!((news, none), (ret(1), ret(0)), "expiry {n}, read: {read}");
                if read {
                    after_read = true;
                } else {
                    unread = true;
                }
            }
            if unread && after_read {
                return;
            }
            // Once news while unread is shown, read for the other kind.
            if unread {
                assert_eq!(p.syscall(nr::READ, [timer, scratch, 8, 0, 0, 0]), ret(8));
            }
            read = (in_time && expiry(Instant::now()) == n).then_some(unread);
        }
        panic!("every round ran into the next expiry");
    }

    #[test]
    fn epoll_ctl_errors() {
        let (mut p, scratch, file, _dir) = process_with_file(b"x");
        let epfd = 4;
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(epfd));
        assert_eq!(
            p.syscall(nr::EPOLL_CREATE1, [1, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let efd = eventfd(&mut p);
        p.mm.write_user(scratch, &[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let ctl = |p: &mut Process, epfd: u64, op: u64, fd: u64, event: u64| {
            p.syscall(nr::EPOLL_CTL, [epfd, op, fd, event, 0, 0])
        };
        assert_eq!(ctl(&mut p, epfd, 1, efd, 0x10), err(Errno::EFAULT));
        assert_eq!(ctl(&mut p, 99, 1, efd, scratch), err(Errno::EBADF));
        assert_eq!(ctl(&mut p, epfd, 1, 99, scratch), err(Errno::EBADF));
        assert_eq!(
            ctl(&mut p, efd, 1, efd, scratch),
            err(Errno::EINVAL),
            "not epoll"
        );
        assert_eq!(
            ctl(&mut p, epfd, 1, epfd, scratch),
            err(Errno::EINVAL),
            "itself"
        );
        assert_eq!(
            ctl(&mut p, epfd, 1, file, scratch),
            err(Errno::EPERM),
            "a regular file"
        );
        assert_eq!(ctl(&mut p, epfd, 2, efd, 0), err(Errno::ENOENT));
        assert_eq!(ctl(&mut p, epfd, 3, efd, scratch), err(Errno::ENOENT));
        assert_eq!(ctl(&mut p, epfd, 9, efd, scratch), err(Errno::EINVAL));
        assert_eq!(ctl(&mut p, epfd, 1, efd, scratch), ret(0));
        assert_eq!(ctl(&mut p, epfd, 1, efd, scratch), err(Errno::EEXIST));
        // EPOLLEXCLUSIVE only with ADD, and only with basic events.
        let exclusive = 1u32 << 28;
        p.mm.write_user(scratch + 32, &(exclusive | 1).to_le_bytes())
            .unwrap();
        assert_eq!(ctl(&mut p, epfd, 3, efd, scratch + 32), err(Errno::EINVAL));
        p.mm.write_user(scratch + 32, &(exclusive | EPOLLONESHOT).to_le_bytes())
            .unwrap();
        let other = eventfd(&mut p);
        assert_eq!(
            ctl(&mut p, epfd, 1, other, scratch + 32),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn epoll_pwait_checks_its_arguments() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(3));
        let efd = eventfd(&mut p);
        for max in [0, u64::from(u32::MAX), i32::MAX as u64] {
            assert_eq!(
                p.syscall(nr::EPOLL_PWAIT, [3, scratch, max, 0, 0, 8]),
                err(Errno::EINVAL)
            );
        }
        assert_eq!(
            p.syscall(nr::EPOLL_PWAIT, [3, 0x10, 1, 0, 0, 8]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::EPOLL_PWAIT, [99, scratch, 1, 0, 0, 8]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::EPOLL_PWAIT, [efd, scratch, 1, 0, 0, 8]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn epoll_waits_for_entries_and_timeouts() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(3));
        let efd = eventfd(&mut p);
        epoll_add(&mut p, 3, efd, IN, 7, scratch);
        let out = scratch + 512;
        let start = Instant::now();
        assert_eq!(
            run_blocking(&mut p, nr::EPOLL_PWAIT, [3, out, 4, 20, 0, 8]),
            ret(0)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
        // epoll_pwait2 takes a timespec.
        timespec(&mut p, scratch + 64, Duration::from_millis(5));
        assert_eq!(
            run_blocking(&mut p, nr::EPOLL_PWAIT2, [3, out, 4, scratch + 64, 0, 8]),
            ret(0)
        );
        // No timeout: another thread's write ends the wait.
        let infinite = u64::from(u32::MAX);
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::EPOLL_PWAIT, [3, out, 4, infinite, 0, 8])
        else {
            panic!("nothing is ready");
        };
        signal(&mut p, efd, scratch + 64);
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(1)
        );
        assert_eq!(epoll_events(&mut p, out, 1), [(events::IN, 7)]);
        // A signal ends it with EINTR, which no handler's SA_RESTART
        // changes, as on Linux.
        p.syscall(nr::READ, [efd, scratch + 64, 8, 0, 0, 0])
            .unwrap();
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::EPOLL_PWAIT, [3, out, 4, infinite, 0, 8])
        else {
            panic!("nothing is ready");
        };
        assert_eq!(
            p.finish_block(&block, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::EINTR.as_syscall_return())
        );
    }

    #[test]
    fn timerfds_tick_in_epoll_and_in_reads() {
        let (mut p, scratch) = process();
        let timer = 3;
        assert_eq!(
            p.syscall(nr::TIMERFD_CREATE, [1, 0, 0, 0, 0, 0]),
            ret(timer)
        );
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(4));
        epoll_add(&mut p, 4, timer, IN, 1, scratch);
        // Every 10 ms, from 10 ms on.
        let spec = scratch + 64;
        timespec(&mut p, spec, Duration::from_millis(10));
        timespec(&mut p, spec + 16, Duration::from_millis(10));
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [timer, 0, spec, 0, 0, 0]),
            ret(0)
        );
        let start = Instant::now();
        let infinite = u64::from(u32::MAX);
        assert_eq!(
            run_blocking(
                &mut p,
                nr::EPOLL_PWAIT,
                [4, scratch + 512, 4, infinite, 0, 8]
            ),
            ret(1)
        );
        assert!(start.elapsed() >= Duration::from_millis(10));
        // A blocking read waits for the next expiration if none is due.
        assert_eq!(
            run_blocking(&mut p, nr::READ, [timer, scratch, 8, 0, 0, 0]),
            ret(8)
        );
        assert_eq!(
            run_blocking(&mut p, nr::READ, [timer, scratch, 8, 0, 0, 0]),
            ret(8)
        );
        let mut ticks = [0u8; 8];
        p.mm.read_user(scratch, &mut ticks).unwrap();
        assert!(u64::from_le_bytes(ticks) >= 1);
        assert!(start.elapsed() >= Duration::from_millis(20));
        // gettime reports the interval and the time to the next.
        assert_eq!(
            p.syscall(nr::TIMERFD_GETTIME, [timer, spec, 0, 0, 0, 0]),
            ret(0)
        );
        let mut setting = [0u8; 32];
        p.mm.read_user(spec, &mut setting).unwrap();
        assert_eq!(
            u64::from_le_bytes(setting[8..16].try_into().unwrap()),
            10_000_000
        );
        assert!(u64::from_le_bytes(setting[24..].try_into().unwrap()) <= 10_000_000);
    }

    #[test]
    fn timerfd_arguments() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::TIMERFD_CREATE, [2, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::TIMERFD_CREATE, [9, 0, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(nr::TIMERFD_CREATE, [0, 1, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let nonblock = u64::from(crate::fs::OpenFlags::NONBLOCK);
        assert_eq!(
            p.syscall(nr::TIMERFD_CREATE, [7, nonblock, 0, 0, 0, 0]),
            ret(3)
        );
        assert_eq!(
            p.syscall(nr::READ, [3, scratch, 8, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        assert_eq!(
            p.syscall(nr::WRITE, [3, scratch, 8, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let spec = scratch + 64;
        timespec(&mut p, spec, Duration::ZERO);
        timespec(&mut p, spec + 16, Duration::ZERO);
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [3, 4, spec, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [3, 0, 0x10, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [99, 0, spec, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [0, 0, spec, 0, 0, 0]),
            err(Errno::EINVAL),
            "stdin"
        );
        assert_eq!(p.syscall(nr::EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]), ret(4));
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [4, 0, spec, 0, 0, 0]),
            err(Errno::EINVAL),
            "not a timer"
        );
        // The old setting comes back.
        timespec(&mut p, spec + 16, Duration::from_secs(60));
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [3, 0, spec, 0, 0, 0]),
            ret(0)
        );
        timespec(&mut p, spec + 16, Duration::ZERO);
        assert_eq!(
            p.syscall(nr::TIMERFD_SETTIME, [3, 0, spec, scratch + 128, 0, 0]),
            ret(0)
        );
        let mut old = [0u8; 32];
        p.mm.read_user(scratch + 128, &mut old).unwrap();
        assert_eq!(
            u64::from_le_bytes(old[16..24].try_into().unwrap()),
            59,
            "seconds left"
        );
    }
}
