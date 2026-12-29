//! Clocks and deadlines.
//!
//! Every Linux clock reads a host clock ([`host_clock`]), and deadlines on a
//! clock are measured on that same host clock, so a program that reads
//! `CLOCK_MONOTONIC` and waits until a time on it wakes when that clock
//! says.

use std::time::{Duration, Instant};

/// The host clock that backs Linux's `CLOCK_MONOTONIC` (stops during suspend).
pub const CLOCK_MONOTONIC: libc::clockid_t = crate::platform::CLOCK_MONOTONIC;
/// The host clock that backs Linux's `CLOCK_BOOTTIME` (counts during suspend).
pub const CLOCK_BOOTTIME: libc::clockid_t = crate::platform::CLOCK_BOOTTIME;

/// The host clock that implements a Linux clock ID.
///
/// Linux's `CLOCK_MONOTONIC` and `CLOCK_MONOTONIC_RAW` stop during suspend, as
/// macOS's `CLOCK_UPTIME_RAW` does; `CLOCK_BOOTTIME` keeps counting, as
/// macOS's `CLOCK_MONOTONIC` does. The coarse clocks use the precise ones.
pub fn host_clock(linux: u64) -> Option<libc::clockid_t> {
    Some(match linux {
        0 | 5 => libc::CLOCK_REALTIME,       // REALTIME, REALTIME_COARSE
        1 | 4 | 6 => CLOCK_MONOTONIC,        // MONOTONIC, MONOTONIC_RAW, MONOTONIC_COARSE
        2 => libc::CLOCK_PROCESS_CPUTIME_ID, // PROCESS_CPUTIME_ID
        3 => libc::CLOCK_THREAD_CPUTIME_ID,  // THREAD_CPUTIME_ID
        7 => CLOCK_BOOTTIME,                 // BOOTTIME
        _ => return None,
    })
}

/// The time on a host clock.
pub fn now(clock: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer, and `host_clock` only names
    // clocks macOS has.
    let status = unsafe { libc::clock_gettime(clock, &mut ts) };
    debug_assert_eq!(status, 0, "clock {clock} exists");
    Duration::new(
        u64::try_from(ts.tv_sec).unwrap_or(0),
        u32::try_from(ts.tv_nsec).unwrap_or(0),
    )
}

/// When a wait ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deadline {
    /// After this long.
    After(Duration),
    /// When this host clock reads `time`.
    At {
        /// The host clock.
        clock: libc::clockid_t,
        /// The time on it.
        time: Duration,
    },
}

impl Deadline {
    /// The deadline as an instant on the host's monotonic clock, or `None`
    /// if it is too far away to represent and so never comes.
    pub fn instant(self) -> Option<Instant> {
        Instant::now().checked_add(self.remaining())
    }

    /// How long from now until the deadline.
    pub fn remaining(self) -> Duration {
        match self {
            Self::After(duration) => duration,
            Self::At { clock, time } => time.saturating_sub(now(clock)),
        }
    }

    /// How long ago the deadline was, if it is past.
    pub(crate) fn past(self) -> Duration {
        match self {
            Self::After(_) => Duration::ZERO,
            Self::At { clock, time } => now(clock).saturating_sub(time),
        }
    }
}
