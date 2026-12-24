//! Linux signal numbers and their default actions.

use core::fmt;

/// A Linux signal number, 1 to 64.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signal(u8);

#[allow(missing_docs)] // The names are the standard signal names.
impl Signal {
    pub const SIGILL: Self = Self(4);
    pub const SIGTRAP: Self = Self(5);
    pub const SIGABRT: Self = Self(6);
    pub const SIGBUS: Self = Self(7);
    pub const SIGFPE: Self = Self(8);
    pub const SIGKILL: Self = Self(9);
    pub const SIGSEGV: Self = Self(11);
    pub const SIGPIPE: Self = Self(13);
    pub const SIGALRM: Self = Self(14);
    pub const SIGCHLD: Self = Self(17);
    pub const SIGCONT: Self = Self(18);
    pub const SIGSTOP: Self = Self(19);
    pub const SIGTSTP: Self = Self(20);
    pub const SIGTTIN: Self = Self(21);
    pub const SIGTTOU: Self = Self(22);
    pub const SIGSYS: Self = Self(31);
    /// Mask of every job-control stop signal (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
    pub const STOP_MASK: u64 = Self::SIGSTOP.mask_bit()
        | Self::SIGTSTP.mask_bit()
        | Self::SIGTTIN.mask_bit()
        | Self::SIGTTOU.mask_bit();
    /// The first real-time signal number (`SIGRTMIN` as the kernel counts).
    pub const FIRST_REALTIME: u8 = 32;
}

/// What a signal does when its disposition is `SIG_DFL`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DefaultAction {
    /// End the process (with or without a core dump).
    Terminate,
    /// Nothing.
    Ignore,
    /// Stop the process until `SIGCONT`.
    Stop,
    /// Resume a stopped process; otherwise nothing.
    Continue,
}

/// Names of signals 1 to 31, in order.
const NAMES: [&str; 31] = [
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGBUS",
    "SIGFPE",
    "SIGKILL",
    "SIGUSR1",
    "SIGSEGV",
    "SIGUSR2",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGSTKFLT",
    "SIGCHLD",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGIO",
    "SIGPWR",
    "SIGSYS",
];

impl Signal {
    /// The highest signal number (`_NSIG`).
    pub const MAX: u8 = 64;

    /// The signal numbered `number`, if it is one.
    pub fn from_number(number: u64) -> Option<Self> {
        u8::try_from(number)
            .ok()
            .filter(|n| (1..=Self::MAX).contains(n))
            .map(Self)
    }

    /// The signal number.
    pub const fn number(self) -> u8 {
        self.0
    }

    /// Its bit in a signal mask.
    pub const fn mask_bit(self) -> u64 {
        1 << (self.0 - 1)
    }

    /// The conventional name, such as `SIGSEGV`. Real-time signals (32 and
    /// up) have none.
    pub const fn name(self) -> &'static str {
        if self.0 as usize <= NAMES.len() {
            NAMES[self.0 as usize - 1]
        } else {
            "real-time signal"
        }
    }

    /// What `SIG_DFL` means for this signal (`signal(7)`).
    pub const fn default_action(self) -> DefaultAction {
        match self.0 {
            17 | 23 | 28 => DefaultAction::Ignore, // SIGCHLD, SIGURG, SIGWINCH
            18 => DefaultAction::Continue,         // SIGCONT
            19..=22 => DefaultAction::Stop,        // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU
            _ => DefaultAction::Terminate,
        }
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name(), self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_name_and_number() {
        assert_eq!(Signal::SIGSEGV.to_string(), "SIGSEGV (11)");
        assert_eq!(Signal::SIGBUS.number(), 7);
        assert_eq!(Signal(1).name(), "SIGHUP");
        assert_eq!(Signal(31).name(), "SIGSYS");
        assert_eq!(Signal(34).to_string(), "real-time signal (34)");
    }

    #[test]
    fn numbers_and_masks() {
        assert_eq!(Signal::from_number(0), None);
        assert_eq!(Signal::from_number(65), None);
        assert_eq!(Signal::from_number(1 << 32 | 6), None);
        assert_eq!(Signal::from_number(6), Some(Signal::SIGABRT));
        assert_eq!(Signal::SIGKILL.mask_bit(), 1 << 8);
        assert_eq!(Signal(64).mask_bit(), 1 << 63);
        assert_eq!(
            Signal::STOP_MASK,
            (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21)
        );
    }

    #[test]
    fn default_actions() {
        assert_eq!(Signal::SIGABRT.default_action(), DefaultAction::Terminate);
        assert_eq!(Signal(17).default_action(), DefaultAction::Ignore);
        assert_eq!(Signal(18).default_action(), DefaultAction::Continue);
        assert_eq!(Signal::SIGSTOP.default_action(), DefaultAction::Stop);
        assert_eq!(Signal(40).default_action(), DefaultAction::Terminate);
    }
}
