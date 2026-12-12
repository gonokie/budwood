//! Linux signal numbers.

use core::fmt;

/// A Linux signal number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signal(u8);

#[allow(missing_docs)] // The names are the standard signal names.
impl Signal {
    pub const SIGILL: Self = Self(4);
    pub const SIGTRAP: Self = Self(5);
    pub const SIGBUS: Self = Self(7);
    pub const SIGFPE: Self = Self(8);
    pub const SIGSEGV: Self = Self(11);
}

impl Signal {
    /// The signal number.
    pub const fn number(self) -> u8 {
        self.0
    }

    /// The conventional name, such as `SIGSEGV`.
    pub const fn name(self) -> &'static str {
        match self.0 {
            4 => "SIGILL",
            5 => "SIGTRAP",
            7 => "SIGBUS",
            8 => "SIGFPE",
            11 => "SIGSEGV",
            _ => "signal",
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
    }
}
