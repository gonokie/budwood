//! Classifying synchronous exceptions taken from EL0.

use crate::arch::esr::{self, FaultKind};
use crate::signal::Signal;
use crate::vma::Access;

/// What a synchronous exception from user code means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    /// `svc #0`: a system call.
    Syscall,
    /// A translation, access-flag or permission fault, which the address
    /// space may resolve by demand paging.
    PageFault {
        /// The faulting address.
        addr: u64,
        /// The kind of access.
        access: Access,
    },
    /// Anything that becomes a signal right away.
    Signal {
        /// The signal to deliver.
        signal: Signal,
        /// Its `si_code`, as Linux gives it.
        code: i32,
        /// What `si_addr` is.
        addr: SignalAddress,
        /// A human-readable cause, for diagnostics.
        cause: &'static str,
    },
}

/// The address a synchronous signal reports, as arm64 Linux chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalAddress {
    /// This data or instruction address (from `FAR_EL1`).
    Fault(u64),
    /// The faulting instruction.
    Pc,
    /// The stack pointer.
    Sp,
}

// `si_code` values (`include/uapi/asm-generic/siginfo.h`).
const ILL_ILLOPC: i32 = 1;
const FPE_FLTUNK: i32 = 14;
const BUS_ADRALN: i32 = 1;
const BUS_OBJERR: i32 = 3;
const TRAP_BRKPT: i32 = 1;

/// Removes the tag from an address. With top-byte-ignore enabled, as it is
/// for every Linux process, programs may store a tag in bits 63:56 of a
/// pointer (Android does for heap pointers), and `FAR_EL1` reports it. Like
/// Linux's `untagged_addr`, this sign-extends bit 55 over the top byte.
pub const fn untagged(addr: u64) -> u64 {
    ((addr << 8).cast_signed() >> 8).cast_unsigned()
}

/// Classifies an exception from EL0 given `ESR_EL1` and `FAR_EL1`.
pub fn classify(esr: u64, far: u64) -> Trap {
    let signal = |signal, code, addr, cause| Trap::Signal {
        signal,
        code,
        addr,
        cause,
    };
    let illegal = |cause| signal(Signal::SIGILL, ILL_ILLOPC, SignalAddress::Pc, cause);
    let data = SignalAddress::Fault(untagged(far));
    match esr::ec(esr) {
        esr::EC_SVC64 => Trap::Syscall,
        ec @ (esr::EC_DABT_LOWER | esr::EC_IABT_LOWER) => {
            let access = if ec == esr::EC_IABT_LOWER {
                Access::Exec
            } else if esr::is_write(esr) {
                Access::Write
            } else {
                Access::Read
            };
            match esr::fault_kind(esr) {
                _ if esr::far_not_valid(esr) => signal(
                    Signal::SIGBUS,
                    BUS_OBJERR,
                    SignalAddress::Fault(0),
                    "abort with unknown address",
                ),
                FaultKind::Translation | FaultKind::AccessFlag | FaultKind::Permission => {
                    Trap::PageFault {
                        addr: untagged(far),
                        access,
                    }
                }
                FaultKind::Alignment => {
                    signal(Signal::SIGBUS, BUS_ADRALN, data, "misaligned access")
                }
                FaultKind::Other => signal(Signal::SIGBUS, BUS_OBJERR, data, "external abort"),
            }
        }
        esr::EC_UNKNOWN => illegal("undefined instruction"),
        esr::EC_ILLEGAL_STATE => illegal("illegal execution state"),
        esr::EC_SYS64 => illegal("trapped system register access"),
        esr::EC_FP_ACCESS => illegal("trapped floating-point access"),
        esr::EC_FP_EXCEPTION => signal(
            Signal::SIGFPE,
            FPE_FLTUNK,
            SignalAddress::Pc,
            "floating-point exception",
        ),
        // FAR_EL1 holds the misaligned PC.
        esr::EC_PC_ALIGNMENT => signal(
            Signal::SIGBUS,
            BUS_ADRALN,
            data,
            "misaligned program counter",
        ),
        esr::EC_SP_ALIGNMENT => signal(
            Signal::SIGBUS,
            BUS_ADRALN,
            SignalAddress::Sp,
            "misaligned stack pointer",
        ),
        esr::EC_BRK64 => signal(Signal::SIGTRAP, TRAP_BRKPT, SignalAddress::Pc, "breakpoint"),
        _ => illegal("unhandled exception class"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esr(ec: u8, iss: u64) -> u64 {
        u64::from(ec) << 26 | 1 << 25 | iss
    }

    #[test]
    fn syscalls() {
        assert_eq!(classify(esr(esr::EC_SVC64, 0), 0), Trap::Syscall);
    }

    #[test]
    fn page_faults_carry_address_and_access() {
        let write_l3 = esr(esr::EC_DABT_LOWER, 1 << 6 | 0x07);
        assert_eq!(
            classify(write_l3, 0x1234),
            Trap::PageFault {
                addr: 0x1234,
                access: Access::Write
            }
        );
        let read_perm = esr(esr::EC_DABT_LOWER, 0x0f);
        assert_eq!(
            classify(read_perm, 0x10),
            Trap::PageFault {
                addr: 0x10,
                access: Access::Read
            }
        );
        let fetch = esr(esr::EC_IABT_LOWER, 0x06);
        assert_eq!(
            classify(fetch, 0x40_0000),
            Trap::PageFault {
                addr: 0x40_0000,
                access: Access::Exec
            }
        );
    }

    #[test]
    fn page_fault_addresses_are_untagged() {
        let dabt_translation = esr(esr::EC_DABT_LOWER, 0b00_0111);
        assert_eq!(
            classify(dabt_translation, 0x0200_ffff_da11_d880),
            Trap::PageFault {
                addr: 0xffff_da11_d880,
                access: Access::Read
            }
        );
        assert_eq!(untagged(0xb400_0071_2345_6789), 0x71_2345_6789);
        assert_eq!(untagged(0x1234), 0x1234);
        assert_eq!(
            untagged(0x0080_0000_0000_0000),
            0xff80_0000_0000_0000,
            "bit 55 extends"
        );
    }

    #[test]
    fn other_aborts_become_sigbus() {
        let misaligned = esr(esr::EC_DABT_LOWER, 0x21);
        assert!(matches!(
            classify(misaligned, 0x1001),
            Trap::Signal {
                signal: Signal::SIGBUS,
                code: BUS_ADRALN,
                addr: SignalAddress::Fault(0x1001),
                ..
            }
        ));
        let no_far = esr(esr::EC_DABT_LOWER, 1 << 10 | 0x07);
        assert!(matches!(
            classify(no_far, 0),
            Trap::Signal {
                signal: Signal::SIGBUS,
                ..
            }
        ));
        let external = esr(esr::EC_DABT_LOWER, 0x10);
        assert!(matches!(
            classify(external, 0),
            Trap::Signal {
                signal: Signal::SIGBUS,
                ..
            }
        ));
    }

    #[test]
    fn instruction_level_signals() {
        let cases = [
            (
                esr::EC_UNKNOWN,
                Signal::SIGILL,
                ILL_ILLOPC,
                SignalAddress::Pc,
            ),
            (
                esr::EC_BRK64,
                Signal::SIGTRAP,
                TRAP_BRKPT,
                SignalAddress::Pc,
            ),
            (
                esr::EC_PC_ALIGNMENT,
                Signal::SIGBUS,
                BUS_ADRALN,
                SignalAddress::Fault(0x4002),
            ),
            (
                esr::EC_SP_ALIGNMENT,
                Signal::SIGBUS,
                BUS_ADRALN,
                SignalAddress::Sp,
            ),
            (
                esr::EC_FP_EXCEPTION,
                Signal::SIGFPE,
                FPE_FLTUNK,
                SignalAddress::Pc,
            ),
            (esr::EC_SYS64, Signal::SIGILL, ILL_ILLOPC, SignalAddress::Pc),
            (0x3f, Signal::SIGILL, ILL_ILLOPC, SignalAddress::Pc),
        ];
        for (ec, expected, expected_code, expected_addr) in cases {
            match classify(esr(ec, 0), 0x4002) {
                Trap::Signal {
                    signal, code, addr, ..
                } => assert_eq!(
                    (signal, code, addr),
                    (expected, expected_code, expected_addr),
                    "EC {ec:#x}"
                ),
                other => panic!("EC {ec:#x} gave {other:?}"),
            }
        }
    }
}
