//! AArch64 architectural definitions: instruction encodings, exception
//! syndromes and EL1 system register values.

/// Encodings of the few instructions the EL1 runtime is built from.
///
/// Each value was checked against `llvm-mc -triple=aarch64 -show-encoding`.
pub mod insn {
    /// `hvc #imm`
    pub const fn hvc(imm: u16) -> u32 {
        0xd400_0002 | (imm as u32) << 5
    }
    /// `eret`
    pub const ERET: u32 = 0xd69f_03e0;
    /// `isb`
    pub const ISB: u32 = 0xd503_3fdf;
    /// `dsb ish`
    pub const DSB_ISH: u32 = 0xd503_3b9f;
    /// `tlbi vmalle1is`
    pub const TLBI_VMALLE1IS: u32 = 0xd508_831f;
    /// `tlbi aside1is, x0`
    pub const TLBI_ASIDE1IS_X0: u32 = 0xd508_8340;
    /// `ic ialluis`
    pub const IC_IALLUIS: u32 = 0xd508_711f;
    /// `ic iallu`
    pub const IC_IALLU: u32 = 0xd508_751f;
    /// `msr sctlr_el1, x0`
    pub const MSR_SCTLR_EL1_X0: u32 = 0xd518_1000;
    /// `msr tpidr_el1, x0`
    pub const MSR_TPIDR_EL1_X0: u32 = 0xd518_d080;
    /// `mrs x0, tpidr_el1`
    pub const MRS_X0_TPIDR_EL1: u32 = 0xd538_d080;
    /// `mrs x0, ttbr0_el1`
    pub const MRS_X0_TTBR0_EL1: u32 = 0xd538_2000;
    /// `and x0, x0, #0xffff000000000000`
    pub const AND_X0_ASID_MASK: u32 = 0x9250_3c00;
    /// `mov x0, #0`
    pub const MOV_X0_ZERO: u32 = 0xd280_0000;
    /// `nop`
    pub const NOP: u32 = 0xd503_201f;
    /// `mov x8, #139` (`__NR_rt_sigreturn`)
    pub const MOV_X8_RT_SIGRETURN: u32 = 0xd280_1168;
    /// `svc #0`
    pub const SVC_0: u32 = 0xd400_0001;
}

/// Exception syndrome register (`ESR_ELx`) decoding.
pub mod esr {
    /// Exception class: unknown reason, which includes undefined instructions.
    pub const EC_UNKNOWN: u8 = 0x00;
    /// Exception class: trapped SIMD/floating-point access.
    pub const EC_FP_ACCESS: u8 = 0x07;
    /// Exception class: illegal execution state.
    pub const EC_ILLEGAL_STATE: u8 = 0x0e;
    /// Exception class: `SVC` from AArch64.
    pub const EC_SVC64: u8 = 0x15;
    /// Exception class: `HVC` from AArch64.
    pub const EC_HVC64: u8 = 0x16;
    /// Exception class: trapped `MSR`, `MRS` or system instruction.
    pub const EC_SYS64: u8 = 0x18;
    /// Exception class: instruction abort from a lower exception level.
    pub const EC_IABT_LOWER: u8 = 0x20;
    /// Exception class: PC alignment fault.
    pub const EC_PC_ALIGNMENT: u8 = 0x22;
    /// Exception class: data abort from a lower exception level.
    pub const EC_DABT_LOWER: u8 = 0x24;
    /// Exception class: SP alignment fault.
    pub const EC_SP_ALIGNMENT: u8 = 0x26;
    /// Exception class: trapped floating-point exception.
    pub const EC_FP_EXCEPTION: u8 = 0x2c;
    /// Exception class: `BRK` from AArch64.
    pub const EC_BRK64: u8 = 0x3c;

    /// The exception class, bits \[31:26\].
    pub const fn ec(esr: u64) -> u8 {
        ((esr >> 26) & 0x3f) as u8
    }

    /// The immediate of an `hvc` (or `svc`), ISS bits \[15:0\].
    pub const fn hvc_immediate(esr: u64) -> u16 {
        (esr & 0xffff) as u16
    }

    /// The fault status code of an instruction or data abort, ISS bits \[5:0\].
    pub const fn fault_status(esr: u64) -> u8 {
        (esr & 0x3f) as u8
    }

    /// Whether a data abort was caused by a write (ISS bit 6, `WnR`). Cache
    /// maintenance operations (ISS bit 8, `CM`) also set it, but are reads.
    pub const fn is_write(esr: u64) -> bool {
        esr & (1 << 6) != 0 && esr & (1 << 8) == 0
    }

    /// Whether `FAR_ELx` is invalid for this abort (ISS bit 10, `FnV`).
    pub const fn far_not_valid(esr: u64) -> bool {
        esr & (1 << 10) != 0
    }

    /// What an abort's fault status code says went wrong.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FaultKind {
        /// No valid translation at some level.
        Translation,
        /// The access flag was clear.
        AccessFlag,
        /// The translation forbids this access.
        Permission,
        /// The access was misaligned.
        Alignment,
        /// Anything else (external aborts, TLB conflicts, ...).
        Other,
    }

    /// Classifies an instruction or data abort's fault status code.
    pub const fn fault_kind(esr: u64) -> FaultKind {
        match fault_status(esr) {
            0x04..=0x07 => FaultKind::Translation,
            0x08..=0x0b => FaultKind::AccessFlag,
            0x0c..=0x0f => FaultKind::Permission,
            0x21 => FaultKind::Alignment,
            _ => FaultKind::Other,
        }
    }
}

/// EL1 system register values for running Linux user code at EL0.
pub mod sysreg {
    /// `SCTLR_EL1` bits that are RES1 in the architecture revisions the runtime
    /// targets (EOS, TSCXT, EIS, SPAN, nTLSMD, LSMAOE).
    const SCTLR_RES1: u64 = 1 << 11 | 1 << 20 | 1 << 22 | 1 << 23 | 1 << 28 | 1 << 29;
    const SCTLR_M: u64 = 1 << 0;
    const SCTLR_C: u64 = 1 << 2;
    const SCTLR_SA: u64 = 1 << 3;
    const SCTLR_SA0: u64 = 1 << 4;
    const SCTLR_I: u64 = 1 << 12;
    const SCTLR_DZE: u64 = 1 << 14;
    const SCTLR_UCT: u64 = 1 << 15;
    const SCTLR_NTWE: u64 = 1 << 18;
    const SCTLR_UCI: u64 = 1 << 26;

    /// `SCTLR_EL1` as Linux configures it for user space: caches on, stack
    /// alignment checks on, and EL0 allowed to use `DC ZVA`, read `CTR_EL0`,
    /// execute `WFE` and perform cache maintenance.
    ///
    /// Hypervisor.framework requires the MMU to be switched on by the guest
    /// itself, so the vCPU starts with `mmu == false` and the boot code sets
    /// the value with `mmu == true`.
    pub const fn sctlr_el1(mmu: bool) -> u64 {
        let base = SCTLR_RES1
            | SCTLR_C
            | SCTLR_SA
            | SCTLR_SA0
            | SCTLR_I
            | SCTLR_DZE
            | SCTLR_UCT
            | SCTLR_NTWE
            | SCTLR_UCI;
        if mmu { base | SCTLR_M } else { base }
    }

    /// `MAIR_EL1`: attribute index 0 is Device-nGnRnE, index 1 is Normal
    /// write-back cacheable memory.
    pub const MAIR_EL1: u64 = 0xff00;

    /// The `MAIR_EL1` index used for all guest memory.
    pub const MAIR_NORMAL_INDEX: u64 = 1;

    /// Encodes the stage-1 output address size (`TCR_EL1.IPS`) for an IPA
    /// width in bits.
    pub const fn ips_for_ipa_bits(bits: u32) -> Option<u64> {
        match bits {
            32 => Some(0),
            36 => Some(1),
            40 => Some(2),
            42 => Some(3),
            44 => Some(4),
            48 => Some(5),
            52 => Some(6),
            _ => None,
        }
    }

    /// `TCR_EL1` for a 39-bit user address space with 4 KiB pages (3-level
    /// stage-1 tables starting at level 1), 16-bit ASIDs, translated through
    /// `TTBR0_EL1` only (`TTBR1_EL1` walks disabled), with write-back
    /// cacheable, inner-shareable table walks and top-byte-ignore for user
    /// addresses, which Linux enables and Android relies on for tagged
    /// pointers.
    pub const fn tcr_el1(ips: u64) -> u64 {
        const T0SZ: u64 = 64 - 39;
        const IRGN0_WBWA: u64 = 0b01 << 8;
        const ORGN0_WBWA: u64 = 0b01 << 10;
        const SH0_INNER: u64 = 0b11 << 12;
        // TG0 (bits [15:14]) is 0b00 for 4 KiB pages.
        const T1SZ: u64 = (64 - 39) << 16;
        const EPD1: u64 = 1 << 23;
        const IRGN1_WBWA: u64 = 0b01 << 24;
        const ORGN1_WBWA: u64 = 0b01 << 26;
        const SH1_INNER: u64 = 0b11 << 28;
        const TG1_4K: u64 = 0b10 << 30;
        const AS_16BIT: u64 = 1 << 36;
        const TBI0: u64 = 1 << 37;
        const FIXED: u64 = T0SZ
            + IRGN0_WBWA
            + ORGN0_WBWA
            + SH0_INNER
            + T1SZ
            + EPD1
            + IRGN1_WBWA
            + ORGN1_WBWA
            + SH1_INNER
            + TG1_4K
            + AS_16BIT
            + TBI0;
        FIXED + ((ips & 0b111) << 32)
    }

    /// `CPACR_EL1`: SIMD and floating point enabled at EL0 and EL1 (`FPEN`).
    pub const CPACR_EL1_FP_ENABLED: u64 = 0b11 << 20;

    /// `CNTKCTL_EL1`: EL0 may read the physical and virtual counters, which
    /// `clock_gettime` fast paths and benchmarks use.
    pub const CNTKCTL_EL1_EL0_COUNTERS: u64 = 0b11;

    /// `SPSR_EL1` for returning to EL0 (AArch64, `SP_EL0`, interrupts unmasked).
    pub const SPSR_EL0T: u64 = 0;
    /// `PSTATE.M[4:0]`: the execution state and exception level, `SPSR_EL0T`
    /// for a program.
    pub const PSTATE_MODE: u64 = 0x1f;

    /// `CPSR` for starting the vCPU at EL1 on `SP_EL1` with interrupts masked.
    pub const CPSR_EL1H_MASKED: u64 = 0x3c5;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hvc_immediate_encoding() {
        assert_eq!(insn::hvc(0), 0xd400_0002);
        assert_eq!(insn::hvc(15), 0xd400_01e2);
        assert_eq!(insn::hvc(0xffff), 0xd41f_ffe2);
    }

    #[test]
    fn tcr_matches_known_good_value() {
        // 48-bit IPS, 39-bit VA (T0SZ=T1SZ=25), 4 KiB pages, 16-bit ASIDs
        // (AS, bit 36), TBI0 (bit 37).
        assert_eq!(sysreg::tcr_el1(5), 0x35_b599_3519);
        assert_eq!(sysreg::ips_for_ipa_bits(36), Some(1));
        assert_eq!(sysreg::ips_for_ipa_bits(37), None);
    }

    #[test]
    fn sctlr_differs_only_in_mmu_bit() {
        assert_eq!(sysreg::sctlr_el1(true) ^ sysreg::sctlr_el1(false), 1);
        // Alignment checking (A, bit 1) must stay off: Linux code relies on
        // unaligned accesses.
        assert_eq!(sysreg::sctlr_el1(true) & 0b10, 0);
    }

    #[test]
    fn syndrome_fields() {
        // A data abort from EL0: write, translation fault at level 3.
        let esr = u64::from(esr::EC_DABT_LOWER) << 26 | 1 << 25 | 1 << 6 | 0x07;
        assert_eq!(esr::ec(esr), esr::EC_DABT_LOWER);
        assert!(esr::is_write(esr));
        assert_eq!(esr::fault_kind(esr), esr::FaultKind::Translation);
        assert!(!esr::far_not_valid(esr));
        // Cache maintenance sets WnR but is not a write.
        assert!(!esr::is_write(esr | 1 << 8));
        assert_eq!(esr::fault_kind(0x0d), esr::FaultKind::Permission);
        assert_eq!(esr::fault_kind(0x09), esr::FaultKind::AccessFlag);
        assert_eq!(esr::fault_kind(0x21), esr::FaultKind::Alignment);
        assert_eq!(esr::fault_kind(0x10), esr::FaultKind::Other);
        assert_eq!(esr::hvc_immediate(0x5a00_0008), 8);
        assert_eq!(esr::hvc_immediate(u64::MAX), 0xffff);
    }
}
