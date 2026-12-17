//! A thread's user registers, and the signal frame arm64 Linux builds from
//! them on the user stack when it runs a handler (`struct rt_sigframe` in
//! `arch/arm64/kernel/signal.c`):
//!
//! ```text
//! frame + 0      siginfo_t                      128 bytes
//! frame + 128    struct ucontext                4560 bytes
//!                  uc_flags, uc_link, uc_stack, uc_sigmask, padding
//!                  uc_mcontext (struct sigcontext, 16-byte aligned):
//!                    fault_address, regs[31], sp, pc, pstate,
//!                    __reserved[4096]: fpsimd_context, then a terminator
//! frame + 4688   struct frame_record { fp, lr } (x29 points here)
//! ```
//!
//! Handlers and unwinders read and change these fields (ART's fault handler
//! moves `pc` to its own code), and `rt_sigreturn` restores from them, so
//! the layout must match the kernel's exactly.

use crate::layout::to_usize;

/// The registers of a thread at user level.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UserRegs {
    /// `x0`–`x30`.
    pub x: [u64; 31],
    /// `SP_EL0`.
    pub sp: u64,
    /// Where it runs next.
    pub pc: u64,
    /// `PSTATE`, as `SPSR_EL1` holds it for EL0.
    pub pstate: u64,
    /// `v0`–`v31`.
    pub v: [u128; 32],
    /// `FPSR`.
    pub fpsr: u64,
    /// `FPCR`.
    pub fpcr: u64,
}

impl core::fmt::Debug for UserRegs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserRegs")
            .field("pc", &format_args!("{:#x}", self.pc))
            .field("sp", &format_args!("{:#x}", self.sp))
            .field("pstate", &format_args!("{:#x}", self.pstate))
            .finish_non_exhaustive()
    }
}

/// `PSTATE` bits a program may set: the condition flags, DIT, SSBS and
/// BTYPE. The rest select the exception level or mask exceptions.
const USER_PSTATE: u64 = 0xf000_0000 | 1 << 24 | 1 << 12 | 0b11 << 10;
/// `PSTATE.BTYPE`, which Linux clears when it enters a handler.
pub(crate) const PSTATE_BTYPE: u64 = 0b11 << 10;
/// Mode bits (`M[4:0]`, 0 is AArch64 EL0t) and the D, A, I and F masks:
/// a restored `PSTATE` must have all of them clear.
const PSTATE_PRIVILEGED: u64 = 0x1f | 0xf << 6;

/// Size of `siginfo_t`.
pub(crate) const SIGINFO_SIZE: usize = 128;
/// Size of `struct rt_sigframe`, a multiple of 16.
pub(crate) const FRAME_SIZE: u64 = 4688;
/// Size of `struct frame_record`.
pub(crate) const RECORD_SIZE: u64 = 16;
/// Offset of the `ucontext` in the frame.
pub(crate) const UCONTEXT: usize = SIGINFO_SIZE;

// Offsets within the frame.
const UC_STACK: usize = UCONTEXT + 16;
const UC_SIGMASK: usize = UCONTEXT + 40;
const MCONTEXT: usize = UCONTEXT + 176;
const FAULT_ADDRESS: usize = MCONTEXT;
const REGS: usize = MCONTEXT + 8;
const SP: usize = REGS + 31 * 8;
const PC: usize = SP + 8;
const PSTATE: usize = PC + 8;
const RESERVED: usize = MCONTEXT + 288;
const RESERVED_SIZE: usize = 4096;

/// `struct fpsimd_context`: magic, size, fpsr, fpcr, then `vregs[32]`.
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: usize = 528;
/// `struct esr_context`, which Linux adds for faults; accepted on return.
const ESR_MAGIC: u32 = 0x4553_5201;
/// `struct stack_t`: `ss_sp`, `ss_flags` (and padding), `ss_size`.
pub(crate) const STACK_T_SIZE: usize = 24;

/// What goes into a new signal frame besides the registers.
pub(crate) struct FrameContents<'a> {
    pub(crate) info: &'a [u8; SIGINFO_SIZE],
    /// The alternate stack as it was, a `stack_t`.
    pub(crate) stack: [u8; STACK_T_SIZE],
    /// The signal mask to restore.
    pub(crate) mask: u64,
    /// The faulting address, for faults.
    pub(crate) fault_address: u64,
}

/// Lays out the frame for `regs`.
pub(crate) fn encode(regs: &UserRegs, contents: &FrameContents<'_>) -> Vec<u8> {
    let mut frame = vec![0u8; to_usize(FRAME_SIZE)];
    let mut put = |at: usize, bytes: &[u8]| frame[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, contents.info);
    put(UC_STACK, &contents.stack);
    put(UC_SIGMASK, &contents.mask.to_le_bytes());
    put(FAULT_ADDRESS, &contents.fault_address.to_le_bytes());
    for (i, x) in regs.x.iter().enumerate() {
        put(REGS + i * 8, &x.to_le_bytes());
    }
    put(SP, &regs.sp.to_le_bytes());
    put(PC, &regs.pc.to_le_bytes());
    put(PSTATE, &regs.pstate.to_le_bytes());
    put(RESERVED, &FPSIMD_MAGIC.to_le_bytes());
    put(
        RESERVED + 4,
        &u32::try_from(FPSIMD_SIZE).expect("small").to_le_bytes(),
    );
    // The architecture defines only the low 32 bits of FPSR and FPCR: the
    // first four little-endian bytes.
    put(RESERVED + 8, &regs.fpsr.to_le_bytes()[..4]);
    put(RESERVED + 12, &regs.fpcr.to_le_bytes()[..4]);
    for (i, v) in regs.v.iter().enumerate() {
        put(RESERVED + 16 + i * 16, &v.to_le_bytes());
    }
    // The terminator after it is already zero.
    frame
}

/// What `rt_sigreturn` restores from a frame.
#[derive(Debug)]
pub(crate) struct Restored {
    pub(crate) regs: UserRegs,
    pub(crate) mask: u64,
    pub(crate) stack: [u8; STACK_T_SIZE],
}

/// Why a frame cannot be restored; the kernel answers with `SIGSEGV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BadFrame {
    /// The `PSTATE` would leave EL0 or mask exceptions.
    Pstate,
    /// The records in `__reserved` are malformed or lack FP/SIMD state.
    Records,
}

/// Reads back a frame, which the handler may have changed.
pub(crate) fn decode(frame: &[u8]) -> Result<Restored, BadFrame> {
    assert_eq!(frame.len(), to_usize(FRAME_SIZE));
    let u64_at = |at: usize| u64::from_le_bytes(frame[at..at + 8].try_into().expect("8 bytes"));
    let u32_at = |at: usize| u32::from_le_bytes(frame[at..at + 4].try_into().expect("4 bytes"));
    let mut regs = UserRegs::default();
    for (i, x) in regs.x.iter_mut().enumerate() {
        *x = u64_at(REGS + i * 8);
    }
    regs.sp = u64_at(SP);
    regs.pc = u64_at(PC);
    let pstate = u64_at(PSTATE);
    if pstate & PSTATE_PRIVILEGED != 0 {
        return Err(BadFrame::Pstate);
    }
    regs.pstate = pstate & USER_PSTATE;

    let mut fpsimd = false;
    let mut at = RESERVED;
    // Records are 16-byte aligned and must leave room for the 8-byte
    // terminator, so every non-terminator record ends at or before this limit.
    let limit = RESERVED + RESERVED_SIZE - 16;
    loop {
        let (magic, size) = (u32_at(at), to_usize(u32_at(at + 4).into()));
        if magic == 0 && size == 0 {
            break;
        }
        if size > limit - at {
            return Err(BadFrame::Records);
        }
        match magic {
            FPSIMD_MAGIC if size == FPSIMD_SIZE && !fpsimd => {
                regs.fpsr = u32_at(at + 8).into();
                regs.fpcr = u32_at(at + 12).into();
                for (i, v) in regs.v.iter_mut().enumerate() {
                    let start = at + 16 + i * 16;
                    *v =
                        u128::from_le_bytes(frame[start..start + 16].try_into().expect("16 bytes"));
                }
                fpsimd = true;
            }
            ESR_MAGIC if size == 16 => {}
            _ => return Err(BadFrame::Records),
        }
        at += size;
    }
    if !fpsimd {
        return Err(BadFrame::Records);
    }
    Ok(Restored {
        regs,
        mask: u64_at(UC_SIGMASK),
        stack: frame[UC_STACK..UC_STACK + STACK_T_SIZE]
            .try_into()
            .expect("stack_t"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs() -> UserRegs {
        let mut regs = UserRegs::default();
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = 0x1000 + i as u64;
        }
        for (i, v) in regs.v.iter_mut().enumerate() {
            *v = u128::MAX - i as u128;
        }
        regs.sp = 0x7fff_0000;
        regs.pc = 0x40_1234;
        regs.pstate = 0x6000_0000; // Z and C
        regs.fpsr = 0x10;
        regs.fpcr = 0x40_0000;
        regs
    }

    fn contents(info: &[u8; SIGINFO_SIZE]) -> FrameContents<'_> {
        FrameContents {
            info,
            stack: [7; STACK_T_SIZE],
            mask: 0x8000_0000_0000_0001,
            fault_address: 0xdead,
        }
    }

    #[test]
    fn the_layout_matches_the_kernels() {
        // Offsets the kernel's structures fix (and that libunwindstack and
        // ART hard-code): uc_mcontext at 176 in the ucontext, regs at 8 in
        // it, pc at 264 and __reserved at 288.
        assert_eq!(MCONTEXT - UCONTEXT, 176);
        assert_eq!(PC - MCONTEXT, 264);
        assert_eq!(RESERVED - MCONTEXT, 288);
        assert_eq!(to_usize(FRAME_SIZE), RESERVED + RESERVED_SIZE);
        assert_eq!(FRAME_SIZE % 16, 0);

        let info = [3; SIGINFO_SIZE];
        let frame = encode(&regs(), &contents(&info));
        let word = |at: usize| u64::from_le_bytes(frame[at..at + 8].try_into().unwrap());
        assert_eq!(&frame[..SIGINFO_SIZE], &info);
        assert_eq!(word(UC_SIGMASK), 0x8000_0000_0000_0001);
        assert_eq!(word(FAULT_ADDRESS), 0xdead);
        assert_eq!(word(REGS + 30 * 8), 0x1000 + 30);
        assert_eq!(word(PC), 0x40_1234);
        assert_eq!(word(RESERVED), u64::from(FPSIMD_MAGIC) | 528 << 32);
        assert_eq!(word(RESERVED + FPSIMD_SIZE), 0, "terminator");
    }

    #[test]
    fn a_frame_restores_what_it_saved() {
        let info = [0; SIGINFO_SIZE];
        let frame = encode(&regs(), &contents(&info));
        let restored = decode(&frame).unwrap();
        assert!(restored.regs == regs());
        assert_eq!(restored.mask, 0x8000_0000_0000_0001);
        assert_eq!(restored.stack, [7; STACK_T_SIZE]);
    }

    #[test]
    fn handlers_may_change_registers_but_not_privilege() {
        let info = [0; SIGINFO_SIZE];
        let mut frame = encode(&regs(), &contents(&info));
        frame[PC..PC + 8].copy_from_slice(&0x50_0000u64.to_le_bytes());
        assert_eq!(decode(&frame).unwrap().regs.pc, 0x50_0000);

        for bad in [
            0x5u64, /* EL1h */
            0x10,   /* AArch32 */
            1 << 7, /* IRQs masked */
        ] {
            frame[PSTATE..PSTATE + 8].copy_from_slice(&bad.to_le_bytes());
            assert_eq!(decode(&frame).unwrap_err(), BadFrame::Pstate, "{bad:#x}");
        }
        // Bits that are not the program's to set are dropped.
        frame[PSTATE..PSTATE + 8].copy_from_slice(&(0x8000_0000u64 | 1 << 21).to_le_bytes());
        assert_eq!(decode(&frame).unwrap().regs.pstate, 0x8000_0000);
    }

    #[test]
    fn records_must_be_well_formed() {
        let info = [0; SIGINFO_SIZE];
        let good = encode(&regs(), &contents(&info));
        let with = |at: usize, magic: u32, size: u32| {
            let mut frame = good.clone();
            frame[at..at + 4].copy_from_slice(&magic.to_le_bytes());
            frame[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
            frame
        };
        // An esr_context after the FP/SIMD state is fine.
        assert!(decode(&with(RESERVED + FPSIMD_SIZE, ESR_MAGIC, 16)).is_ok());

        // Fill __reserved with ESR records right up to an FPSIMD record: 222
        // leaves 16 bytes for the terminator (valid); 223 leaves none; 224
        // runs past the end of the frame and must not panic.
        let padded = |esr_count: usize| {
            let mut frame = good.clone();
            frame[RESERVED..RESERVED + RESERVED_SIZE].fill(0);
            for i in 0..esr_count {
                let at = RESERVED + i * 16;
                frame[at..at + 4].copy_from_slice(&ESR_MAGIC.to_le_bytes());
                frame[at + 4..at + 8].copy_from_slice(&16u32.to_le_bytes());
            }
            let at = RESERVED + esr_count * 16;
            frame[at..at + 4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
            frame[at + 4..at + 8].copy_from_slice(&528u32.to_le_bytes());
            frame
        };
        assert!(decode(&padded(222)).is_ok());
        assert_eq!(decode(&padded(223)).unwrap_err(), BadFrame::Records);
        assert_eq!(decode(&padded(224)).unwrap_err(), BadFrame::Records);

        for frame in [
            with(RESERVED, 0, 0),                               // no FP/SIMD state
            with(RESERVED, FPSIMD_MAGIC, 512),                  // wrong size
            with(RESERVED + FPSIMD_SIZE, 0x1234_5678, 16),      // unknown record
            with(RESERVED + FPSIMD_SIZE, ESR_MAGIC, 0x10_0000), // runs off the end
            with(RESERVED + FPSIMD_SIZE, FPSIMD_MAGIC, 528),    // twice
            with(RESERVED + FPSIMD_SIZE, 0, 16),                // zero magic, non-zero size
            with(RESERVED + FPSIMD_SIZE, ESR_MAGIC, 0),         // non-zero magic, zero size
        ] {
            assert_eq!(decode(&frame).unwrap_err(), BadFrame::Records);
        }
    }
}
