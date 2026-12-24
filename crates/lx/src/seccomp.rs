//! Seccomp filters: small programs that say which system calls a thread may
//! make.
//!
//! A thread gives itself a filter, in the BPF that packet filters first
//! used, and cannot take it back. Each call the thread makes is first shown
//! to its filters as a [`Call`], and the strictest answer decides. Android's
//! media services will not run without theirs.
//!
//! A program has two 32-bit registers, `A` and `X`, and 16 words of memory.
//! It only jumps forward, so it ends.

use std::sync::Arc;

use crate::errno::Errno;

/// The most instructions a program has (`BPF_MAXINSNS`).
pub const MAX_INSTRUCTIONS: usize = 4096;
/// The most a thread's programs may have together, counting
/// [`PER_PROGRAM`] more for each (`MAX_INSNS_PER_PATH`).
const MAX_TOGETHER: usize = 32768;
const PER_PROGRAM: usize = 4;
/// `struct sock_filter`'s size.
pub const INSTRUCTION_SIZE: usize = 8;
/// `struct seccomp_data`'s size, which a program loads from.
const DATA_SIZE: u32 = 64;
/// `AUDIT_ARCH_AARCH64`.
pub const ARCH: u32 = 0xc000_00b7;

/// The words of memory a program has (`BPF_MEMWORDS`).
const MEMORY: usize = 16;

/// Instructions, by their codes: those seccomp takes.
mod op {
    pub(super) const LD_IMM: u16 = 0x00;
    pub(super) const LDX_IMM: u16 = 0x01;
    pub(super) const ST: u16 = 0x02;
    pub(super) const STX: u16 = 0x03;
    pub(super) const JA: u16 = 0x05;
    pub(super) const RET_K: u16 = 0x06;
    pub(super) const TAX: u16 = 0x07;
    pub(super) const RET_A: u16 = 0x16;
    pub(super) const LD_ABS: u16 = 0x20;
    pub(super) const LD_MEM: u16 = 0x60;
    pub(super) const LDX_MEM: u16 = 0x61;
    pub(super) const LD_LEN: u16 = 0x80;
    pub(super) const LDX_LEN: u16 = 0x81;
    pub(super) const NEG: u16 = 0x84;
    pub(super) const TXA: u16 = 0x87;
    /// Set if arithmetic or a comparison is with `X`, not the constant.
    pub(super) const X: u16 = 0x08;
}

/// One instruction (`struct sock_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Instruction {
    code: u16,
    if_true: u8,
    if_false: u8,
    k: u32,
}

/// Two-operand arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alu {
    Add,
    Sub,
    Mul,
    Div,
    Or,
    And,
    Lsh,
    Rsh,
    Xor,
}

/// A comparison of `A` with an operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Test {
    Equal,
    Greater,
    GreaterOrEqual,
    AnySet,
}

impl Instruction {
    /// The arithmetic it does, if it does any, and whether with `X`.
    fn alu(self) -> Option<(Alu, bool)> {
        let alu = match self.code & !op::X {
            0x04 => Alu::Add,
            0x14 => Alu::Sub,
            0x24 => Alu::Mul,
            0x34 => Alu::Div,
            0x44 => Alu::Or,
            0x54 => Alu::And,
            0x64 => Alu::Lsh,
            0x74 => Alu::Rsh,
            0xa4 => Alu::Xor,
            _ => return None,
        };
        Some((alu, self.code & op::X != 0))
    }

    /// The comparison it jumps by, if it does, and whether with `X`.
    fn test(self) -> Option<(Test, bool)> {
        let test = match self.code & !op::X {
            0x15 => Test::Equal,
            0x25 => Test::Greater,
            0x35 => Test::GreaterOrEqual,
            0x45 => Test::AnySet,
            _ => return None,
        };
        Some((test, self.code & op::X != 0))
    }

    /// Whether it is one seccomp takes, with `left` instructions after it.
    fn is_valid(self, left: usize) -> bool {
        let k = usize::try_from(self.k).unwrap_or(usize::MAX);
        if let Some((alu, with_x)) = self.alu() {
            return with_x
                || match alu {
                    Alu::Div => k != 0,
                    Alu::Lsh | Alu::Rsh => k < 32,
                    _ => true,
                };
        }
        if self.test().is_some() {
            return usize::from(self.if_true.max(self.if_false)) < left;
        }
        match self.code {
            op::JA => k < left,
            op::LD_ABS => self.k < DATA_SIZE && self.k.is_multiple_of(4),
            op::LD_MEM | op::LDX_MEM | op::ST | op::STX => k < MEMORY,
            op::LD_IMM
            | op::LDX_IMM
            | op::LD_LEN
            | op::LDX_LEN
            | op::RET_K
            | op::RET_A
            | op::TAX
            | op::TXA
            | op::NEG => true,
            _ => false,
        }
    }
}

/// A call, as filters see it (`struct seccomp_data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call {
    /// Its number.
    pub number: u32,
    /// The address after its `svc`.
    pub pc: u64,
    /// Its arguments.
    pub args: [u64; 6],
}

impl Call {
    fn words(&self) -> [u32; DATA_SIZE as usize / 4] {
        let mut words = [0; DATA_SIZE as usize / 4];
        words[0] = self.number;
        words[1] = ARCH;
        let long = [self.pc].into_iter().chain(self.args);
        for (pair, value) in words[2..].as_chunks_mut::<2>().0.iter_mut().zip(long) {
            let bytes = value.to_le_bytes();
            pair[0] = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            pair[1] = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        }
        words
    }
}

/// What a filter says of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The process dies of `SIGSYS`.
    KillProcess,
    /// The thread does.
    KillThread,
    /// The thread gets a `SIGSYS`, with this in `si_errno`.
    Trap(u16),
    /// The call fails with this error, which may be 0.
    Errno(u16),
    /// A tracer or a supervisor decides. There is none.
    Ask,
    /// The call is made.
    Allow,
}

impl Action {
    /// What a program's result means. Linux ends the process for one it
    /// does not know.
    pub fn of(result: u32) -> Self {
        let data = u16::try_from(result & 0xffff).expect("16 bits");
        match result & 0xffff_0000 {
            0 => Self::KillThread,
            0x0003_0000 => Self::Trap(data),
            0x0005_0000 => Self::Errno(data),
            // To a supervisor (`USER_NOTIF`), and to a tracer.
            0x7fc0_0000 | 0x7ff0_0000 => Self::Ask,
            // The first is also logged.
            0x7ffc_0000 | 0x7fff_0000 => Self::Allow,
            _ => Self::KillProcess,
        }
    }
}

/// A filter.
#[derive(Debug, PartialEq, Eq)]
pub struct Program(Vec<Instruction>);

impl Program {
    /// The program in `bytes`, an array of `struct sock_filter`, or
    /// `EINVAL` if it is not one seccomp takes.
    pub fn new(bytes: &[u8]) -> Result<Self, Errno> {
        let instructions: Vec<Instruction> = bytes
            .as_chunks::<INSTRUCTION_SIZE>()
            .0
            .iter()
            .map(|b| Instruction {
                code: u16::from_le_bytes([b[0], b[1]]),
                if_true: b[2],
                if_false: b[3],
                k: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            })
            .collect();
        let count = instructions.len();
        let valid = instructions
            .iter()
            .enumerate()
            .all(|(at, i)| i.is_valid(count - at - 1));
        let ends = instructions
            .last()
            .is_some_and(|i| matches!(i.code, op::RET_K | op::RET_A));
        if !valid || !ends || count > MAX_INSTRUCTIONS {
            return Err(Errno::EINVAL);
        }
        Ok(Self(instructions))
    }

    /// Its result for a call with these words.
    fn run(&self, call: &[u32; DATA_SIZE as usize / 4]) -> u32 {
        let (mut a, mut x) = (0u32, 0u32);
        let mut memory = [0u32; MEMORY];
        let mut rest = self.0.iter();
        while let Some(&i) = rest.next() {
            let index = i.k as usize;
            let operand = |with_x: bool| if with_x { x } else { i.k };
            if let Some((alu, with_x)) = i.alu() {
                let by = operand(with_x);
                a = match alu {
                    Alu::Add => a.wrapping_add(by),
                    Alu::Sub => a.wrapping_sub(by),
                    Alu::Mul => a.wrapping_mul(by),
                    // A program that divides by 0 ends there, with 0.
                    Alu::Div => match a.checked_div(by) {
                        Some(quotient) => quotient,
                        None => return 0,
                    },
                    Alu::Or => a | by,
                    Alu::And => a & by,
                    Alu::Lsh => a.wrapping_shl(by),
                    Alu::Rsh => a.wrapping_shr(by),
                    Alu::Xor => a ^ by,
                };
                continue;
            }
            let skip = if let Some((test, with_x)) = i.test() {
                let with = operand(with_x);
                let holds = match test {
                    Test::Equal => a == with,
                    Test::Greater => a > with,
                    Test::GreaterOrEqual => a >= with,
                    Test::AnySet => a & with != 0,
                };
                usize::from(if holds { i.if_true } else { i.if_false })
            } else {
                match i.code {
                    op::RET_K => return i.k,
                    op::RET_A => return a,
                    op::LD_ABS => a = call[index / 4],
                    op::LD_IMM => a = i.k,
                    op::LDX_IMM => x = i.k,
                    op::LD_LEN => a = DATA_SIZE,
                    op::LDX_LEN => x = DATA_SIZE,
                    op::LD_MEM => a = memory[index],
                    op::LDX_MEM => x = memory[index],
                    op::ST => memory[index] = a,
                    op::STX => memory[index] = x,
                    op::TAX => x = a,
                    op::TXA => a = x,
                    op::NEG => a = a.wrapping_neg(),
                    _ => {}
                }
                if i.code == op::JA { index } else { 0 }
            };
            if skip > 0 {
                rest.nth(skip - 1);
            }
        }
        unreachable!("the last instruction returns")
    }
}

/// A thread's filters, the oldest first. New threads and processes start
/// with their maker's.
#[derive(Debug, Clone, Default)]
pub struct Filters(Vec<Arc<Program>>);

impl Filters {
    /// How many there are.
    pub fn count(&self) -> usize {
        self.0.len()
    }

    /// `/proc`'s `Seccomp` and `PR_GET_SECCOMP`: 2 (`SECCOMP_MODE_FILTER`)
    /// if there are any.
    pub fn mode(&self) -> u64 {
        if self.0.is_empty() { 0 } else { 2 }
    }

    /// Adds one, or gives `ENOMEM` if they would be too long together.
    pub fn add(&mut self, program: Program) -> Result<(), Errno> {
        let there = self.0.iter().map(|p| p.0.len() + PER_PROGRAM);
        if there.sum::<usize>() + program.0.len() > MAX_TOGETHER {
            return Err(Errno::ENOMEM);
        }
        self.0.push(Arc::new(program));
        Ok(())
    }

    /// Whether these are `others`, and perhaps more added since.
    pub fn start_with(&self, others: &Self) -> bool {
        let mut own = self.0.iter();
        others
            .0
            .iter()
            .all(|other| own.next().is_some_and(|p| Arc::ptr_eq(p, other)))
    }

    /// What they say of `call`: the strictest answer, and of equally strict
    /// ones the newest filter's.
    pub fn check(&self, call: &Call) -> Action {
        let words = call.words();
        let results = self.0.iter().rev().map(|p| p.run(&words));
        // As signed numbers, the strictest is the lowest.
        let strictest = results.min_by_key(|r| (r & 0xffff_0000).cast_signed());
        strictest.map_or(Action::Allow, Action::of)
    }
}

#[cfg(test)]
pub(crate) mod testing {
    /// A program of these `(code, if_true, if_false, k)`, as in memory.
    pub(crate) fn program(instructions: &[(u16, u8, u8, u32)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &(code, if_true, if_false, k) in instructions {
            bytes.extend(code.to_le_bytes());
            bytes.extend([if_true, if_false]);
            bytes.extend(k.to_le_bytes());
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::testing::program;
    use super::*;

    const CALL: Call = Call {
        number: 56,
        pc: 0x1_0000_0002,
        args: [0x3_0000_0004, 5, 6, 7, 8, 0x9_0000_000a],
    };

    /// What a program of `instructions`, then a return of `A`, gives.
    fn run(instructions: &[(u16, u8, u8, u32)]) -> u32 {
        let mut all = instructions.to_vec();
        all.push((op::RET_A, 0, 0, 0));
        Program::new(&program(&all)).unwrap().run(&CALL.words())
    }

    #[test]
    fn programs_load_the_call() {
        let loaded: Vec<u32> = (0..16).map(|w| run(&[(op::LD_ABS, 0, 0, w * 4)])).collect();
        assert_eq!(
            loaded,
            [56, ARCH, 2, 1, 4, 3, 5, 0, 6, 0, 7, 0, 8, 0, 10, 9]
        );
        assert_eq!(run(&[(op::LD_LEN, 0, 0, 0)]), 64);
        assert_eq!(run(&[(op::LDX_LEN, 0, 0, 0), (op::TXA, 0, 0, 0)]), 64);
    }

    #[test]
    fn programs_compute() {
        // With 100 in A, and the operand as the constant, then in X.
        for (code, by, result) in [
            (0x04, 7, 107),
            (0x04, u32::MAX, 99),
            (0x14, 101, u32::MAX),
            (0x24, 3, 300),
            (0x24, 0x8000_0000, 0),
            (0x34, 7, 14),
            (0x44, 3, 103),
            (0x44, 0x24, 100),
            (0x54, 0x24, 0x24),
            (0x54, 3, 0),
            (0x64, 3, 800),
            (0x74, 2, 25),
            (0xa4, 0x65, 1),
        ] {
            let a = (op::LD_IMM, 0, 0, 100);
            assert_eq!(run(&[a, (code, 0, 0, by)]), result, "{code:#x} {by}");
            let with_x = [a, (op::LDX_IMM, 0, 0, by), (code | op::X, 0, 0, 0)];
            assert_eq!(run(&with_x), result, "{code:#x} {by} in X");
        }
        let a = (op::LD_IMM, 0, 0, 100);
        assert_eq!(run(&[a, (op::NEG, 0, 0, 0)]), 100u32.wrapping_neg());
        assert_eq!(run(&[a, (0x3c, 0, 0, 0)]), 0, "divided by X's 0");
    }

    #[test]
    fn programs_move_words() {
        let through_x = [
            (op::LD_IMM, 0, 0, 9),
            (op::ST, 0, 0, 15),
            (op::LDX_MEM, 0, 0, 15),
            (op::LD_IMM, 0, 0, 1),
            (op::STX, 0, 0, 3),
            (op::LD_MEM, 0, 0, 3),
        ];
        assert_eq!(run(&through_x), 9);
        let swapped = [
            (op::LD_IMM, 0, 0, 5),
            (op::TAX, 0, 0, 0),
            (op::LD_IMM, 0, 0, 1),
            (op::TXA, 0, 0, 0),
        ];
        assert_eq!(run(&swapped), 5);
    }

    #[test]
    fn programs_jump_forward() {
        // The answer is 1 if the test holds and 2 if not.
        let answer = |code: u16, a: u32, with: u32| {
            let first = [(op::LD_IMM, 0, 0, a), (op::LDX_IMM, 0, 0, with)];
            let rest = |code, k| {
                let mut all = first.to_vec();
                all.extend([(code, 1, 0, k), (op::RET_K, 0, 0, 2), (op::RET_K, 0, 0, 1)]);
                Program::new(&program(&all)).unwrap().run(&CALL.words())
            };
            let result = rest(code, with);
            assert_eq!(rest(code | op::X, 0), result, "{code:#x} with X");
            result
        };
        for (code, holds) in [
            (0x15, [false, true, false]),
            (0x25, [false, false, true]),
            (0x35, [false, true, true]),
        ] {
            for (a, holds) in [4, 5, 6].into_iter().zip(holds) {
                assert_eq!(answer(code, a, 5) == 1, holds, "{code:#x} {a}");
            }
        }
        assert_eq!(answer(0x45, 6, 4), 1);
        assert_eq!(answer(0x45, 6, 9), 2);
        let over = [
            (op::JA, 0, 0, 1),
            (op::RET_K, 0, 0, 1),
            (op::LD_IMM, 0, 0, 8),
        ];
        assert_eq!(run(&over), 8);
        let on = [(op::JA, 0, 0, 0), (op::LD_IMM, 0, 0, 8)];
        assert_eq!(run(&on), 8);
    }

    #[test]
    fn programs_linux_refuses_are_refused() {
        let ret = (op::RET_K, 0, 0, 0);
        let refused =
            |all: &[(u16, u8, u8, u32)]| Program::new(&program(all)) == Err(Errno::EINVAL);
        assert!(refused(&[]), "empty");
        assert!(refused(&[(op::LD_IMM, 0, 0, 0)]), "no return");
        for bad in [
            // Past the call, and not a word of it.
            (op::LD_ABS, 0, 0, 64),
            (op::LD_ABS, 0, 0, 2),
            // A byte, and a packet's length of header.
            (0x30, 0, 0, 0),
            (0xb1, 0, 0, 0),
            (op::LD_MEM, 0, 0, 16),
            (op::LDX_MEM, 0, 0, 16),
            (op::ST, 0, 0, 16),
            (op::STX, 0, 0, 16),
            (0x34, 0, 0, 0),
            (0x64, 0, 0, 32),
            (0x74, 0, 0, 32),
            // A remainder, which packet filters have.
            (0x94, 0, 0, 1),
            // Jumps to the end.
            (op::JA, 0, 0, 1),
            (0x15, 1, 0, 0),
            (0x15, 0, 1, 0),
        ] {
            assert!(refused(&[bad, ret]), "{bad:x?}");
        }
        for good in [
            (op::LD_ABS, 0, 0, 60),
            (op::ST, 0, 0, 15),
            (0x34, 0, 0, 1),
            (0x64, 0, 0, 31),
            (0x3c, 0, 0, 0),
            (op::JA, 0, 0, 0),
        ] {
            assert!(!refused(&[good, ret]), "{good:x?}");
        }
        assert!(!refused(&[ret; MAX_INSTRUCTIONS]));
        assert!(refused(&[ret; MAX_INSTRUCTIONS + 1]));
    }

    #[test]
    fn results_are_actions() {
        for (result, action) in [
            (0x8000_0000, Action::KillProcess),
            (0, Action::KillThread),
            (0x0003_0007, Action::Trap(7)),
            (0x0005_000d, Action::Errno(13)),
            (0x7fc0_0000, Action::Ask),
            (0x7ff0_0001, Action::Ask),
            (0x7ffc_0000, Action::Allow),
            (0x7fff_0000, Action::Allow),
            (0x1234_0000, Action::KillProcess),
        ] {
            assert_eq!(Action::of(result), action, "{result:#x}");
        }
    }

    #[test]
    fn the_strictest_filter_decides() {
        let returning = |k| Program::new(&program(&[(op::RET_K, 0, 0, k)])).unwrap();
        let mut filters = Filters::default();
        assert_eq!(filters.check(&CALL), Action::Allow, "no filter");
        for (result, action) in [
            (0x7fff_0000, Action::Allow),
            (0x0005_0001, Action::Errno(1)),
            (0x0005_0002, Action::Errno(2)),
            (0x7fff_0000, Action::Errno(2)),
            (0, Action::KillThread),
            (0x8000_0000, Action::KillProcess),
            (0, Action::KillProcess),
        ] {
            filters.add(returning(result)).unwrap();
            assert_eq!(filters.check(&CALL), action, "{result:#x}");
        }
        assert_eq!(filters.count(), 7);
    }

    #[test]
    fn filters_have_a_length_together() {
        let long = |n| Program::new(&program(&vec![(op::RET_K, 0, 0, 0); n])).unwrap();
        let mut filters = Filters::default();
        for _ in 0..7 {
            filters.add(long(4096)).unwrap();
        }
        // 4096 less the 28 counted for those seven.
        assert_eq!(filters.add(long(4069)), Err(Errno::ENOMEM));
        assert_eq!(filters.count(), 7);
        filters.add(long(4068)).unwrap();
        assert_eq!(filters.add(long(1)), Err(Errno::ENOMEM));
    }
}
