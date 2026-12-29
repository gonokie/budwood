//! Address space identifiers (ASIDs), which tag a program's translations in
//! the TLB.
//!
//! A CPU may compare only 8 bits of an ASID, as an M3 Max does in a virtual
//! machine (`ID_AA64MMFR0_EL1.ASIDBits` is 0), so there are 255 for any number
//! of address spaces: 0 is the boot page tables'. As in Linux, an address space
//! gets one when a CPU takes it on, and they are given out in generations.
//! None is given out twice in one. Once all are gone, the next generation
//! starts: only the address spaces that CPUs hold keep theirs, and each CPU
//! drops every translation before it takes one of the new generation.

use std::sync::{Mutex, PoisonError};

/// How many ASIDs the CPU tells apart, 0 included.
const COUNT: usize = 1 << 8;

/// The ASID an address space was last given, and in which generation. The
/// default is of no generation: it was given none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Asid {
    generation: u64,
    number: u8,
}

impl Asid {
    /// The number that tags translations.
    pub fn number(self) -> u8 {
        self.number
    }
}

/// What a CPU does to take on an address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct Switch {
    /// The value for `TTBR0_EL1`.
    pub ttbr0: u64,
    /// Whether the CPU must first drop every address space's translations,
    /// with page tables loaded that are never freed and whose ASID is 0.
    pub flush_all: bool,
}

/// One CPU, as the ASIDs see it.
#[derive(Debug, Clone, Copy, Default)]
struct Cpu {
    /// What it holds, and may run with at any time.
    holds: Asid,
    /// The last generation it dropped every translation for.
    flushed: u64,
}

#[derive(Debug)]
struct State {
    generation: u64,
    given: [bool; COUNT],
    cpus: Vec<Cpu>,
}

/// Gives out the ASIDs of one virtual machine.
#[derive(Debug)]
pub(crate) struct Asids(Mutex<State>);

impl Default for Asids {
    fn default() -> Self {
        let mut given = [false; COUNT];
        given[0] = true;
        Self(Mutex::new(State {
            generation: 1,
            given,
            cpus: Vec::new(),
        }))
    }
}

impl Asids {
    /// The ASID with which CPU number `cpu` takes on the address space that
    /// was last given `last`, and whether it must drop every translation
    /// before. There must be fewer CPUs than ASIDs.
    pub(crate) fn take_on(&self, cpu: usize, last: Asid) -> (Asid, bool) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.cpus.len() <= cpu {
            // The ASIDs of the first generation are new to every CPU.
            state.cpus.resize(
                cpu + 1,
                Cpu {
                    holds: Asid::default(),
                    flushed: 1,
                },
            );
        }
        let asid = state.current(last);
        let generation = state.generation;
        let cpu = &mut state.cpus[cpu];
        cpu.holds = asid;
        let flush = cpu.flushed != generation;
        cpu.flushed = generation;
        (asid, flush)
    }
}

impl State {
    /// `last` if it is of this generation or a CPU has held it since an
    /// earlier one, or else one not given out yet.
    fn current(&mut self, last: Asid) -> Asid {
        if last.generation == self.generation {
            return last;
        }
        if last != Asid::default() && self.cpus.iter().any(|cpu| cpu.holds == last) {
            let kept = Asid {
                generation: self.generation,
                ..last
            };
            for cpu in self.cpus.iter_mut().filter(|cpu| cpu.holds == last) {
                cpu.holds = kept;
            }
            return kept;
        }
        let number = self.free_number();
        self.given[usize::from(number)] = true;
        Asid {
            generation: self.generation,
            number,
        }
    }

    /// A number not given out in this generation, which is a new one if there
    /// was none left.
    fn free_number(&mut self) -> u8 {
        if let Some(number) = self.first_free() {
            return number;
        }
        self.generation += 1;
        self.given = [false; COUNT];
        self.given[0] = true;
        for cpu in &self.cpus {
            self.given[usize::from(cpu.holds.number)] = true;
        }
        self.first_free().expect("fewer CPUs than ASIDs")
    }

    fn first_free(&self) -> Option<u8> {
        let free = self.given.iter().position(|given| !given)?;
        u8::try_from(free).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes on `count` new address spaces with CPU `cpu`, and returns
    /// whether it had to drop translations for any.
    fn take_on_new(asids: &Asids, cpu: usize, count: usize) -> bool {
        (0..count).fold(false, |flushed, _| {
            asids.take_on(cpu, Asid::default()).1 || flushed
        })
    }

    #[test]
    fn a_generation_gives_each_number_once() {
        let asids = Asids::default();
        let mut numbers = Vec::new();
        for _ in 1..COUNT {
            let (asid, flush) = asids.take_on(0, Asid::default());
            assert!(!flush, "new to every CPU");
            assert_eq!(asids.take_on(0, asid), (asid, false), "it stays");
            numbers.push(asid.number());
        }
        assert_eq!(numbers, (1..=u8::MAX).collect::<Vec<_>>());
    }

    #[test]
    fn each_cpu_drops_translations_once_a_generation() {
        let asids = Asids::default();
        let (first, _) = asids.take_on(0, Asid::default());
        let (second, _) = asids.take_on(1, Asid::default());
        assert!(!take_on_new(&asids, 0, COUNT - 3));

        // The last was held by CPU 0, and `second` still is by CPU 1.
        let (reused, flush) = asids.take_on(0, Asid::default());
        assert!(flush);
        assert_eq!(reused.number(), first.number());
        assert_ne!(reused, first);
        assert_eq!(asids.take_on(0, reused), (reused, false));

        // One that no CPU holds gets another number.
        let (moved, flush) = asids.take_on(1, first);
        assert!(flush, "CPU 1 has not yet");
        assert_eq!(moved.number(), 3);
        assert!(!asids.take_on(1, second).1);

        // A CPU that comes later may find what others left.
        assert!(asids.take_on(2, moved).1);
        assert_eq!(asids.take_on(2, moved), (moved, false));
    }

    #[test]
    fn what_a_cpu_holds_keeps_its_number_on_every_cpu() {
        let asids = Asids::default();
        let (held, _) = asids.take_on(1, Asid::default());
        assert_eq!(asids.take_on(2, held), (held, false));
        for _ in 0..3 {
            // Two generations and more, none of which gives it out.
            for _ in 0..COUNT {
                let (other, _) = asids.take_on(0, Asid::default());
                assert_ne!(other.number(), held.number());
            }
        }
        let (kept, flush) = asids.take_on(3, held);
        assert!(flush);
        assert_eq!(kept.number(), held.number());
        assert_ne!(kept, held, "of this generation now");

        // CPU 2 held it too, so it still does once CPUs 1 and 3 do not.
        take_on_new(&asids, 1, 1);
        take_on_new(&asids, 3, 1);
        take_on_new(&asids, 0, COUNT);
        assert_eq!(asids.take_on(1, kept).0.number(), held.number());
    }
}
