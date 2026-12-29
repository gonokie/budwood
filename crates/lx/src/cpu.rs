//! What the CPU can do, as Linux tells programs: in `AT_HWCAP`, `AT_HWCAP2`
//! and `/proc/cpuinfo`.
//!
//! Programs choose their fastest code by it. Only what a program can use by
//! itself is told: not what the kernel has a part in and budwood does not play,
//! such as signed pointers (`paca`) and marked branches (`bti`).

use core::ffi::CStr;

/// Something a CPU may have: its name in `/proc/cpuinfo`, its bit, of which
/// those from 64 on are `AT_HWCAP2`'s, and what macOS calls it.
type Feature = (&'static str, u32, &'static CStr);

/// In the order of Linux's bits.
const FEATURES: [Feature; 27] = [
    ("fp", 0, c"hw.optional.floatingpoint"),
    ("asimd", 1, c"hw.optional.arm.AdvSIMD"),
    ("aes", 3, c"hw.optional.arm.FEAT_AES"),
    ("pmull", 4, c"hw.optional.arm.FEAT_PMULL"),
    ("sha1", 5, c"hw.optional.arm.FEAT_SHA1"),
    ("sha2", 6, c"hw.optional.arm.FEAT_SHA256"),
    ("crc32", 7, c"hw.optional.armv8_crc32"),
    ("atomics", 8, c"hw.optional.arm.FEAT_LSE"),
    ("fphp", 9, c"hw.optional.arm.FEAT_FP16"),
    ("asimdhp", 10, c"hw.optional.arm.FEAT_FP16"),
    ("asimdrdm", 12, c"hw.optional.arm.FEAT_RDM"),
    ("jscvt", 13, c"hw.optional.arm.FEAT_JSCVT"),
    ("fcma", 14, c"hw.optional.arm.FEAT_FCMA"),
    ("lrcpc", 15, c"hw.optional.arm.FEAT_LRCPC"),
    ("sha3", 17, c"hw.optional.arm.FEAT_SHA3"),
    ("asimddp", 20, c"hw.optional.arm.FEAT_DotProd"),
    ("sha512", 21, c"hw.optional.arm.FEAT_SHA512"),
    ("asimdfhm", 23, c"hw.optional.arm.FEAT_FHM"),
    ("dit", 24, c"hw.optional.arm.FEAT_DIT"),
    ("uscat", 25, c"hw.optional.arm.FEAT_LSE2"),
    ("ilrcpc", 26, c"hw.optional.arm.FEAT_LRCPC2"),
    ("flagm", 27, c"hw.optional.arm.FEAT_FlagM"),
    ("sb", 29, c"hw.optional.arm.FEAT_SB"),
    ("flagm2", 64 + 7, c"hw.optional.arm.FEAT_FlagM2"),
    ("frint", 64 + 8, c"hw.optional.arm.FEAT_FRINTTS"),
    ("i8mm", 64 + 13, c"hw.optional.arm.FEAT_I8MM"),
    ("bf16", 64 + 14, c"hw.optional.arm.FEAT_BF16"),
];

/// What a CPU can do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cpu(u128);

impl Cpu {
    /// Floating point and vectors, without which no program runs.
    pub const LEAST: Self = Self(0b11);

    /// One that has what `has` says of macOS's names, and the least.
    pub fn new(has: impl Fn(&CStr) -> bool) -> Self {
        let had = FEATURES.iter().filter(|(_, _, name)| has(name));
        Self(had.fold(Self::LEAST.0, |all, (_, bit, _)| all | 1 << bit))
    }

    /// `AT_HWCAP` and `AT_HWCAP2`.
    pub(crate) fn words(self) -> [u64; 2] {
        let [low, high] = [self.0, self.0 >> 64].map(|word| word & u128::from(u64::MAX));
        [low, high].map(|word| u64::try_from(word).expect("64 bits"))
    }

    /// The names of what it can do, as `/proc/cpuinfo` has them.
    pub(crate) fn names(self) -> impl Iterator<Item = &'static str> {
        let had = move |(_, bit, _): &&Feature| self.0 >> bit & 1 != 0;
        FEATURES.iter().filter(had).map(|(name, _, _)| *name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_are_linuxs_bits_and_names() {
        let names = |cpu: Cpu| cpu.names().collect::<Vec<_>>().join(" ");
        let none = Cpu::new(|_| false);
        assert_eq!((none, names(none)), (Cpu::LEAST, "fp asimd".to_owned()));
        assert_eq!(none.words(), [3, 0]);
        let some = Cpu::new(|name| {
            [c"hw.optional.arm.FEAT_LSE", c"hw.optional.arm.FEAT_I8MM"].contains(&name)
        });
        assert_eq!(some.words(), [0x103, 0x2000]);
        assert_eq!(names(some), "fp asimd atomics i8mm");
        // All that is told; and nothing that needs the kernel's help: the
        // counter's events, ID registers, signed pointers, marked branches.
        let all = Cpu::new(|_| true);
        assert_eq!(all.words(), [0x2fb2_f7fb, 0x6180]);
        assert_eq!(all.names().count(), FEATURES.len());
        assert!(FEATURES.is_sorted_by_key(|(_, bit, _)| *bit));
    }
}
