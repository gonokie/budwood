//! What the generated tables say of Vulkan's functions and structures.
//!
//! The guest and the Mac lay structures out alike, so the tables have only
//! what cannot be copied as it is.

use crate::registry::Object;

/// A Vulkan function.
#[derive(Debug, Clone, Copy)]
pub struct Function {
    /// Its name.
    pub name: &'static str,
    /// What must be offered for it to be.
    pub needs: Needs,
    /// What it returns.
    pub gives: Gives,
    /// Its parameters.
    pub params: &'static [Param],
}

/// The part of Vulkan a function comes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// Vulkan 1.x.
    Version(u32),
    /// An extension.
    Extension(&'static str),
}

/// What a function returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gives {
    /// `void`.
    Nothing,
    /// A `VkResult`.
    Result,
    /// A number.
    Value,
}

impl Gives {
    /// The bits of the register that mean anything.
    pub(crate) const fn mask(self) -> u64 {
        match self {
            Self::Nothing => 0,
            Self::Result => 0xffff_ffff,
            Self::Value => u64::MAX,
        }
    }
}

/// A parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Param {
    /// 32 bits.
    Word,
    /// 64 bits.
    Long,
    /// A `float`.
    Float,
    /// An object, and whether it may be null.
    Handle(Object, bool),
    /// A pointer to what the function reads, and whether it may be null.
    In(To, Len, bool),
    /// A pointer to what it writes, and may read first, and whether it may be null.
    Out(To, Len, bool),
    /// The allocator, which is always the host's.
    Nothing,
    /// One the tables cannot describe.
    Unknown,
}

/// What a pointer points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// Items of this size, copied as they are.
    Bytes(usize),
    /// Objects, and whether they may be null.
    Handles(Object, bool),
    /// Structures, by their index in the table.
    Structs(usize),
    /// Pointers to NUL-terminated strings.
    Texts,
}

/// How many a pointer points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Len {
    /// This many.
    Fixed(usize),
    /// Up to a NUL.
    Text,
    /// What the parameter of this index says.
    Param(usize),
    /// What the parameter of this index points to; whether it is 64 bits.
    At(usize, bool),
    /// The 32 bits at an offset in the structure a parameter points to.
    Within(usize, usize),
    /// What the same structure has at an offset; whether it is 64 bits.
    Field(usize, bool, Unit),
}

/// What a count counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Items.
    One,
    /// Bits of 32-bit items.
    Bits,
    /// Bytes of 32-bit items.
    Bytes,
}

impl Unit {
    /// How many items `count` is.
    pub fn items(self, count: u64) -> u64 {
        match self {
            Self::One => count,
            Self::Bits => count.div_ceil(32),
            Self::Bytes => count / 4,
        }
    }
}

/// A structure.
#[derive(Debug, Clone, Copy)]
pub struct Struct {
    /// Its name.
    pub name: &'static str,
    /// Its `sType`, if it has one.
    pub kind: Option<u32>,
    /// Its size.
    pub size: usize,
    /// The members that cannot be copied as they are, by offset.
    pub fields: &'static [(usize, Kind)],
}

/// A member that cannot be copied as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `pNext`.
    Next,
    /// This many objects, and whether they may be null.
    Handles(Object, bool, usize),
    /// This many structures.
    Structs(usize, usize),
    /// A pointer to what is only read, and whether it may be null.
    Pointer(To, Len, bool),
    /// A pointer to what is written, and whether it may be null.
    Filled(To, Len, bool),
    /// One the tables cannot describe: null.
    Unknown,
}

impl Object {
    /// Whether programs hold it as a pointer to memory whose first word is
    /// the Vulkan loader's.
    pub fn is_dispatchable(self) -> bool {
        matches!(
            self,
            Self::Instance
                | Self::PhysicalDevice
                | Self::Device
                | Self::Queue
                | Self::CommandBuffer
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{EXTENSIONS, FUNCTIONS, STRUCTS};

    #[test]
    fn units_round_as_vulkan_has_them() {
        assert_eq!(Unit::One.items(33), 33);
        assert_eq!([1, 32, 33].map(|n| Unit::Bits.items(n)), [1, 1, 2]);
        assert_eq!(Unit::Bytes.items(40), 10);
    }

    #[test]
    fn the_tables_are_sorted_and_whole() {
        assert!(FUNCTIONS.is_sorted_by(|a, b| a.name < b.name));
        assert!(EXTENSIONS.is_sorted_by(|a, b| a < b));
        for function in FUNCTIONS {
            if let Needs::Extension(name) = function.needs {
                assert!(EXTENSIONS.contains(&name), "{name}");
            }
            // The registers and stack slots calls are made with.
            let whole = function.params.iter().filter(|p| **p != Param::Float);
            assert!(whole.count() <= 11, "{}", function.name);
        }
        for structure in STRUCTS {
            for &(at, kind) in structure.fields {
                let size = match kind {
                    Kind::Handles(_, _, count) => 8 * count,
                    Kind::Structs(index, count) => STRUCTS[index].size * count,
                    _ => 8,
                };
                assert!(at + size <= structure.size, "{}", structure.name);
            }
        }
    }
}
