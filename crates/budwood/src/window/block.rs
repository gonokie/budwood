//! What macOS calls once it is done with something: blocks, as clang lays them
//! out, without anything of their own.

use std::ffi::{c_ulong, c_void};

unsafe extern "C" {
    static _NSConcreteGlobalBlock: [*const c_void; 32];
}

/// `BLOCK_IS_GLOBAL`: it is never copied or freed.
const IS_GLOBAL: i32 = 1 << 28;

/// A block that calls a function of type `F`, which takes the block first.
#[repr(C)]
pub(super) struct Block<F> {
    class: *const c_void,
    flags: i32,
    reserved: i32,
    pub(super) invoke: F,
    size: *const Size,
}

// SAFETY: one made here is never changed.
unsafe impl<F: Sync> Sync for Block<F> {}

/// What a block says of itself.
#[repr(C)]
struct Size {
    reserved: c_ulong,
    size: c_ulong,
}

static SIZE: Size = Size {
    reserved: 0,
    size: size_of::<Block<unsafe extern "C" fn()>>() as c_ulong,
};

impl<F> Block<F> {
    /// One for a static, as macOS may call it at any time later.
    pub(super) const fn new(invoke: F) -> Self {
        Self {
            class: (&raw const _NSConcreteGlobalBlock).cast(),
            flags: IS_GLOBAL,
            reserved: 0,
            invoke,
            size: &raw const SIZE,
        }
    }
}
