//! Vulkan for guest programs, on a Vulkan library of the Mac's.
//!
//! Programs load a driver that has no logic of its own: each of its
//! functions makes a system call, which comes here with the function's
//! arguments (see docs/design/0002-vulkan.md). They are full of guest
//! pointers and handles, so [`marshal`] copies them to the host and the
//! results back, by what the tables in [`registry`] say of each function.
//! [`driver`] keeps each process's objects and decides what is offered.
//!
//! Nothing a program passes is trusted: handles are looked up, never
//! followed, and what is copied is bounded.

pub mod build;
pub mod driver;
pub mod host;
pub mod marshal;
mod memory;
#[rustfmt::skip]
#[allow(clippy::unreadable_literal, reason = "Vulkan's numbers")]
pub mod registry;
#[cfg(target_os = "macos")]
mod shader;
pub mod table;
mod template;
pub mod wait;
