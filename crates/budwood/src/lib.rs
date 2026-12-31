//! `budwood`: runs AArch64 Linux programs on macOS.
//!
//! Each program runs at EL0 in its own Hypervisor.framework VM with no guest
//! kernel. A tiny EL1 shim ([`shim`]) forwards every exception to the host,
//! where [`machine`] hands it to the Linux personality in the `lx` crate.

// A lock held by the way of an `if let` or a `match` has frozen Android.
#![warn(clippy::significant_drop_in_scrutinee)]

pub mod android;
pub mod apexservice;
pub mod apps;
pub mod audio;
pub mod audio_hal;
mod awake;
pub mod bpfloader;
pub mod bundle;
pub mod camera;
mod capture;
pub mod cli;
mod clipboard;
pub mod codec;
pub mod compositor;
pub mod connectivity;
pub mod core_audio;
pub mod data;
pub mod desk;
pub mod displays;
mod dns;
pub mod dnsresolver;
mod dropped;
mod elf;
mod expected;
pub mod gamepad;
mod gamut;
pub mod gatekeeper;
mod gestures;
pub mod gnss;
pub mod gralloc;
pub mod health;
pub mod init;
pub mod input;
mod installs;
mod labels;
pub mod layout;
mod link;
pub mod lmkd;
pub mod logd;
pub mod mac;
pub mod machine;
pub mod mapper;
pub mod microphone;
pub mod mouse;
pub mod names;
pub mod netd;
mod notices;
mod permissions;
mod port;
pub mod power;
pub mod prepare;
mod priority;
pub mod properties;
pub mod scene;
mod scheduler;
pub mod sensors;
pub mod serving;
pub mod settle;
pub mod shim;
pub mod speaker;
pub mod suspend;
#[cfg(test)]
mod testing;
pub mod text;
pub mod transactions;
pub mod turn;
mod video;
pub mod vold;
pub mod vsync;
pub mod vulkan;
mod web;
pub mod window;
mod windows;
