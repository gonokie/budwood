//! A Linux personality for AArch64 guests.
//!
//! This crate holds everything about running a Linux program that does not
//! depend on how guest code executes: guest physical memory, stage-1 page
//! tables, the virtual memory map, ELF loading, the initial process stack,
//! exception classification and system calls. None of it calls the
//! hypervisor, so all of it is testable on its own.

#[cfg(not(target_pointer_width = "64"))]
compile_error!("lx requires a 64-bit host");

pub mod alarm;
pub mod arch;
pub mod asid;
pub mod binder;
pub mod bpf;
pub mod cgroup;
pub mod clock;
pub mod cpu;
pub mod cpu_time;
pub mod cpus;
pub mod creds;
pub mod elf;
pub mod errno;
pub mod exception;
pub mod fs;
pub mod fuse;
pub mod gralloc;
#[cfg(target_os = "macos")]
pub use platform::system_number;
pub mod input;
mod kconfig;
pub mod kernel;
pub mod layout;
pub mod loader;
pub mod mem;
pub mod message_queue;
pub mod mm;
pub mod mmu;
pub mod network;
mod platform;
pub mod process;
pub mod procfs;
pub mod seccomp;
pub mod selinux;
pub mod shared;
pub mod sigframe;
pub mod signal;
pub mod stack;
pub mod syscall;
pub mod userfaultfd;
mod vdso;
pub mod vendor;
pub mod vma;
pub mod wait;
