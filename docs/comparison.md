# How budwood compares

| | Runs on | Runs | Kernel in the guest | Linux system calls handled by |
|---|---|---|---|---|
| **budwood** | macOS, Apple silicon | AArch64 Linux and Android programs | None | Rust code on the host, in one Hypervisor.framework VM per guest session |
| [Android Emulator](https://developer.android.com/studio/run/emulator) | macOS, Linux, Windows | A whole Android device | Android's Linux kernel | The guest kernel, in a QEMU-based VM |
| [Waydroid](https://waydro.id) | Linux | A whole Android system, in a container | None: the host's | The host's Linux kernel, with Binder enabled |
| [Lima](https://lima-vm.io), [UTM](https://mac.getutm.app), [OrbStack](https://orbstack.dev) | macOS | A Linux distribution | Linux | The guest kernel, in a VM |
| [WSL 1](https://learn.microsoft.com/windows/wsl/compare-versions) | Windows | Linux programs | None | The Windows kernel |
| [gVisor](https://gvisor.dev) | Linux | Linux containers, sandboxed | None | gVisor's Sentry, a kernel in user space, written in Go |
| [noah](https://github.com/linux-noah/noah) | macOS, Intel | x86-64 Linux programs | None | The host process, through Hypervisor.framework |

What budwood's approach gives:

- **Apps, not a phone.** An Android app has a window, a Dock icon and a place in
  Spotlight, and several share one Android that is not seen.
- **No system to boot.** A program starts straight away: creating the VM,
  loading a static program and running it to exit takes about 6 ms on an
  M3 Max.
- **The Mac's own files.** Programs see a host directory (`--root`) as `/`,
  with no disk image to build or keep in sync.
- **Ordinary processes.** Each guest session, such as an Android and all its
  apps, is one macOS process, which Activity Monitor and `kill` see like any other, and its memory is only what
  the guest processes use.

What it gives up:

- **Every system call is written by hand.** Programs that need a call
  budwood lacks stop until it is added; compatibility grows issue by issue.
- **What a kernel brings for free has to be built:** Binder
  ([#8](https://github.com/gonokie/budwood/issues/8)), Android's compositor, a Vulkan driver, input,
  networking and sound have been; Wi-Fi ([#285](https://github.com/gonokie/budwood/issues/285)) is still to come. See the
  [roadmap](roadmap.md).
- **It is not a sandbox.** Programs act with your permissions; see
  [SECURITY.md](../SECURITY.md).
