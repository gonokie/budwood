<div align="center">

<img src="docs/assets/budwood.svg" width="112" height="112" alt="budwood logo: a pale rootstock diagonally grafted to a sprouting green budwood scion on a dark rounded tile">

# budwood

**Android apps as Mac apps, without an Android or Linux kernel.**

[![CI](https://github.com/gonokie/budwood/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gonokie/budwood/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/gonokie/budwood?include_prereleases&sort=semver)](https://github.com/gonokie/budwood/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Get started](#get-started) · [How it compares](#how-it-compares) · [Tested apps](docs/apps.md) · [What works](docs/status.md) · [How it works](docs/how-it-works.md) · [Roadmap](docs/roadmap.md)

</div>

**budwood** runs unmodified AArch64 Android 16 apps and Linux programs on Apple
silicon Macs, each in a window of its own with its own icon in the Dock. There
is no guest kernel and no virtual phone to boot: guest processes run inside a
`Hypervisor.framework` VM while budwood implements Linux system calls, Binder,
compositing, audio, and Vulkan-on-Metal in Rust on macOS.

<div align="center">

<img src="docs/demo/windows.webp" width="860" alt="Screen recording of three Android 16 apps running simultaneously in macOS windows via budwood: Settings scrolling and opening Notifications, Shattered Pixel Dungeon running live dungeon gameplay on Metal, and Clock ticking a stopwatch with laps">

<sub>Three Android 16 apps running side by side in one shared budwood VM on Apple silicon: Settings, Shattered Pixel Dungeon (Vulkan/OpenGL ES on Metal), and Clock.</sub>

</div>

## Highlights

| | |
|---|---|
| 🪟 **Apps in native Mac windows**<br>Each app runs in its own portrait or landscape window, launches from Finder, Spotlight, or the Dock, and shares one hidden Android instance | ⚡ **No guest kernel, ~6 ms cold start**<br>Creating the VM, loading a static Linux binary, and running it to exit takes ~6 ms on an M3 Max (~0.82 µs syscall round trip) |
| 🎨 **GPU acceleration via Metal**<br>Android draws through Vulkan (and OpenGL ES on top of it) via MoltenVK directly to Metal at 60 fps, with zero-copy `IOSurface` sharing | 💾 **Ordinary macOS process**<br>One host process per session, memory proportional to guest processes, and a host directory (`--root`) with no disk image to manage |
| 🔊 **Sound, input, and network**<br>CoreAudio output, mouse and trackpad scrolling, keyboard (`Esc` is Back), game controllers, and macOS networking with Android permissions enforced | 🐧 **Full Android 16 or Linux binaries**<br>Runs unmodified Android 16 (Zygote, `system_server`, ART) from Google's image, or standalone AArch64 Linux programs |

## How it compares

| | Runs on | Guest kernel | Runs | Startup & footprint |
|---|---|---|---|---|
| **budwood** | macOS (Apple silicon) | **None** (Rust host syscall ABI) | Android 16 apps & AArch64 Linux binaries | ~6 ms static binary startup; host directory, no disk image |
| [Android Emulator](https://developer.android.com/studio/run/emulator) | macOS, Linux, Windows | Android Linux kernel (QEMU) | Whole Android virtual device | Full kernel boot & virtual disk image |
| [Waydroid](https://waydro.id) | Linux | Host Linux kernel + Binder | Whole Android system in container | Requires Linux host kernel |
| [UTM](https://mac.getutm.app) / [Lima](https://lima-vm.io) / [OrbStack](https://orbstack.dev) | macOS | Guest Linux kernel in VM | Linux distributions | Full Linux VM boot |
| [gVisor](https://gvisor.dev) | Linux | None (Go Sentry in userspace) | Sandboxed Linux containers | Linux only |

See [How it compares](docs/comparison.md) for trade-offs, and
[How it works](docs/how-it-works.md) for architecture diagrams and
`cargo bench -p budwood` measurements.

## Tested apps and status

> [!NOTE]
> budwood is in **beta**: built for developers and testers, not yet for everyday use.

- **3D mobile games run**, including **PUBG Mobile** (Unreal Engine 4 running
  live multiplayer matches natively over Vulkan -> MoltenVK -> Metal in a macOS
  window).
- **58 open-source apps tested so far**, including **VLC**, **Organic Maps**,
  **SuperTuxKart**, **Mindustry**, **Shattered Pixel Dungeon**, **OpenTTD**,
  **Luanti**, **Freedoom**, **KOReader**, and **AntennaPod**. See the
  [full tested apps list](docs/apps.md).
- **Not yet supported:** Google Play services and Wi-Fi.
  Most other apps are untested. See [what works and what does not](docs/status.md).

<div align="center">

<img src="docs/demo/pubg.webp" width="860" alt="Screen recording of PUBG Mobile running live Battle Royale gameplay in a native macOS window via budwood on Apple silicon, aiming down sights and moving out of a building across an open 3D landscape">

<sub>PUBG Mobile running live 3D Battle Royale gameplay in a native macOS window on Apple silicon (Vulkan via MoltenVK on Metal, no guest kernel).</sub>

</div>

## Get started

Requires a Mac with **Apple silicon** and **macOS 15 or newer**.

### Open-source CLI (Apache-2.0)

Install `budwood` and `molten-vk` with Homebrew, prepare Google's Android 16
image, and open an app in its own window (leave out `--accept-terms` if you do
not accept Google's terms):

```sh
brew install gonokie/tap/budwood molten-vk
budwood --prepare ~/android-root --accept-terms
budwood --root ~/android-root --app com.android.settings
```

You can also install an APK (`--install app.apk`), turn an Android app into a
clickable `.app` bundle for Spotlight and the Dock (`--make-app PACKAGE`), boot
the full phone launcher, or run standalone AArch64 Linux binaries
(`budwood ./hello`). See
[Run Android](docs/android.md) and [Install](docs/install.md) for details.

### Optional Mac launcher app

The engine and CLI in this repository are open source under Apache-2.0. If you
prefer a guided desktop UI that sets up Android, browses tested apps, and
manages per-app permissions, download `budwood-VERSION.zip` from the
[latest release](https://github.com/gonokie/budwood/releases/latest) (the GUI
app wrapper is closed source and built on top of this open-source engine).

<div align="center">

<img src="docs/demo/app.webp" width="760" alt="A tour of the budwood Mac app: the store front page, an app page, installed apps on this Mac, and toggling Calendar permissions">

<sub>Optional budwood Mac app, built on the open-source engine in this repository.</sub>

</div>

> [!IMPORTANT]
> Android comes from Google, not from budwood. budwood downloads Google's
> emulator image to your Mac only after you accept
> [Google's terms](https://developer.android.com/studio/terms), which specify
> development use and restrict redistribution. You accept those terms directly
> with Google and are responsible for complying with them.

> [!WARNING]
> budwood is [not a sandbox](SECURITY.md). Guest programs act with your macOS
> user's permissions, so only run APKs and binaries you trust.

## Documentation

| Page | What is in it |
|---|---|
| [Install](docs/install.md) | Homebrew, signed binaries, and how to verify them |
| [Run Android](docs/android.md) | Set up Android, open apps in windows, and make Mac `.app` bundles |
| [What works](docs/status.md) | Supported features and current limitations |
| [Tested apps](docs/apps.md) | All 58 tested apps with versions |
| [How it works](docs/how-it-works.md) | Architecture diagrams, crate layout, and measured syscall costs |
| [How it compares](docs/comparison.md) | Detailed comparison with Android Emulator, Waydroid, UTM, Lima, and gVisor |
| [Roadmap](docs/roadmap.md) | Milestones, completed and next |
| [Development](docs/development.md) | Building, testing, and mutation testing |
| [Design records](docs/design) | [Processes](docs/design/0001-multiple-processes.md), [graphics](docs/design/0002-vulkan.md), and [networking](docs/design/0003-networking.md) |

See [CONTRIBUTING.md](CONTRIBUTING.md) to propose a change and
[CHANGELOG.md](CHANGELOG.md) for release notes. By taking part you agree to the
[code of conduct](CODE_OF_CONDUCT.md).

## AI disclosure

Large parts of budwood's code, tests, and debugging were written with AI coding
agents under human direction and review. Every change is gated by CI: unit
tests, Hypervisor.framework VM tests, clippy, coverage, and mutation testing.

## The name

Budwood is the cutting of the variety you want to grow, joined onto a sturdy
rootstock. Here Android is the budwood, and macOS the rootstock.

## License

[Apache-2.0](LICENSE), for everything in this repository.

Android is a trademark of Google LLC. budwood is not made or endorsed by Google.
