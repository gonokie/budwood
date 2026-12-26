<div align="center">

<img src="docs/assets/budwood.svg" width="112" height="112" alt="budwood logo: a line-drawn B with a green bud growing from the top of its stem">

# budwood

**Android apps as Mac apps, without an Android or Linux kernel.**

[![CI](https://github.com/gonokie/budwood/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gonokie/budwood/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/gonokie/budwood?include_prereleases&sort=semver)](https://github.com/gonokie/budwood/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Run Android](docs/android.md) · [What works](docs/status.md) · [Tested apps](docs/apps.md) · [How it works](docs/how-it-works.md) · [Roadmap](docs/roadmap.md) · [Contribute](CONTRIBUTING.md)

</div>

budwood runs Android apps on Apple silicon Macs, each in a window of its own,
with its own icon in the Dock. There is no virtual phone to boot: the apps run in
a small virtual machine with no kernel inside, and budwood answers their system
calls itself, in Rust, on macOS.

<div align="center">

<img src="docs/demo/app.webp" width="820" alt="A tour of the budwood app: the store's front page, the page of an app, the apps on this Mac, and the permissions of Calendar being switched on one by one">

<sub>The [budwood app](#two-ways-to-use-it). A script goes through its pages.</sub>

</div>

| | |
|---|---|
| 🪟 **Apps in windows of their own**<br>Each a phone, upright or on its side as the app wants, in three sizes | 🚀 **Android apps as Mac apps**<br>Opened from Finder, Spotlight or the Dock, and sharing one Android |
| 🎨 **The Mac's GPU**<br>Android draws through Vulkan on Metal, at 60 frames a second | 🔊 **Sound**<br>What apps play comes out of the Mac |
| 🖱️ **Mouse and keyboard**<br>The mouse is a finger, two scroll on the trackpad, and Escape is Back | 🌐 **Internet**<br>The Mac's own network, with Android's permissions enforced |
| 📱 **Or the whole phone**<br>Android 16's launcher, Settings, a browser and more, from Google's own image | 🐧 **Linux programs**<br>Processes, threads, signals and job control, starting in milliseconds |

<div align="center">

<img src="docs/demo/windows.webp" width="820" alt="Three Android apps on a Mac, each in a window that looks like a phone: Settings, a calculator on its side, and Clock">

<sub>Settings, a calculator and Clock, each in a window of its own. The windows were put side by side for the picture.</sub>

</div>

> [!NOTE]
> budwood is **alpha**: for developers and testers, not yet for everyday use.

**Tested apps:** 58 so far, all open source, from VLC and Organic Maps to
SuperTuxKart and Mindustry. [The list](docs/apps.md).

**Not yet:** Google Play services, a microphone, a camera and Wi-Fi. Most
other apps are untested. [The full list](docs/status.md).

## Two ways to use it

| | budwood, the app | `budwood`, the command |
|---|---|---|
| **For** | Using Android apps on a Mac | Developers, and anyone who likes a terminal |
| **What it does** | Sets Android up, installs apps that were tested with budwood, and has a switch for each thing an app may do | Runs Android, single apps, and Linux programs |
| **Status** | [Released](https://github.com/gonokie/budwood/releases), as an alpha | [Released](https://github.com/gonokie/budwood/releases), as an alpha |
| **Source** | Not open source | This repository, Apache-2.0 |

The app is built on the engine in this repository, which other programs can use
too.

## Get started

**The app:** download `budwood-VERSION.zip` from the
[latest release](https://github.com/gonokie/budwood/releases/latest), unpack it,
and open budwood. It sets Android up with you. It needs a Mac with Apple silicon
and macOS 15 or newer, and was tested on macOS 27 so far.

**The command:** set Android up, and open an app in a window. Leave out
`--accept-terms` if you do not accept Google's terms:

```sh
brew install gonokie/tap/budwood molten-vk
budwood --prepare ~/android-root --accept-terms
budwood --root ~/android-root --app com.android.settings
```

[Run Android](docs/android.md) has more. It also runs Linux programs:
`budwood ./hello`.

> [!IMPORTANT]
> Android comes from Google, not from budwood. budwood downloads Google's emulator
> image to your Mac, and only once you accept
> [Google's terms](https://developer.android.com/studio/terms). They say that it is
> for developing Android apps, and limit copying and changing it. Decide whether
> your use fits: you accept them with Google, and are responsible for keeping to
> them.

> [!WARNING]
> budwood is [not a sandbox](SECURITY.md). Programs act with your Mac user's
> permissions, so do not run an APK you do not trust.

## Documentation

| Page | What is in it |
|---|---|
| [Install](docs/install.md) | Homebrew, signed binaries, and how to verify them |
| [Run Android](docs/android.md) | Set it up, open apps in windows, and make Mac apps of them |
| [What works](docs/status.md) | And what does not yet |
| [Tested apps](docs/apps.md) | Each with the version that was tried |
| [How it works](docs/how-it-works.md) | The design, the crates, and what a system call costs |
| [How it compares](docs/comparison.md) | To the Android Emulator, Waydroid, gVisor and others |
| [Roadmap](docs/roadmap.md) | Milestones, done and next |
| [Development](docs/development.md) | Building and testing |
| [Design records](docs/design) | [Processes](docs/design/0001-multiple-processes.md), [graphics](docs/design/0002-vulkan.md) and [networking](docs/design/0003-networking.md) |

[CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change, and
[CHANGELOG.md](CHANGELOG.md) what has changed. By taking part you agree to the
[code of conduct](CODE_OF_CONDUCT.md).

## The name

Budwood is the cutting of the variety you want to grow, joined onto a sturdy
rootstock. Here Android is the budwood, and macOS the rootstock.

## License

[Apache-2.0](LICENSE), for what is in this repository.

Android is a trademark of Google LLC. budwood is not made or endorsed by Google.
