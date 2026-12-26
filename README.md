<div align="center">

<img src="docs/assets/budwood.svg" width="112" height="112" alt="budwood logo: a line-drawn B with a green bud growing from the top of its stem">

# budwood

**Android apps as Mac apps, without an Android or Linux kernel.**

[![CI](https://github.com/gonokie/budwood/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gonokie/budwood/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/gonokie/budwood?include_prereleases&sort=semver)](https://github.com/gonokie/budwood/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Run Android](docs/android.md) · [What works](docs/status.md) · [How it works](docs/how-it-works.md) · [Roadmap](docs/roadmap.md) · [Contribute](CONTRIBUTING.md)

</div>

budwood runs Android apps on Apple silicon Macs, each in a window of its own,
with its own icon in the Dock. There is no virtual phone to boot: the apps run in
a small virtual machine with no kernel inside, and budwood answers their system
calls itself, in Rust, on macOS.

<div align="center">

<img src="docs/demo/app.webp" width="820" alt="A tour of the budwood app: the store's front page, the page of an app, the apps on this Mac, and the permissions of Calendar being switched on one by one">

<sub>The budwood app, which is [in development](#two-ways-to-use-it). A script goes through its pages.</sub>

</div>

| | |
|---|---|
| 🪟 **Apps in windows of their own**<br>Each a phone, upright or on its side as the app wants, in three sizes or full screen | 🚀 **Android apps as Mac apps**<br>Opened from Finder, Spotlight or the Dock, and sharing one Android |
| 🎨 **The Mac's GPU**<br>Android draws through Vulkan on Metal, at 60 frames a second | 🔊 **Sound**<br>What apps play comes out of the Mac |
| 🖱️ **Mouse and keyboard**<br>The mouse is a finger, two scroll on the trackpad, and Escape is Back | 🌐 **Internet**<br>The Mac's own network, with Android's permissions enforced |
| 📱 **Or the whole phone**<br>Android 16's launcher, Settings, a browser and more, from Google's own image | 🐧 **Linux programs**<br>Processes, threads, signals and job control, starting in milliseconds |

<div align="center">

<img src="docs/demo/windows.webp" width="820" alt="Three Android apps, each in a macOS window of its own: Settings, Calculator, which is wide, and Clock">

<sub>Settings, Calculator and Clock from Android, each in a Mac window. The windows were put side by side for the picture.</sub>

</div>

> [!NOTE]
> budwood is **alpha**: for trying out and contributing, not yet for everyday use.

**Not yet:** Google Play services, a microphone, a camera and Wi-Fi. Most
third-party apps are untested. [The full list](docs/status.md).

## Two ways to use it

| | budwood, the app | `budwood`, the command |
|---|---|---|
| **For** | Using Android apps on a Mac | Developers, and anyone who likes a terminal |
| **What it does** | Sets Android up, installs apps that were tested with budwood, and has a switch for each thing an app may do | Runs Android, single apps, and Linux programs |
| **Status** | In development, not released yet | [Released](https://github.com/gonokie/budwood/releases), as an alpha |
| **Source** | Not open source | This repository, Apache-2.0 |

The app is built on the engine in this repository, which other programs can use
too.

## Get started

Run a Linux program, or one of Android's, from the terminal with the latest
release:

```sh
brew install gonokie/tap/budwood
budwood ./hello
```

Android in windows is newer than that release. Build budwood from `main`, which
then sets Android up by itself: [Run Android](docs/android.md) has the commands.
An Android app then opens in a window with

```sh
budwood --root ~/android-root --app com.android.settings
```

> [!WARNING]
> budwood is [not a sandbox](SECURITY.md). Programs act with your Mac user's
> permissions, so do not run an APK you do not trust.

## Documentation

| Page | What is in it |
|---|---|
| [Install](docs/install.md) | Homebrew, signed binaries, and how to verify them |
| [Run Android](docs/android.md) | Set it up, open apps in windows, and make Mac apps of them |
| [What works](docs/status.md) | And what does not yet |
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

[Apache-2.0](LICENSE)
