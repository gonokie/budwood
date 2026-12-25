<div align="center">

<img src="docs/assets/budwood.svg" width="112" height="112" alt="budwood logo: a line-drawn B with a green bud growing from the top of its stem">

# budwood

**Android on your Mac, without an Android or Linux kernel.**

[![CI](https://github.com/gonokie/budwood/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gonokie/budwood/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/gonokie/budwood?include_prereleases&sort=semver)](https://github.com/gonokie/budwood/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Run Android](docs/android.md) · [What works](docs/status.md) · [How it works](docs/how-it-works.md) · [Roadmap](docs/roadmap.md) · [Contribute](CONTRIBUTING.md)

</div>

budwood runs Android and AArch64 Linux programs on Apple silicon Macs. There is
no virtual phone to boot: programs run in a small virtual machine with no kernel
inside, and budwood answers their system calls itself, in Rust, on macOS. The
goal is APKs that run as ordinary Mac apps.

<table>
<tr>
<td width="300" align="center">
<img src="docs/demo/android.webp" width="270" alt="Android 16 in a macOS window: the app drawer, Settings, this repository's page and Wikipedia in a browser, and the clock">
</td>
<td>

📱 **Android 16 in a window**<br>
The launcher, Settings, Gallery, a browser and more, from Google's own image

🎨 **The Mac's GPU**<br>
Android draws through Vulkan on Metal, at 60 frames a second

🖱️ **Mouse and keyboard**<br>
The mouse is a finger, two scroll on the trackpad, and Escape is Back

🌐 **Internet**<br>
The Mac's own network, with Android's permissions enforced

📦 **APKs**<br>
Android's installer installs them; TikTok starts and shows its sign-up page

☕ **ART**<br>
Android's Java runtime, with its JIT and compacting garbage collector

🐧 **Linux programs**<br>
Processes, threads, signals and job control, starting in milliseconds

</td>
</tr>
</table>

<sub>Recorded on an M3 Max. A script drives Android; pauses are cut short, nothing is sped up.</sub>

> [!NOTE]
> budwood is **alpha**: for trying out and contributing, not yet for everyday use.

**Not yet:** several Mac apps on one Android, an easy way to install an APK, Google
Play services, a microphone, a camera and Wi-Fi. Most third-party apps are untested.
[The full list](docs/status.md).

## Get started

Run a Linux or Android program from the terminal with the latest release:

```sh
brew install gonokie/tap/budwood
budwood ./hello
```

To see Android in a window, build budwood from `main` and unpack Google's image:
[Run Android](docs/android.md) has the commands.

> [!WARNING]
> budwood is [not a sandbox](SECURITY.md). Programs act with your Mac user's
> permissions, so do not run an APK you do not trust.

## Documentation

| Page | What is in it |
|---|---|
| [Install](docs/install.md) | Homebrew, signed binaries, and how to verify them |
| [Run Android](docs/android.md) | In a window, or one program at a time |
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
