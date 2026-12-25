# What works

budwood is **alpha**: for trying out and contributing, not yet for everyday app
use. It grows one milestone and system call at a time, and today runs:

- **Android 16 in a macOS window**, from Google's emulator image: Zygote,
  `system_server`, SystemUI, the launcher and the image's apps, such as
  Settings, Contacts, Gallery, Clock and a WebView browser;
- Graphics on the Mac's GPU, through [MoltenVK](https://github.com/KhronosGroup/MoltenVK)
  (`--vulkan`), and the mouse and keyboard as Android's touchscreen and keys;
- The internet: TCP and UDP, the Mac's name lookups, and
  Android's `INTERNET` permission, which budwood enforces. It is on by
  default for Android, and `--network` turns it on for other programs. A
  [benchmark](design/0003-networking.md#steps) compares its speed with a
  native program's;
- APKs: Android's own installer installs them. A large third-party app, TikTok,
  starts, gets online and shows its sign-up page; nothing past that is tried yet;
- AArch64 Linux programs, static or position-independent;
- Android's own binaries, unmodified, through Android's dynamic linker
  (`linker64`): `toybox`, `getprop`, and `/system/bin/sh` running scripts and
  pipelines;
- Multiple guest processes (`fork` with copy-on-write, `execve`/`execveat`,
  `wait4`/`waitid`, process groups/sessions, pipes and Unix sockets across
  processes, cross-process `memfd` seals, job control) and >64 guest threads on
  an M:N vCPU worker pool;
- ART (`dalvikvm64`) running DEX files, including its `userfaultfd` compacting
  garbage collector and dual-view JIT (`memfd` seals);
- Binder (`/dev/binder`) and Android's `servicemanager`, with system
  properties that programs set and wait for, so Android's `service` tool
  finds and calls services through it.
- Sound: Android mixes what apps play, and with a window the Mac plays it
  ([#410](https://github.com/gonokie/budwood/issues/410)).

## Not yet

- **Several Mac apps on one Android.** Each app can have a window, or be a Mac
  app, but only one such Mac app can be open at a time
  ([#107](https://github.com/gonokie/budwood/issues/107)).
- **An easy way to install an APK.** It takes a script inside Android.
- **Google Play services**, which the image does not have, so apps that need
  them do not work ([#340](https://github.com/gonokie/budwood/issues/340)).
- **A microphone.** Apps play sound through the Mac, but cannot listen.
- **Android's own sound and video decoders.** The browser brings its own;
  apps that ask Android to decode find none.
- **A camera and Wi-Fi.** Apps find a wired network rather than Wi-Fi
  ([#285](https://github.com/gonokie/budwood/issues/285)).
- **Most third-party apps and games** are untested. Expect many to stop at
  something budwood lacks.

An unimplemented system call stops the program with a message naming it (or
returns `ENOSYS` under `--permissive`). See the [roadmap](roadmap.md) and the
[open issues](https://github.com/gonokie/budwood/issues).
