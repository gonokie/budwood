# What works

budwood is **alpha**: for trying out and contributing, not yet for everyday app
use. It grows one milestone and system call at a time, and today runs:

- **Android apps in macOS windows of their own**, from Google's Android 16 image
  or installed from an APK. Up to eight share one Android, which is not seen.
  Each window has the shape its app wants, and opens again as it was left;
- **Mac apps made of Android apps**, with their icon and name, for Finder,
  Spotlight and the Dock;
- **The whole phone in a window**: the launcher and the image's apps, such as
  Settings, Contacts, Gallery, Clock and a WebView browser, with a phone's
  buttons, and turned when Android turns its screen;
- Graphics on the Mac's GPU, through [MoltenVK](https://github.com/KhronosGroup/MoltenVK)
  (`--vulkan`), and the mouse, the trackpad's gestures and the keyboard as
  Android's touchscreen and keys;
- Sound: Android mixes what apps play, and with a window the Mac plays it
  ([#410](https://github.com/gonokie/budwood/issues/410));
- The internet: TCP and UDP, the Mac's name lookups, and
  Android's `INTERNET` permission, which budwood enforces. It is on by
  default for Android, and `--network` turns it on for other programs. A
  [benchmark](design/0003-networking.md#steps) compares its speed with a
  native program's;
- APKs: Android's own installer installs them, and its own permissions hold: an
  app asks before it may read contacts, say. Tried so far are small open-source
  apps, a game that draws with OpenGL ES, and a large one, TikTok, which gets
  online and shows its sign-up page; nothing past that is tried;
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

An Android root is made by one command, `budwood --prepare`, which downloads
Google's image once you accept its terms.

## Not yet

- **Installing an APK with the command.** The engine can (`budwood::desk`),
  which is what the budwood app is for; the command has no option for it.
- **Google Play services**, which the image does not have, so apps that need
  them do not work ([#340](https://github.com/gonokie/budwood/issues/340)).
- **A microphone.** Apps play sound through the Mac, but cannot listen.
- **Video that an app draws itself.** What Android decodes is seen when it has
  a place of its own on the screen, as in most players; in an app that draws it
  with the GPU, as Firefox does, it is black
  ([#514](https://github.com/gonokie/budwood/issues/514)).
- **A camera and Wi-Fi.** Apps find a wired network rather than Wi-Fi
  ([#285](https://github.com/gonokie/budwood/issues/285)).
- **Most third-party apps and games** are untested. Expect many to stop at
  something budwood lacks.

An unimplemented system call stops the program with a message naming it (or
returns `ENOSYS` under `--permissive`). See the [roadmap](roadmap.md) and the
[open issues](https://github.com/gonokie/budwood/issues).
