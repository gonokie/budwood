# What works

budwood is in **beta**: for developers and testers, not yet for everyday app use. It grows one milestone and system call at a time, and today runs:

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
  app asks before it may read contacts, say. 58 open-source apps were tested,
  games among them: [the list](apps.md) has each with its version;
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
- **More of dropping.** APKs that are dropped are not installed, and folders and
  what other Mac apps only promise, such as mail, are not taken. Nothing can be
  dragged out of Android.
- **More of the clipboard.** Pictures and files are not copied or pasted, and text
  loses its style.
- **More of game controllers.** They do not rumble, and Android does not get their
  motion, touchpads, lights or batteries.
- **More of a microphone.** It has one channel. Echo and noise are not taken out
  of what it hears, so headphones are best for calls. Only apps
  [made Mac apps](android.md#make-a-mac-app-of-it) can listen; others need
  `--microphone`.
- **Video of a high range**, which looks pale, and video of 10 bits a colour in
  HEVC, which the image's decoder does not take.
- **Tilting.** Android's motion sensors tell of a phone held as the window shows
  its display, and there is no way to tilt that, nor a gyroscope or a compass.
- **Satellites.** Android is told where the Mac is as macOS finds it, by the Wi-Fi
  around, and has no satellites to list. Only apps
  [made Mac apps](android.md#make-a-mac-app-of-it) can ask macOS; others need
  `--location`.
- **More of a camera.** Android's two cameras both see what the Mac's does, which
  only apps [made Mac apps](android.md#make-a-mac-app-of-it) can use; others need
  `--camera`. They have no zoom, flash or focus, and take pictures of 1920 by 1080
  at most.
- **Wi-Fi.** Apps find a wired network rather than Wi-Fi
  ([#285](https://github.com/gonokie/budwood/issues/285)).
- **Filling the screen.** Apps are shown as on a phone, in three sizes.
- **Most other apps and games** are untested. Expect many to stop at
  something budwood lacks.

An unimplemented system call stops the program with a message naming it (or
returns `ENOSYS` under `--permissive`). See the [roadmap](roadmap.md) and the
[open issues](https://github.com/gonokie/budwood/issues).
