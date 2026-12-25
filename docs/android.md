# Run Android

- [Build an Android root](#build-an-android-root), once
- [Run Android in a window](#run-android-in-a-window)
- [Run Android's programs](#run-androids-programs) in the terminal, one at a time

## Build an Android root

budwood runs Android's own binaries straight from a system image. With
budwood [installed](install.md), build an Android root: Android 16's files,
unpacked the way a device presents them, with the setup init does at boot
(which runs under budwood). The script downloads Google's arm64 emulator
image (810 MB, checked against its SHA-1) and unpacks it to about 1.4 GB:

```sh
brew install sevenzip e2fsprogs erofs-utils
git clone https://github.com/gonokie/budwood && cd budwood
scripts/android-rootfs.py ~/android-root
```

## Run Android in a window

This starts all of Android: its services, then the launcher, in a window. It
needs the Android root from [above](#build-an-android-root), MoltenVK, which
draws on the Mac's GPU, and a budwood built from `main`, as the release is
older ([what a build needs](development.md)):

```sh
brew install molten-vk
cargo build --release -p budwood
codesign --force --sign - --entitlements entitlements.plist target/release/budwood
target/release/budwood --root ~/android-root --window
```

The mouse is a finger. On a trackpad, two fingers scroll, a pinch zooms, and two
fingers that tap twice are a double tap, which zooms where an app has it:
scroll up on the home screen for the app drawer. Escape is Back. Command and
the left or right arrow key turn the screen. Apps can go online; add
`--no-network` to keep Android offline. Close the window or press Ctrl-C to
stop it.

### The budwood app

```sh
target/release/budwood --root ~/android-root --library
```

This makes budwood.app in the Applications folder of your home folder, and opens
it. From then on open it like any other Mac app. It shows the Android apps there
are. Type in the search field (Command-F) to find one. Double-click one to open
it, or press Return: it becomes a Mac app beside budwood.app, such as Clock
(Android), with its own place in the Dock. A newer budwood makes them again as
you open them, once you gave the command above again.

To install an app, drop its APK on the window, or choose Install. Bundles of
APKs (`.apkm`, `.xapk` and `.apks`) work too, but not those with more files for
the app (`.obb`). Android asks nothing before it installs one, and budwood is
[not a sandbox](../SECURITY.md): do not install an APK you do not trust.

### One app, or the phone

To open one app by itself, with no phone around it, give its package in place of
`--window`, such as `--app com.android.settings`. Its window waits while Android
starts. Closing it quits the app.

Apps opened so share one Android for each root. The first starts it, unseen, and
the others open on it in about a second. It ends 30 seconds after the last has
closed. What it says goes to a file in `~/Library/Logs/budwood`, which is new
each time it starts.

Make Mac App, in the File menu, makes a Mac app of the app whose window is in
front. It goes in the Applications folder of your home folder, with the app's
icon and name, such as Clock (Android), as the Mac has a Clock too. It opens from
Finder, Spotlight or the Dock like any other. It uses the same Android root, so
keep that where it is, and has a copy of budwood in it: make it again to have a
newer one. Up to eight can be open at a time. The phone's window has Android to
itself: quit the apps before you open it, and it before them.

budwood finds Homebrew's MoltenVK; `--vulkan` names another library. A program
and its arguments may be given too, and then nothing is assumed: not the
environment, the sockets nor the options that Android's Zygote needs.

Around the screen is a phone, with the power and volume buttons at its edge:
hold one with the mouse to hold it down. Drag the phone to move the window. The
title bar has buttons for Home, a screenshot and turning the screen. The menus
have all of these:

| | |
|---|---|
| Home | Shift-Command-H |
| Back | Command-[ |
| Recent Apps | Control-Shift-Command-H |
| Power | Command-L |
| Volume Up, Volume Down | Command-Up, Command-Down |
| Rotate Left, Rotate Right | Command-Left, Command-Right |
| Open App in New Window: the app in front, by itself | Command-N |
| Make Mac App, of the app whose window is in front | |
| Save Screen, on the desktop | Command-S |
| Show Frame: the phone, or the screen alone | Command-B |

Android's display stays on until Power turns it off, and the windows dark. Press
it again, click in a window or type to turn it on.

Android keeps its data in the root, so use a copy of it to try something out.
Apps act with your Mac user's permissions, and budwood is
[not a sandbox](../SECURITY.md): do not run an APK you do not trust.

## Run Android's programs

Every command below runs from the `budwood` checkout.

![budwood running a Linux program, with its system-call trace, then Android 16's toybox, then ART running Java code from a DEX file](demo/demo.gif)

### linker64: Android's dynamic linker

`linker64` loads every Android program and its libraries, from `/system` and
from the APEX modules under `/apex`, following the namespaces in
`/linkerconfig`.

![linker64 listing toybox's libraries, then loading toybox itself](demo/linker64.gif)

```sh
budwood --root ~/android-root /system/bin/linker64 --list /system/bin/toybox
budwood --root ~/android-root /system/bin/linker64 /system/bin/toybox echo hello from linker64
```

### toybox and other system tools

`toybox` is Android's command-line toolbox. `getprop` reads Android's system
properties, which budwood serves from the image's `build.prop` files.

![toybox running uname, ls and sha256sum, then getprop reading system properties](demo/toybox.gif)

```sh
budwood --root ~/android-root /system/bin/toybox uname -a
budwood --root ~/android-root /system/bin/toybox ls /apex | head -5
budwood --root ~/android-root /system/bin/toybox sha256sum /system/build.prop
budwood --root ~/android-root /system/bin/getprop ro.build.version.release
budwood --root ~/android-root /system/bin/getprop ro.product.cpu.abi
```

### dalvikvm64: ART running Java

ART, Android's Java runtime, runs a DEX file: compiled Java, as in an APK.
[`docs/demo/Hello.dex`](demo/Hello.dex) is a 676-byte class whose `main`
prints a line; a test checks it against the generator the tests use. ART
needs the environment init gives every program (`BOOTCLASSPATH` and the
others), which the `export` line reads from the root.

![ART running Hello.dex and printing "Hello from Java, running on budwood"](demo/dalvikvm64.gif)

```sh
cp docs/demo/Hello.dex ~/android-root/data/local/tmp/
export $(sed -n 's/^ *export \([^ ]*\) \(.*\)/\1=\2/p' ~/android-root/init.environ.rc ~/android-root/data/system/environ/classpath)
time budwood --root ~/android-root /apex/com.android.art/bin/dalvikvm64 -cp /data/local/tmp/Hello.dex Hello 2>/dev/null
```

ART logs its start-up to standard error, which `2>/dev/null` hides; leave it
off to see it. `time` shows how long the whole run takes, VM and ART
start-up included. Each recording is made with
[VHS](https://github.com/charmbracelet/vhs) from the `.tape` file of the same
name in [`docs/demo`](demo), typing exactly these commands.
