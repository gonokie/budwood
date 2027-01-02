# Run Android

- [Build an Android root](#build-an-android-root), once
- [Open one app](#open-one-app) in a window of its own
- [Install an app](#install-an-app)
- [Make a Mac app of it](#make-a-mac-app-of-it)
- [Run the whole phone](#run-the-whole-phone)
- [Run Android's programs](#run-androids-programs) in the terminal, one at a time

## Build an Android root

budwood runs Android's own binaries straight from a system image. With budwood
[installed](install.md), build an Android root: Android 16's
files, unpacked the way a device presents them, with the setup init does at boot
(which runs under budwood). budwood downloads Google's arm64 emulator image (811
MB, checked against its SHA-256) and unpacks it to about 1.4 GB. It needs 5 GB
free meanwhile. A download that breaks off is gone on with the next time.

Android comes from Google, not from budwood. budwood downloads Google's emulator
image to your Mac, and only once you accept
[Google's terms](https://developer.android.com/studio/terms). They say that it is
for developing Android apps, and limit copying and changing it. Decide whether
your use fits: you accept them with Google, and are responsible for keeping to
them.

Leave out `--accept-terms` if you do not accept them:

```sh
budwood --prepare ~/android-root --accept-terms
```

## Open one app

This needs the Android root from [above](#build-an-android-root), and MoltenVK,
which draws on the Mac's GPU:

```sh
brew install molten-vk
budwood --root ~/android-root --app com.android.settings
```

`com.android.settings` is the app's package. Its window waits while Android
starts, which is not seen itself. Closing the window quits the app.

![Three Android apps on a Mac, each in a window that looks like a phone: Settings, a calculator on its side, and Clock](demo/windows.webp)

- **The window** is a phone. A game made for a wide screen opens on its side, and
  Rotate turns other apps, if they take it. The View menu has three sizes, which
  leave the app's layout as it is; Large is smaller where the screen has no room
  for it, also once you move the window to another. The title bar has buttons for a screenshot, the size and Rotate. Drag
  it or the phone's edge to move the window. Each app opens again in the place it
  had.
- **The mouse** is a finger. On a trackpad, two fingers scroll, a pinch zooms,
  and two fingers that tap twice are a double tap, which zooms where an app has
  it. **Escape** is Back. So is a button in the title bar, which is there while a
  page or another screen covers the app's first. Many apps quit if they are told
  to go back from that.
- **A right-click**, or a click with Control, opens the menu of a text or a web
  page.
- **The keys** type what the Mac's keyboard layout says. Input methods, as for
  Chinese, Japanese and Korean, write into Android's text fields, and so do
  macOS's emoji, in Edit > Emoji & Symbols.
- **The time zone, the language** and whether it is **light or dark** are the
  Mac's. A change of the language shows once Android starts again. A theme that
  you choose in Android's settings stays until the Mac's changes.
- **Notifications** of an app that you [made a Mac app](#make-a-mac-app-of-it)
  are in macOS's Notification Center while it is open, and their number is at its
  icon in the Dock. macOS asks at the first whether the app may show them. They
  make no sound. What goes on, such as music that plays, is not shown.
- **Where the Mac is**, an app that you [made a Mac app](#make-a-mac-app-of-it) can
  know. Android asks you first, and then macOS does, once for each Mac app. For
  others, `--location 48.8584,2.2945` tells Android a place as it starts.
- **The camera** is the Mac's, for an app that you made a Mac app. Android and
  macOS both ask you, as for the place. A phone's cameras stand upright, so apps
  see the middle of the Mac's wide picture. For others, `--camera picture.png` has
  Android's cameras see that picture.
- **Copy and paste** are in the Edit menu, with the Mac's usual keys. What apps copy
  is on the Mac's clipboard, if it is text. Paste writes the Mac's text into the
  text field, and Android's own clipboard, which apps can read, never has it. So
  use Command-V: Paste in an app's own menu has only what apps copied.
- **Files** that you drop on a window are copied to Android's Downloads, where its
  apps find them, and pictures are in its gallery. The window blinks when they are
  there. Apps and folders are not taken.
- **Game controllers** that are connected to the Mac, up to four, are Android's
  too: their sticks, triggers and buttons, but for the Home button, which is
  macOS's. The app that is used has them. They do not rumble yet.
- **The microphone** is the Mac's too, in the same way, and only while an app
  records. For others, `--microphone sound.wav` has Android hear that file, over
  and over.
- **Links** to web pages open in the Mac's browser, one for each click or key in
  an app, within ten seconds of it. Others open in Android's, over the app.
- **Signing in** opens the page in the Mac's browser too, if its address says that
  it leads back to a link of the app's own kind, such as `org.example.app:/done`.
  macOS asks first, and brings you back to the app after. Pages that lead back to
  a web address, or do not say, open in Android's browser.
- **The network** is the Mac's. `--no-network` keeps Android offline.

Apps opened so share one Android for each root. The first starts it, unseen, and
the others open on it in about a second. It ends 30 seconds after the last has
closed. What it says goes to a file in `~/Library/Logs/budwood`, which is new
each time it starts. Up to eight apps can be open at a time.

## Install an app

`--install` has Android install an APK, and says what the app's package is:

```sh
budwood --root ~/android-root --install app.apk
budwood --root ~/android-root --app org.example.app
```

budwood does not know whether an app is safe, and asks you first: apps act with
your Mac user's permissions, and budwood is [not a sandbox](../SECURITY.md).
Scripts, which nobody answers, need `--yes` after `--install`. An app that is there
already is replaced, and keeps its data, if it is signed with the same key and no
newer.

Some apps come in parts, such as `base.apk` and `split_config.arm64_v8a.apk`. Give
them all at once. An `.apkm`, `.apks` or `.xapk` file is a ZIP file of such parts:
unpack it first. Android starts for this if no app is open, and ends half a minute
after. The [whole phone](#run-the-whole-phone) must not be open.

## Make a Mac app of it

`--make-app` makes a Mac app of an installed one, and says where it is:

```sh
budwood --root ~/android-root --make-app org.example.app
```

Make Mac App, in the File menu, does the same for the app whose window is in
front. The Mac app goes in the Applications folder of your home folder, with the
app's icon and name, such as Clock (Android), as the Mac has a Clock too. It opens
from Finder, Spotlight or the Dock like any other.

It uses the same Android root, so keep that where it is, and has a copy of
budwood in it. Make it again after you update budwood: apps made by different
versions may not be able to share one Android.

## Run the whole phone

This shows all of Android, from its launcher on:

```sh
budwood --root ~/android-root --window
```

<img src="demo/android.webp" width="270" alt="Android 16 in a macOS window: the app drawer, Settings, this repository's page and Wikipedia in a browser, and the clock">

<sub>Recorded on an M3 Max. A script drives Android; pauses are cut short, nothing is sped up.</sub>

Scroll up on the home screen for the app drawer. Close the window or press Ctrl-C
to stop it. The phone's window has Android to itself: quit the apps before you
open it, and it before them.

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
| Rotate, in an app's window | Command-Right |
| Small, Medium, Large: the size of apps' windows | Command-1, Command-2, Command-3 |
| Open App in New Window: the app in front, by itself | Command-N |
| Make Mac App, of the app whose window is in front | |
| Save Screen, or an app's, where macOS saves its screenshots | Command-S |
| Close Window, Minimize, Hide, Hide Others | Command-W, Command-M, Command-H, Option-Command-H |
| Cut, Copy, Paste, Select All | Command-X, Command-C, Command-V, Command-A |
| Copy Screen, or an app's, to paste in a Mac app | Shift-Command-C |
| Show Frame: the phone, or the screen alone | Command-B |
| Minimize | Command-M |
| Float on Top: the window stays over those of other Mac apps | |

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
