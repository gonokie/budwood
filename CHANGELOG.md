# Changelog

Notable changes to budwood. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/); before 1.0, any minor version may
change behaviour. Releases are beta (`-beta.N`) for now, and were alpha before.

## [Unreleased]

### Added

- Android has an accelerometer, and sensors of gravity, linear acceleration, game
  rotation and orientation. They tell of a phone held as the window shows its
  display, so apps and games that ask for one start and find down where it is
  seen. A Mac cannot be tilted, so games steered that way cannot be yet
  ([#595](https://github.com/gonokie/budwood/issues/595)).
- Android's apps can know where the Mac is, if the user lets them: Android asks,
  and macOS asks too. That needs an app that was made a Mac app, as macOS tells no
  others, and lasts only while an app of Android's wants to know.
  `--location 48.8584,2.2945` tells Android a place of your choice instead
  ([#595](https://github.com/gonokie/budwood/issues/595)).
- Android has a camera on its back and one that faces you, for photos and for
  apps that look through it. Both see what the Mac's camera does, in an app that
  was made a Mac app, once Android and macOS have asked you.
  `--camera picture.png` has them see a picture instead
  ([#595](https://github.com/gonokie/budwood/issues/595)).
- The Edit menu has Cut, Copy, Paste and Select All. Text that apps copy is on the
  Mac's clipboard, and passwords are marked there as such. Paste writes the Mac's
  text into Android's text fields, and nothing else gives it to Android
  ([#562](https://github.com/gonokie/budwood/issues/562)).
- `--install` has Android install an app from its APKs, once you have said that you
  trust it, and `--make-app` makes a Mac app of one that is installed
  ([#561](https://github.com/gonokie/budwood/issues/561)).
- The menus have Close Window, Hide, Hide Others and Show All, with the Mac's usual
  keys. Close Window does what the window's red button does: in the phone's window
  it ends Android ([#563](https://github.com/gonokie/budwood/issues/563)).
- Windows fit the screen they are moved to, and a screen that changes
  ([#563](https://github.com/gonokie/budwood/issues/563)).
- Apps in windows beside the phone's have the button to go back, and open links in
  the Mac's browser, as those that are open by themselves do already
  ([#563](https://github.com/gonokie/budwood/issues/563)).
- Files that are dropped on a window are copied to Android's Downloads, and apps
  find them at once ([#566](https://github.com/gonokie/budwood/issues/566)).
- Android has the game controllers that are connected to the Mac, up to four, for
  as long as they are: games get their sticks, triggers and buttons
  ([#565](https://github.com/gonokie/budwood/issues/565)).
- Android has a microphone, so apps can record sound, and videos with it. It hears
  what the Mac's does, in an app that was made a Mac app, once Android and macOS
  have asked you, and only while an app records. `--microphone sound.wav` has it
  hear a file instead ([#564](https://github.com/gonokie/budwood/issues/564)).

### Changed

- Apps that ask for wide colours get them: what they draw in Display P3, as
  photos of phones are, is shown so on Macs whose screens can. Buffers of 10 and
  16 bits a channel are shown too
  ([#594](https://github.com/gonokie/budwood/issues/594)).
- Android's copies of what is on the screen show it, and as it changes: the
  magnifier window of its accessibility settings, which was empty, and previews
  ([#594](https://github.com/gonokie/budwood/issues/594)).
- Android's apps find 24 more Vulkan extensions, where MoltenVK has them: among
  them descriptors that go straight to a command buffer, how much of the GPU's
  memory is free, HDR textures (ASTC) and 16-bit colours, which games look for
  ([#594](https://github.com/gonokie/budwood/issues/594)).
- Sound that must not be late is heard sooner. An app that asks Android for low
  latency, as many games do, gets it: 51 ms on a MacBook Pro's speakers, which add
  16 ms of it, where it was 120 ms. Music and videos go to an output of their own
  that costs less. Where the Mac's output needs more in hand, as wireless
  headphones may, budwood learns how much
  ([#594](https://github.com/gonokie/budwood/issues/594)).
- Android's threads of real time (`SCHED_FIFO`) run before all others, and macOS
  hears of it, so sound does not stutter while apps use every core
  ([#594](https://github.com/gonokie/budwood/issues/594)).
- The Mac's own video decoder decodes H.264 and HEVC for Android's apps, which
  Android did on the CPU. A video of 4K at 60 frames a second no longer drops
  any, and takes about a fifth of the CPU time it did. What the Mac cannot decode,
  and VP9 and AV1, Android still does
  ([#593](https://github.com/gonokie/budwood/issues/593)).
- The Mac's GPU draws what is on the display while a video is, from the
  decoder's own memory. Videos are scaled smoothly, and one of 1080p at 60 frames
  a second takes half the CPU time it did
  ([#593](https://github.com/gonokie/budwood/issues/593)).
- Copy Screen, in the Edit menu, copies a picture of the app or the phone. Save
  Screen saves one where macOS saves its own screenshots, and both blink only
  once that worked ([#597](https://github.com/gonokie/budwood/issues/597)).
- There is a Window menu, with Minimize and Float on Top, and the menus offer
  only what does something now. An app that is opened twice comes to the front,
  where a second window took it from the first. A window that waits says for
  what: for Android to start, or for the app
  ([#597](https://github.com/gonokie/budwood/issues/597)).
- Signing in to an Android app opens the page in the Mac's own browser, with its
  passwords, if the page leads back to a link of the app's own kind. macOS asks
  first, and gives that link to nobody else. Other pages to sign in at open in
  Android as before
  ([#597](https://github.com/gonokie/budwood/issues/597)).
- An Android app that was made a Mac app shows its notifications in macOS's
  Notification Center, and how many there are at its icon in the Dock. A click
  opens what the notification is about, in the app's window. macOS asks at the
  first whether the app may
  ([#597](https://github.com/gonokie/budwood/issues/597)).
- Android has the Mac's time zone and language as it starts, not UTC and
  English. It follows the time zone while it runs, and gets light or dark when
  the Mac does. A theme that is chosen in Android's own settings stays until then
  ([#597](https://github.com/gonokie/budwood/issues/597)).
- macOS's input methods, as for Chinese, Japanese and Korean, write into
  Android's text fields, with what is not finished shown there, and so do its
  emoji: Edit > Emoji & Symbols. Where Android has no text field, as in a game,
  the keys stay keys
  ([#596](https://github.com/gonokie/budwood/issues/596)).
- The keys type in Android what the Mac's keyboard layout says, such as a
  French, German or Russian one, with its dead keys and what Option types. It
  may be switched while Android runs. Quit budwood and the Android apps before
  updating: older ones do not work together with this one
  ([#596](https://github.com/gonokie/budwood/issues/596)).
- A right-click, or a click with Control, is one in Android too, and opens the
  menu of a text or a web page. Apps and web pages are told what the mouse is
  over ([#596](https://github.com/gonokie/budwood/issues/596)).
- Free memory in pages of the Mac's that are partly in use is used first, so
  Android keeps some 100 MB less once apps were closed
  ([#591](https://github.com/gonokie/budwood/issues/591)).
- Programs that map the same file, such as a library, have it in memory once,
  in the Mac's own cache, and a copy only of the pages they write. Android with
  an app open takes some 40% less memory
  ([#591](https://github.com/gonokie/budwood/issues/591)).
- Programs are told all that the Mac's CPU can do that they can use, in
  `AT_HWCAP`, `AT_HWCAP2` and `/proc/cpuinfo`, and use their faster code for
  encryption, checksums, atomics and pictures
  ([#590](https://github.com/gonokie/budwood/issues/590)).

### Fixed

- Colours are as strong as Android means them. macOS was not told that they are
  sRGB's, and took them for the screen's own, so on most Macs all of them were
  too strong ([#594](https://github.com/gonokie/budwood/issues/594)).
- Android knows how late sound is also after it stopped and went on. It took it
  to be some 30 ms later each time, and video is kept in step by that
  ([#594](https://github.com/gonokie/budwood/issues/594)).
- A program that reads another's files in `/proc` as that one ends no longer
  finds none now and then: it is there until its parent collects it, as on
  Linux ([#621](https://github.com/gonokie/budwood/issues/621)).
- An app that cuts short a file which another has mapped no longer ends all of
  Android: only who reads past the file's end gets a `SIGBUS`, as on Linux
  ([#591](https://github.com/gonokie/budwood/issues/591)).
- `/sys/devices/system/cpu` can be listed, and says of each CPU how slow it gets
  and which others it belongs with, which game engines ask
  ([#592](https://github.com/gonokie/budwood/issues/592)).
- A thread that waits for another with `sched_yield`, as those of games do, lets
  it run at once rather than after up to 5 ms, if more threads want to run than
  the Mac has CPUs ([#592](https://github.com/gonokie/budwood/issues/592)).
- An app that asks Vulkan for an image of a format that Apple's GPUs lack is
  told so, which used to end all of Android, and apps can have images of
  hardware buffers by their external formats, as those of video players do
  ([#586](https://github.com/gonokie/budwood/issues/586)).
- `--app` with a root that has no Android says so at once, and of two apps that
  start Android at the same time, the second no longer empties the log of the
  first ([#584](https://github.com/gonokie/budwood/issues/584)).
- A DNS question for records of every type is answered as soon as macOS has them
  rather than after ten seconds, an answer without room for every record says
  so, and Android has an IPv6 name server on a network without IPv4
  ([#587](https://github.com/gonokie/budwood/issues/587)).
- A sound stream that is closed while the Mac takes no sound ends at once, and
  no longer holds the Mac's output for up to three seconds
  ([#588](https://github.com/gonokie/budwood/issues/588)).
- The CPU time of a thread is its own and never goes back, that of a process is
  the sum of its threads', and `getrusage` says how much memory was used at most
  ([#589](https://github.com/gonokie/budwood/issues/589)).
- `/proc` says who traces a thread, which group and session a process is in, and
  what the kernel can do as it is now; any thread of a process names it to
  `process_vm_readv` and `process_vm_writev`
  ([#589](https://github.com/gonokie/budwood/issues/589)).
- Caps Lock in Android is on when it is on the Mac, keys typed while an app's
  window is in the Dock no longer reach the app, and closing a window no longer
  lets go of the keys that are held in another
  ([#583](https://github.com/gonokie/budwood/issues/583)).
- A Mac app can be made of an Android app again when the Vulkan library is one
  that may not be written to, as Homebrew's is, and it opens and is removed
  however the Android's folder was named
  ([#581](https://github.com/gonokie/budwood/issues/581)).
- What an app showed is let go of once the app has closed it, so memory no longer
  grows with every app opened. A window's update that has to wait no longer
  holds up those of other apps, and each display tells its own refresh times
  ([#585](https://github.com/gonokie/budwood/issues/585)).
- Android tells budwood of a change to its tasks once, not once for every app
  opened so far ([#558](https://github.com/gonokie/budwood/issues/558)).
- Pictures whose format an app leaves to Android are shown
  ([#554](https://github.com/gonokie/budwood/issues/554)).
- The memory of an app's window is given back once it is closed
  ([#553](https://github.com/gonokie/budwood/issues/553)).
- Saving the screen of an app no longer reads a picture that may be gone
  ([#552](https://github.com/gonokie/budwood/issues/552)).
- Folders that may not be written to can be exchanged on macOS 15, and moved to
  another folder by Android's root, and no other file gets their mode if it
  takes their place meanwhile
  ([#555](https://github.com/gonokie/budwood/issues/555)).
- A signal of a timer that a program made is no longer lost because another of
  its kind waits, nor comes after the timer was deleted, and timers count how
  often they went off as Linux does
  ([#549](https://github.com/gonokie/budwood/issues/549)).
- Named pipes open for exactly those their mode lets read or write them
  ([#550](https://github.com/gonokie/budwood/issues/550)), are found through
  `/proc/self/fd`, and `splice` no longer takes one that is empty for one that
  has ended ([#559](https://github.com/gonokie/budwood/issues/559)).
- The window of an app no longer takes the keyboard back just after you switch
  to another Mac app, a phone that is turned again while it turns ends upright,
  and a Mac app made before its icon or the Vulkan library was there gets them
  ([#560](https://github.com/gonokie/budwood/issues/560)).
- budwood no longer stops with an internal error now and then when one thread of
  a program forks while another runs a new program
  ([#589](https://github.com/gonokie/budwood/issues/589)).

## [0.1.0-beta.2] - 2026-12-29

Android and its apps no longer crash now and then with damaged memory. Quit the
Android apps that are open before you update.

### Fixed

- Programs no longer crash now and then because one sees another's memory. That
  could happen once more than 255 processes had started, as in an Android whose
  apps are opened and closed for a while: a virtual machine's CPU tells only
  256 address spaces apart, not 65,536.

## [0.1.0-beta.1] - 2026-12-29

The first beta: programs have as much address space as on a phone, which some
games count on. It also has all of 0.1.0-alpha.3, which was tagged but never
published. Quit the Android apps that are open before you update: those of
another budwood cannot join this one.

### Added

- Programs can list the network's interfaces with `SIOCGIFCONF`, read
  `/proc/version` and `/proc/stat` (whose times are all 0), and turn huge pages
  off with `prctl`.

### Changed

- Programs have 39-bit addresses, as on Android phones with 4 KiB pages, not
  48-bit ones. A program can use 512 GiB of addresses, and page tables have
  three levels instead of four.

### Fixed

- Native code that takes addresses of more than 39 bits for wrong ones no
  longer fails for that: an Unreal Engine game crashed so in its matches.
- A call on a file descriptor that is no socket says that first, before it looks
  at the flags, and `madvise` refuses to merge equal pages, as Android's kernel
  does.

## [0.1.0-alpha.3] - 2026-12-28

Windows that stay open and are drawn in busy moments, and what the budwood app
needs to install new builds of an app and to remove apps. Quit the Android apps
that are open before you update: those of another budwood cannot join this one.

### Added

- Builds of apps that are only for tests are installed, which Android Studio
  makes, and `budwood::desk::identifier` says which Mac app an app has.
- `budwood::desk::Desk::remove` removes an app with its data, but none that came
  with Android, and `Desk::forget` the Mac app that was made for it.

### Changed

- An app that is installed already with another key is refused with that reason,
  not as one "from someone else".

### Fixed

- budwood no longer freezes if macOS says of one of the apps' windows that
  another Mac app is used now.
- An app can open one page in the Mac's browser for each press of a finger, a
  key or a button, and none within a second of another. It could open as many as
  it liked for ten seconds after any app was touched.
- An app that destroys no object, by a null handle as Vulkan allows, no longer
  loses its whole graphics device.
- An app's window no longer closes if the app is too busy to take new pictures
  for a few seconds while it is given other sizes, and a picture that could not
  be sent to it is shown with the next one. A new picture also costs a little
  less.
- An app's window that opens just as another one closes no longer stays empty
  at times: Android could be told that the new window's display had gone.
- The phone no longer stays turned at times when its display is turned again and
  again, and app windows that were closed no longer leave their buttons in
  memory.
- A layer that asks for a part beside its picture shows nothing, not a mirrored
  piece of it, and who no longer wants to know where the windows are is told no
  more, and let go of.

## [0.1.0-alpha.2] - 2026-12-26

Android apps run, each in a macOS window of its own, with graphics on the Mac's
GPU, sound and the internet. It is for developers and testers: Android comes
from Google's emulator image, whose terms say that it is for developing apps.

### Added

- Programs can make timers that send a signal, to the process or to one thread,
  with `timer_create`. Games made with GZDoom use one to pace their pictures
  ([#21](https://github.com/gonokie/budwood/issues/21)).
- Web pages that an app in a window of its own opens are shown in the Mac's
  browser, and the app stays where it is. Pages to sign in at stay in Android,
  as they lead back to the app. The window has a Back button while those, or
  anything else, cover the app
  ([#512](https://github.com/gonokie/budwood/issues/512)).
- Programs can say which CPUs a thread is to run on, with `sched_setaffinity`,
  and are told the same after. macOS still chooses. .NET apps for Android that
  use CoreCLR need it to start
  ([#477](https://github.com/gonokie/budwood/issues/477)).
- Programs can update Vulkan descriptors by template, which the driver said it
  could do but had no function for. Games made with Unity need it
  ([#476](https://github.com/gonokie/budwood/issues/476)).
- Programs can wait with `pselect6`, which is what `select` calls, and are told
  of a 64th less memory than there is, as Linux keeps some for itself. Unreal
  Engine games start and connect with these
  ([#466](https://github.com/gonokie/budwood/issues/466)).
- Programs can make named pipes and plain files with `mknodat`
  ([#460](https://github.com/gonokie/budwood/issues/460)).
- An app's window can be rotated, by the Device menu, Command-Right or a button
  in its title bar
  ([#456](https://github.com/gonokie/budwood/issues/456)).
- `budwood::desk` tells what an app asks to be let do, and lets it or not, one
  permission at a time
  ([#452](https://github.com/gonokie/budwood/issues/452)).
- `budwood --prepare DIR` makes an Android root by itself, in seconds once the
  image is there. It replaces `scripts/android-rootfs.py`, and needs neither
  Python nor other tools. Google's terms for the image have to be accepted with
  `--accept-terms`. A download that breaks off is gone on with, and a root is
  there only once it is whole. Programs can do the same with
  `budwood::prepare` ([#450](https://github.com/gonokie/budwood/issues/450)).
- A program with windows of its own can show, open and install the apps of an
  Android that budwood runs (`budwood::desk`)
  ([#439](https://github.com/gonokie/budwood/issues/439)).
- Mac apps made of Android apps have icons in the shape of the Mac's own, with
  no grey tile around them. Make those you have again
  ([#439](https://github.com/gonokie/budwood/issues/439)).
- Mac apps made of Android apps, and apps opened with `--app`, share one Android
  for each root, so several can be open at once. The first starts it, and it
  ends 30 seconds after the last has closed. Each app is a process of its own,
  with its own place in the Dock. Android's messages go to a file in
  `~/Library/Logs/budwood`. Mac apps made before this have to be made again
  ([#438](https://github.com/gonokie/budwood/issues/438)).
- Make Mac App, in the File menu, makes a Mac app of the Android app whose
  window is in front, in the user's Applications folder. It has the app's icon
  and name, such as Clock (Android)
  ([#444](https://github.com/gonokie/budwood/issues/444)), and opens with a double-click. `--root DIR` with `--app PACKAGE` or
  `--window` is now enough to start Android from a Terminal, and a second budwood
  with a window on the same Android root is refused
  ([#436](https://github.com/gonokie/budwood/issues/436)).
- `--app PACKAGE` opens an installed app straight into a window of its own, and
  no phone is seen. The window has the app's name, and budwood its icon in the
  Dock. Closing the last window ends budwood. Windows opened from the phone have
  the app's name too
  ([#428](https://github.com/gonokie/budwood/issues/428)).
- Android's screen stays on while budwood runs, instead of going black after a
  minute without a touch. The Power button still turns it off, and then a click
  or a key in any of budwood's windows turns it on again
  ([#431](https://github.com/gonokie/budwood/issues/431)).
- An app can have a macOS window to itself: Open App in New Window, in the File
  menu, takes the app in front off the phone, and up to eight can be out at
  once. The app is laid out again while the window is resized, the keyboard
  goes to the window that is used, and closing the window ends the app's
  screens
  ([#427](https://github.com/gonokie/budwood/issues/427)).
- The compositor can have more displays than the first, for apps to be on alone.
  They come, go and change size while Android runs, show their own layers and
  windows, and have a touchscreen each. Nothing in the `budwood` command makes
  one yet
  ([#426](https://github.com/gonokie/budwood/issues/426)).
- The phone around Android's screen turns when Android turns its screen, just as
  far as each frame of Android's own animation says, so that what it shows
  stays level
  ([#424](https://github.com/gonokie/budwood/issues/424)).
- Android can take pictures of its own screen. Recent Apps shows what each app
  looked like, its screenshots work, and so does `screencap`. Apps get none
  without Android's permission, and windows marked secure are black in them
  ([#421](https://github.com/gonokie/budwood/issues/421)).
- OpenGL ES and Vulkan can draw from Android's hardware buffers, and in them,
  with nothing copied
  (`VK_ANDROID_external_memory_android_hardware_buffer`). Android keeps many of
  its bitmaps there, which were not drawn before
  ([#421](https://github.com/gonokie/budwood/issues/421)).
- The window shows a phone around Android's screen, with its power and volume
  buttons at the edge, which press for as long as the mouse holds them. It turns
  with the screen, and dragging it moves the window. Show Frame, in the View
  menu, hides it, also for the next time
  ([#415](https://github.com/gonokie/budwood/issues/415)).
- Controls around Android's screen, as Xcode's Simulator has. The window's title
  bar has buttons for Home, a screenshot and turning the screen. The menus have
  those too, and Back, Recent Apps, Power, the volume and Mute, each but Mute
  with a shortcut. Save Screen puts a picture of Android's screen on the
  desktop. The window is dark while Android has its display off
  ([#415](https://github.com/gonokie/budwood/issues/415)).
- The trackpad's gestures work in the window: two fingers scroll, turn pages
  and pull shades, and a pinch zooms. A mouse's wheel scrolls too. None of these
  presses what is under the pointer. Two fingers that tap twice are a double tap
  ([#414](https://github.com/gonokie/budwood/issues/414)).
- The window turns when Android turns its screen, as for an app that asks to be
  on its side. Rotate Left and Rotate Right, in the new Device menu, turn it
  with Command and an arrow key
  ([#412](https://github.com/gonokie/budwood/issues/412)).
- The Mac's mouse and keyboard work in the window. Android has a touchscreen,
  which the mouse touches, and a keyboard, on which Escape is Back; and it is
  told where its windows are, so that touches and keys reach them
  ([#304](https://github.com/gonokie/budwood/issues/304)).
- A vDSO, as Linux has: programs read `CLOCK_MONOTONIC` without a system call.
  Android's programs did that for half of all their calls
  ([#104](https://github.com/gonokie/budwood/issues/104)).
- `utimensat`: programs set a file's times. Android's installer does for each
  library it unpacks from an APK, and failed without it.
- `seccomp` filters: a program can limit the system calls it makes, which
  Android's media services do before they start
  ([#335](https://github.com/gonokie/budwood/issues/335)).
- The `sysinfo` call, which Android's media services make.
- `vfork`, with which programs start others. The child gets a copy of its
  parent's memory rather than the memory itself
  ([#369](https://github.com/gonokie/budwood/issues/369)).
- `--network` lets programs use the Mac's network: TCP and UDP, over IPv4 and
  IPv6. They cannot reach the Mac itself, but for the addresses given with
  `--network-allow`, and nothing outside can connect to them
  ([#376](https://github.com/gonokie/budwood/issues/376)).
- With `--network`, programs reach each other on `127.0.0.1` and `::1`. That
  is a loopback of their own: the Mac's `localhost` is out of reach, and a
  port taken on the Mac is free for them
  ([#377](https://github.com/gonokie/budwood/issues/377)).
- With `--network`, programs see two network interfaces, loopback and one
  network. They are made up, and tell nothing of the Mac's
  ([#377](https://github.com/gonokie/budwood/issues/377)).
- With `--network`, macOS looks names up for Android's programs, so the Mac's
  name servers, VPN and `/etc/hosts` apply
  ([#377](https://github.com/gonokie/budwood/issues/377)).
- With `--network`, Android's apps see a network, which comes and goes with
  the Mac's, and which Android finds to lead to the internet. An app without
  the `INTERNET` permission gets no internet sockets. DNS queries that apps
  write themselves are answered by macOS too
  ([#378](https://github.com/gonokie/budwood/issues/378)).
- More of the calls Android and its apps make
  ([#398](https://github.com/gonokie/budwood/issues/398)): `setitimer` and
  `getitimer` for real time, which `alarm` uses; `process_vm_readv` and
  `process_vm_writev`; `pidfd_open`, `pidfd_send_signal`, and `waitid` for a
  pidfd; `splice`, without which apps could not read some shared files;
  `truncate`, `fadvise64`, `getcpu`, `sched_get_priority_min` and
  `sched_get_priority_max`; `madvise`'s `MADV_REMOVE`; `fcntl`'s
  `F_SETPIPE_SZ` and `F_GETPIPE_SZ`; and `seccomp` filters for every thread
  at once.
- `sched_setscheduler`, `sched_setparam` and `mincore`; and Binder's freezing
  of a process, with which Android refuses calls to an app it is about to
  stop. What programs ask of Wi-Fi interfaces and of files' project quotas is
  refused, as there are none
  ([#400](https://github.com/gonokie/budwood/issues/400)).
- Threads with descriptors and a working directory of their own (`clone`
  without `CLONE_FILES` and `CLONE_FS`). Android's crash handler makes one,
  and without it a program that crashed ended with status 1 rather than by its
  signal ([#402](https://github.com/gonokie/budwood/issues/402)).
- `sendmmsg` and `recvmmsg`, and the socket options Android's browser and
  large apps ask for: `TCP_INFO`, `IP_MTU_DISCOVER`, `IP_MULTICAST_ALL`, and
  `SO_LINGER` on Unix sockets
  ([#379](https://github.com/gonokie/budwood/issues/379)).
- `/proc/self/task` lists a program's threads. Some apps ended without it
  ([#373](https://github.com/gonokie/budwood/issues/373)).
- Apps open the shared files Android lets them, such as photos in Gallery:
  budwood asks Android's media service, over the FUSE device it answers, before
  an app opens, makes, renames or removes one. The file itself is then read
  straight from the Mac, but for what the app may not see: other apps' files in
  a folder, and where a photo was taken ([#336](https://github.com/gonokie/budwood/issues/336)).
- Android finishes booting: the compositor takes WindowManager's word that it
  has. The launcher and other apps start
  ([#305](https://github.com/gonokie/budwood/issues/305)).
- `--window` shows Android's display in a macOS window: the compositor draws
  the layers of every program together at each refresh. There is no touch or
  keyboard yet ([#300](https://github.com/gonokie/budwood/issues/300)).
- The compositor applies windows' transactions at each refresh, tells programs
  they are shown, and gives back the buffers no longer in use. Android's
  windows keep drawing instead of stopping after a few frames
  ([#298](https://github.com/gonokie/budwood/issues/298)).
- The compositor tells programs of the display's refreshes, 60 a second, when
  they ask. Android draws its windows in step with them
  ([#296](https://github.com/gonokie/budwood/issues/296)).
- With `--vulkan` and a Vulkan library for the Mac, such as MoltenVK, Android
  programs draw in their windows' buffers with OpenGL ES, and SystemUI draws
  the wallpaper. budwood makes the Vulkan driver that Android loads, and passes
  its calls to the Mac's library. Nothing is shown on the Mac yet
  ([#286](https://github.com/gonokie/budwood/issues/286)).
- Files mapped shared may take the address space above guest RAM too, so
  Android can run more than 20 processes
  ([#306](https://github.com/gonokie/budwood/issues/306)).
- With an Android root, programs allocate graphics buffers and draw in them
  with the CPU, and share them with each other. budwood answers for the
  allocator, and makes the library that Android loads to map its buffers
  ([#279](https://github.com/gonokie/budwood/issues/279)).
- budwood answers for lmkd, Android's low-memory daemon. system_server
  tried to connect to it every second, and waited up to 3 seconds for it as
  it started apps ([#278](https://github.com/gonokie/budwood/issues/278)).
- The compositor tells apps what buffers its display can show: 8-bit sRGB
  ones. Apps that draw crashed without an answer
  ([#269](https://github.com/gonokie/budwood/issues/269)).
- `/mnt/user` is also at `/mnt/installer` and `/mnt/androidwritable`, where
  init binds it. Apps that may install others, like Settings, stopped as
  they started without them
  ([#274](https://github.com/gonokie/budwood/issues/274)).
- Programs read other processes' `stat`, `status` and `cmdline` under
  `/proc/<pid>`. Android took every other process for dead without them, and
  apps like Contacts waited 20 seconds for a provider that was ready
  ([#252](https://github.com/gonokie/budwood/issues/252)).
- budwood declares the device's features, such as widgets and a touchscreen,
  as a vendor partition would. The launcher needs them
  ([#307](https://github.com/gonokie/budwood/issues/307)).
- An Android root's bpffs also has the maps and programs that the
  platform's `bpfloader` pins from `/system/etc/bpf`. system_server
  stopped without the one for GPU memory
  ([#272](https://github.com/gonokie/budwood/issues/272)).
- `/proc/config.gz`, listing the kernel options that describe what lx
  does. system_server stopped without it
  ([#257](https://github.com/gonokie/budwood/issues/257)).
- `setpriority` lowers a nice value as far as `RLIMIT_NICE` allows, and an
  Android root's programs start with the limits its `init.rc` sets, which
  let apps raise their threads' priorities
  ([#267](https://github.com/gonokie/budwood/issues/267)).
- With `--root`, files are opened, run and connected to by the guest
  user's rights, not the Mac user's, and new files belong to who made
  them. Files that services made in an existing Android root before this
  are root's: rebuild it, or programs may be refused their own
  ([#256](https://github.com/gonokie/budwood/issues/256)).
- The image's search app is left out, and its widget with it: it crashed at each
  start, by a fault of its own
  ([#337](https://github.com/gonokie/budwood/issues/337)).
- The setup app of Google's emulator is left out: it is for another device, and
  crashed without that device's Wi-Fi ([#285](https://github.com/gonokie/budwood/issues/285)).
- Control groups: a cgroup v2 hierarchy at `/sys/fs/cgroup`, which keeps
  track of the processes in each group and limits nothing, with
  `/proc/<pid>/cgroup`, `/proc/cgroups` and `/proc/mounts`. Android puts
  each app in one ([#262](https://github.com/gonokie/budwood/issues/262)).
- Apps have their own folders in shared storage, such as
  `Android/data/<package>`, where Gallery keeps its cache
  ([#336](https://github.com/gonokie/budwood/issues/336)).
- `/data_mirror`, mounted as the image's `init.rc` mounts it, which Zygote
  binds each app's own data from
  ([#259](https://github.com/gonokie/budwood/issues/259)).
- `symlinkat`, which Zygote links an app's data directory with
  ([#255](https://github.com/gonokie/budwood/issues/255)).
- More than one guest process in one VM: `fork` (copy-on-write),
  `execve`, `wait4` and `kill`, with the processes sharing one guest RAM
  and one kernel for what they share.
- Job control: `SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU` and `SIGCONT`.
- memfd seals and counts of writable shared mappings, kept across
  processes.
- `membarrier` registration, enforced, with peer vCPUs synchronized.
- `faccessat` with `AT_EMPTY_PATH` and `AT_SYMLINK_NOFOLLOW`.
- The start of Binder: `/dev/binder` opens, reports its version, maps its
  receive buffer, takes a context manager, and lets threads enter its
  looper ([#135](https://github.com/gonokie/budwood/issues/135)).
- Binder transactions between processes: calls through the context
  manager with their replies, one-way calls queued per node, nested calls
  back to the waiting thread, receive buffers freed with `BC_FREE_BUFFER`,
  `BR_DEAD_REPLY` and `BR_FAILED_REPLY` with extended errors,
  `BR_SPAWN_LOOPER`, and `poll` on the device
  ([#136](https://github.com/gonokie/budwood/issues/136)).
- Binder objects in transactions: a process's own objects become handles
  in the receiver and come back as themselves, handles reach their node
  from any process, file descriptors are installed in the receiver, nodes
  are reference counted with `BC_INCREFS`/`BC_ACQUIRE`/`BC_RELEASE`/
  `BC_DECREFS` and the `BR_INCREFS` family, a node can ask for the
  caller's security context, and the context manager can ask
  `BINDER_GET_NODE_INFO_FOR_REF`
  ([#137](https://github.com/gonokie/budwood/issues/137)). Buffer objects
  and descriptor arrays are still to come
  ([#146](https://github.com/gonokie/budwood/issues/146)).
- Binder death notifications: a process asks with
  `BC_REQUEST_DEATH_NOTIFICATION` to hear `BR_DEAD_BINDER` when a node's
  process goes, answers with `BC_DEAD_BINDER_DONE`, and clears it with
  `BC_CLEAR_DEATH_NOTIFICATION`; calls to a dead node fail with
  `BR_DEAD_REPLY` ([#138](https://github.com/gonokie/budwood/issues/138)).
- `rt_sigsuspend`, which shells use to wait for their children
  ([#149](https://github.com/gonokie/budwood/issues/149)).
- Futexes shared between processes: a futex in a shared mapping, without
  `FUTEX_PRIVATE_FLAG`, is keyed by its file and offset, as on Linux, so
  processes mapping the same memory wake each other
  ([#152](https://github.com/gonokie/budwood/issues/152)).
- Android's property service: programs set properties with `setprop` or
  `__system_property_set` through `/dev/socket/property_service`, as init
  serves it, and see them change in the property area every process maps,
  woken when they wait for one
  ([#151](https://github.com/gonokie/budwood/issues/151)).
- `getrusage`, which Android's shell calls around every wait: the calling
  thread's CPU time for the process and the thread, and none for children
  ([#155](https://github.com/gonokie/budwood/issues/155)).
- Android's servicemanager runs, and the `service` tool lists and finds
  services through it. Programs see SELinux as present and permissive
  (selinuxfs at `/sys/fs/selinux`, and every process's context in
  `/proc/<pid>/attr/current`), and `/dev/binder` passes `access` checks
  ([#139](https://github.com/gonokie/budwood/issues/139)).
- `fchownat` and `fchown`, as in a Linux user namespace with one mapping:
  under `--root`, giving a file to root keeps it the host user's, and
  Android's other IDs are `EINVAL`
  ([#160](https://github.com/gonokie/budwood/issues/160)).
- The properties Android's init derives at boot: the product's names,
  `ro.build.fingerprint` and the ABI lists, from the partitions' own
  ([#162](https://github.com/gonokie/budwood/issues/162)).
- Credentials: real, effective, saved and filesystem user and group IDs
  and supplementary groups, with Linux's rules for `setuid`, `setgid`,
  `setreuid`, `setregid`, `setresuid`, `setresgid`, `getresuid`,
  `getresgid`, `setfsuid`, `setfsgid`, `getgroups` and `setgroups`
  ([#167](https://github.com/gonokie/budwood/issues/167)).
- `--socket NAME[:TYPE]` binds a socket at `/dev/socket/NAME` and passes
  it to the program in `ANDROID_SOCKET_NAME`, as Android's init does for a
  service ([#170](https://github.com/gonokie/budwood/issues/170)).
- Under a root, a file owner the host cannot hold is kept in a
  `user.budwood.owner` extended attribute, so `chown` to Android's
  other users succeeds and `stat` shows them
  ([#188](https://github.com/gonokie/budwood/issues/188)).
- Each thread has its own SELinux contexts, which programs set by writing
  `/proc/self/attr/` (as `setcon` does) and an `execve` takes from
  `attr/exec`; selinuxfs's `context` file checks a context's form. Zygote
  can now start system_server under its own context
  ([#190](https://github.com/gonokie/budwood/issues/190)).
- Memfds answer ashmem's `ASHMEM_GET_SIZE`, `ASHMEM_GET_NAME` and
  `ASHMEM_GET_PROT_MASK`, as Android's kernels' do, and Android systems get
  `sys.use_memfd`, so libcutils makes shared memory regions from memfds
  ([#192](https://github.com/gonokie/budwood/issues/192)). They also get
  `ro.zygote.disable_gl_preload`, as budwood has no GPU, which
  [#179](https://github.com/gonokie/budwood/pull/179) set without saying.
- budwood answers `apexservice` itself, for the APEXes it activated: a
  Binder node of the runtime's own, registered with servicemanager once it
  runs, which answers on the host. system_server no longer waits for apexd
  ([#194](https://github.com/gonokie/budwood/issues/194)).
- The compositor says which colours and format it prefers, and how often the
  display refreshes. Android's drawing code needs both before it draws
  ([#290](https://github.com/gonokie/budwood/issues/290)).
- `/proc/meminfo`, in Linux's layout, from the guest's RAM: its size, what
  is free, and what programs use
  ([#196](https://github.com/gonokie/budwood/issues/196)).
- budwood answers Android's suspend services (`ISystemSuspend`,
  `suspend_control` and `suspend_control_internal`): wake locks are
  granted, and nothing suspends, as macOS decides when the Mac sleeps. A
  reply from a service budwood answers can carry another as a binder
  ([#198](https://github.com/gonokie/budwood/issues/198)).
- budwood answers Android's compositor (`SurfaceFlingerAIDL`) with one
  display, 1080×2400 at 420 dpi and 60 Hz, that nothing is drawn on yet:
  DisplayManager takes it as its default display. A reply from a service
  budwood answers can carry files
  ([#200](https://github.com/gonokie/budwood/issues/200)).
- budwood answers Android's health HAL (`IHealth/default`) as a Mac on AC
  power with a full battery, calling back the callbacks BatteryService
  registers, and declares it in a vendor manifest it provides when the
  root has none. A service budwood answers can keep the binders a call
  sends it and call them back, one way
  ([#202](https://github.com/gonokie/budwood/issues/202)).
- budwood lays out an Android root's `/data` as init and vold do at boot,
  from the image's own `post-fs-data` `mkdir`s and user 0's storage, with
  `/data/data` bound at `/data/user/0`, so the image's installd runs
  ([#204](https://github.com/gonokie/budwood/issues/204)).
- Guests have extended attributes: the twelve `*xattr` calls, kept on the
  host file apart from its own attributes and budwood's, with Linux's
  namespaces, value limit and errors (names stop at 109 bytes, what
  macOS keeps under the prefix); every file has an SELinux label,
  unlabeled until one is set. installd's `restorecon` now works, so app
  data is created ([#206](https://github.com/gonokie/budwood/issues/206)).
- `fcntl` record locks: `F_GETLK`, `F_SETLK` and `F_SETLKW`, and the
  open-file-description `F_OFD_*` forms, kept by budwood so that guest
  processes conflict as Linux's do. A process's locks on a file go when
  it closes any descriptor of it, and all of them when it exits. SQLite
  can lock its databases, so system_server gets past installing the
  system providers ([#208](https://github.com/gonokie/budwood/issues/208)).
- The power HAL, answered by budwood for a Mac with nothing to tune:
  boosts and modes accepted and ignored, no hint sessions or headroom,
  and a `SupportInfo` that says so, so HintManagerService starts. Stable
  services now answer `getInterfaceVersion` on its own code, `0xffffff`;
  the health and suspend services answered it on `getInterfaceHash`'s
  ([#211](https://github.com/gonokie/budwood/issues/211)).
- inotify: `inotify_init1`, `inotify_add_watch` and `inotify_rm_watch`,
  with instances that read, poll and work with epoll and `FIONREAD`. budwood
  raises the events for the changes guests make to names: made (open with
  `O_CREAT`, `mkdir`, binding a socket), removed, moved (one cookie for
  both ends), and a watched file deleted or moved itself. Events about
  what is done to a file's contents are not raised yet, nor are changes
  made outside the guests. Android's EventHub can watch `/dev/input`, so
  InputManagerService starts
  ([#213](https://github.com/gonokie/budwood/issues/213)).
- The compositor accepts listeners for region sampling, FPS, tunnel mode
  and HDR layer information, and never calls them. WindowManagerService
  registers a tunnel mode listener as it starts and gave up when refused,
  so it now starts
  ([#217](https://github.com/gonokie/budwood/issues/217)).
- The compositor makes surfaces: client connections create layers, each
  with a handle and its own ID, and transactions are taken, through the
  older interface registered as `SurfaceFlinger`. Nothing is drawn on them
  yet. WindowManagerService builds the display's window hierarchy, so
  system_server gets through `setWindowManager`
  ([#219](https://github.com/gonokie/budwood/issues/219)).
- Binder scatter-gather and `/dev/hwbinder`, for HIDL: `BC_TRANSACTION_SG`
  and `BC_REPLY_SG`, buffer objects copied after the offsets with their
  addresses fixed up in their parents, and descriptor arrays installed in
  the receiver, with Linux's checks on parents and their order.
  `/dev/hwbinder` is a device of its own, with its own context manager.
  Android's hwservicemanager runs, and system_server registers its HIDL
  services through it
  ([#146](https://github.com/gonokie/budwood/issues/146)).
- A replier hears of the nodes its reply sends before it hears that the
  reply is complete, as on Linux. Before, libhwbinder could free an object
  its reply sent before taking it up, and crash
  ([#146](https://github.com/gonokie/budwood/issues/146)).
- vold and storaged, answered by budwood for a Mac whose disks are
  macOS's: users, their storage and keys are accepted, every user's
  storage is unlocked, there is no checkpoint, maintenance is done at once
  (its listener hears so), and disks, volumes, OBBs and FUSE are
  unsupported. StorageManagerService connects to both, and system_server
  gets past `fstrim`, where it could die on a missing vold
  ([#223](https://github.com/gonokie/budwood/issues/223)).
- netd, answered by budwood for a Mac whose network is macOS's: it is
  alive, networks, routes, interfaces, firewall and bandwidth rules,
  permissions and DNS are accepted, there are no interfaces of its own,
  no forwarding and no tethering, and IPsec, the CLAT, tethering and its
  offload are unsupported. NetworkManagementService connects, where
  system_server's watchdog killed it waiting
  ([#224](https://github.com/gonokie/budwood/issues/224)).
- The `bpf` system call, for BPF maps and pinned objects: hash, array,
  per-CPU, LRU, LPM trie, device hash and ring buffer maps, kept with
  Linux's rules for their keys, updates and iteration; pinning in and
  opening from a bpffs, reading or writing alone; and objects' info.
  Programs are pinned objects that run nothing, and guests cannot load
  them. `mount -t bpf` makes a bpffs
  ([#226](https://github.com/gonokie/budwood/issues/226)).
- budwood plays netbpfload's part for an Android root: it reads the
  Tethering APEX's BPF objects and pins their maps and programs under
  `/sys/fs/bpf` as that loader would. It takes the variants for its
  loader version and kernel, with the owners and modes their definitions
  give and the labels the policy's `genfscon bpf` rules give. The
  Connectivity module's BPF checks pass
  ([#226](https://github.com/gonokie/budwood/issues/226)).
- budwood answers `dnsresolver` (`android.net.IDnsResolver`) for an
  Android root. It takes every network's resolver configuration and
  refuses what only a resolver that resolves could tell, since macOS
  resolves a Mac's names. ConnectivityService starts
  ([#231](https://github.com/gonokie/budwood/issues/231)).
- budwood answers Gatekeeper (`android.service.gatekeeper.IGateKeeperService`)
  for an Android root. No user has a credential, since an app's user is
  the Mac's, so enrolling and verifying one is refused. The biometric
  services start
  ([#234](https://github.com/gonokie/budwood/issues/234)).
- budwood starts init's services when asked, for an Android root: it reads
  each `.rc` file's `service` sections, the APEXes' too, and takes
  `ctl.start`, `ctl.stop`, `ctl.restart` and their `ctl.interface_*`
  forms. A service runs as init would run it, with its user, groups and
  capabilities, its sockets, init's environment and its own, and
  `/dev/null` for its standard files. `init.svc.<name>` says whether it
  runs. servicemanager's lazy services, such as artd, start when waited
  for, so a fresh root's first boot gets through its dexopt
  ([#232](https://github.com/gonokie/budwood/issues/232)).
- budwood answers AudioFlinger (`media.audio_flinger`) and the audio
  policy service (`media.audio_policy`) for an Android root, as an
  audioserver with no audio devices would: settings are accepted, no
  device plays any sound, nothing captures and the microphone is not
  muted, and what needs a device is refused. system_server's audio
  services start, and it reaches `systemReady`
  ([#237](https://github.com/gonokie/budwood/issues/237)).
- The services system_server takes to run since boot start with Zygote,
  when budwood makes its socket (`--socket zygote`) for an Android root:
  servicemanager, hwservicemanager, installd, keystore2 with the vendor's
  software KeyMint, and statsd. Apps' keys are made and kept by the
  image's own keystore2. The rest of what a device boots stays off. Init's
  `rlimit` option and `+passcred` sockets are supported. A root with no
  vendor `build.prop` has the system's patch level for its vendor's.
  system_server finishes starting its services
  ([#245](https://github.com/gonokie/budwood/issues/245)).
- `/proc/self/status`, and each thread's under `/proc/self/task/`: names
  and IDs, credentials and capabilities, signals, and memory, with the
  resident set by kind and its peak. `/proc/self/stat` has its `rss`.
  Android reads its memory use there after a garbage collection. A
  program is named after the path it was run as, even a link's
  ([#247](https://github.com/gonokie/budwood/issues/247)).
- `mlock` and `munlock`, counted against `RLIMIT_MEMLOCK`; `MADV_DONTNEED`
  and `MADV_FREE` refuse locked memory
  ([#245](https://github.com/gonokie/budwood/issues/245)).
- `scripts/android-rootfs.py` adds the vendor partition's software KeyMint
  at `/vendor`, and nothing else of the vendor's. Roots built before need
  building again
  ([#245](https://github.com/gonokie/budwood/issues/245)).
- `PF_KEY` sockets: `socket(AF_KEY, SOCK_RAW, PF_KEY_V2)` makes one for a
  network administrator, and closing it is all it does, since lx's BPF
  maps have no RCU grace period to wait for. Its key management messages
  are refused. Android's `synchronizeKernelRCU` succeeds, so
  NetworkStatsService reads its stats
  ([#240](https://github.com/gonokie/budwood/issues/240)).
- Capabilities: the permitted, effective, inheritable, bounding and
  ambient sets, following the user IDs and `execve` as on Linux, with
  `capget`, `capset` and `prctl`'s capability options; privilege checks
  name their capability
  ([#176](https://github.com/gonokie/budwood/issues/176)).
- `/proc/self/task/<tid>/stat` for each thread, with the thread's own
  ID, name, nice value, mask and pending signals
  ([#178](https://github.com/gonokie/budwood/issues/178)).
- `/proc/self/fd` as a directory listing the open descriptors, taken
  when it is read as Linux does
  ([#180](https://github.com/gonokie/budwood/issues/180)).
- Standard streams show in `/proc/self/fd` as what they are:
  `/dev/null`, a terminal or file by path, or `pipe:[ino]` and
  `socket:[ino]` ([#182](https://github.com/gonokie/budwood/issues/182)).
- `--stdio null` gives the program `/dev/null` as its standard streams,
  as Android's init gives its services, while budwood's own output
  stays on its stderr
  ([#184](https://github.com/gonokie/budwood/issues/184)).
- For an Android root, `/mnt` is a tmpfs holding the storage tree
  `init.rc` makes there, so nothing is written to the image
  ([#186](https://github.com/gonokie/budwood/issues/186)).
- `unshare`, for a mount namespace of one's own as root, and for the
  sharing flags a lone thread shares with no one
  ([#171](https://github.com/gonokie/budwood/issues/171)).
- `mount` and `umount2`: tmpfs and bind mounts, in a mount table each
  namespace keeps, with propagation types and remounts accepted
  ([#173](https://github.com/gonokie/budwood/issues/173)).
- The `statx` system call, which Android's drawing code uses on fonts
  ([#291](https://github.com/gonokie/budwood/issues/291)).
- Reports of programs that crash, as Android makes them: the signal, the
  registers and a backtrace, in the log and in `/data/tombstones`. For them,
  `ptrace` stops another process's threads and reads their registers and
  memory, without breakpoints or steps
  ([#402](https://github.com/gonokie/budwood/issues/402)).
- `/proc/<pid>` and `/proc/<pid>/task` for every process, with `comm`, and
  `maps` for those who may trace it. Android could not tell which threads an
  app has, nor raise the priority of the one in front: `setpriority`,
  `sched_setscheduler` and the like now take other processes' threads.
- `linkat`, and `O_TMPFILE` for files that get their name once written.
- Android's apps see only their own processes in `/proc`, as on a device; those
  in the `readproc` group, such as system_server, see every one
  ([#326](https://github.com/gonokie/budwood/issues/326)).
- Android's own `audioserver` runs, with a speaker of budwood's: with a window,
  the Mac plays what apps play, and Android knows when each sound is heard,
  so video keeps in step. The sound follows the Mac's output when it becomes
  another, as when headphones connect. Without a window, or where the Mac has no output,
  it is dropped at the pace a speaker would take it
  ([#410](https://github.com/gonokie/budwood/issues/410)).
- Futexes that the kernel hands from thread to thread (`FUTEX_LOCK_PI`), which
  `audioserver`'s mutexes are. Waiting for one raises no one's priority
  ([#410](https://github.com/gonokie/budwood/issues/410)).
- Android's `mediaextractor` can make shared memory, which its sandbox stopped
  it for ([#410](https://github.com/gonokie/budwood/issues/410)).

### Changed

- An app's window is a phone, with a thin body and round corners. It comes in
  three sizes, in the View menu and at a button, instead of any, and no longer
  fills the screen: apps are always laid out as on a phone. A button beside that
  saves a screenshot
  ([#523](https://github.com/gonokie/budwood/issues/523)).
- Games start faster, and pause less when they draw something for the first
  time: shaders are compiled as Metal 3.0 where that will do, which takes a
  third of the time that Metal 4.0 does
  ([#479](https://github.com/gonokie/budwood/issues/479)).
- An app's window takes the shape the app wants: one made for a wide screen
  opens wide, without bars. Each opens again with the size and place it had
  ([#454](https://github.com/gonokie/budwood/issues/454)).
- Pictures that are turned are drawn over ten times faster, so Android's
  animation of a turn is smooth from its start
  ([#424](https://github.com/gonokie/budwood/issues/424)).
- The network is on by default with an Android root, whose apps expect one.
  `--no-network` turns it off; other programs still need `--network`
  ([#390](https://github.com/gonokie/budwood/issues/390)).
- While macOS says the Mac is short of memory, budwood ends Android apps that
  are not in use, the least important first, and gives back their memory
  ([#317](https://github.com/gonokie/budwood/issues/317)).
- Each record of Android's log is printed in one write, so programs that log
  wait less ([#40](https://github.com/gonokie/budwood/issues/40)).
- The display is drawn four to five times faster: a picture shown as large as
  it is, as most are, is copied a row at a time
  ([#312](https://github.com/gonokie/budwood/issues/312)).
- In a window, Android draws as many frames a second as the Mac's screen shows,
  up to 120, instead of 60
  ([#312](https://github.com/gonokie/budwood/issues/312)).
- When apps have used up nearly all the memory they may, budwood ends the least
  important, as Android asks, where all of Android ended. Programs' heaps are
  smaller with less memory
  ([#317](https://github.com/gonokie/budwood/issues/317)).
- While a thread waits for the disk in `fsync`, `fdatasync`, `syncfs`, `msync`
  or a `pwritev2` that syncs, the program's other threads go on
  ([#40](https://github.com/gonokie/budwood/issues/40)).
- An app that finished drawing a frame waits for the GPU without holding up its
  other threads ([#40](https://github.com/gonokie/budwood/issues/40)).
- `fsync` hands data to the drive in order but no longer empties the drive's
  cache, which made every program's file calls wait for milliseconds. A power
  cut can lose the last saves. budwood empties it once, as it exits
  ([#40](https://github.com/gonokie/budwood/issues/40)).
- With a window, macOS is told that the user waits for what Android does, so
  apps start in little more than half the time when the Mac is busy
  ([#317](https://github.com/gonokie/budwood/issues/317)).
- `munmap` no longer goes through every file the program has mapped, which took
  most of its time in Android and held up the program's other threads
  ([#40](https://github.com/gonokie/budwood/issues/40)).
- Programs may use half the Mac's memory, up to 16 GiB, instead of 4 GiB.
  budwood still takes it only as they use it, and `/proc/meminfo` says no more
  is available than the Mac has to spare
  ([#317](https://github.com/gonokie/budwood/issues/317)).
- The window draws only the parts of Android's display that changed, on several
  cores when much of it did, and nothing when nothing did
  ([#312](https://github.com/gonokie/budwood/issues/312)).
- With an image root, folders go by the guest's user too: looking inside
  one needs search permission, and making, removing or renaming what is in
  one needs write permission, or the file's owner in a sticky one
  ([#264](https://github.com/gonokie/budwood/issues/264)).
- With an image root, only a file's owner changes its mode, and only root
  gives it away. Extended attributes follow Linux's rules for each
  namespace ([#265](https://github.com/gonokie/budwood/issues/265)).
- An Android root's `/data` folders get the owners and modes that its
  `init.rc` gives them even if they are there already, and each APEX has a
  folder for its data.
- Guest threads are scheduled M:N on a pool of persistent vCPU workers,
  so a program is no longer limited to 64 threads
  ([#37](https://github.com/gonokie/budwood/issues/37)).
- Guest RAM that processes free goes back to macOS in 1 MiB batches, so
  the runtime's footprint drops when a process exits or unmaps memory
  instead of staying at its peak
  ([#106](https://github.com/gonokie/budwood/issues/106)).
- Faster system calls and context switches: 16-bit ASIDs with
  ASID-scoped TLB and I-cache flushes, and register state passed through
  a per-vCPU slot in guest memory instead of host calls.
- `sched_*` and `prlimit64` accept worker thread IDs.
- Stale socket files under `/dev/socket` are removed when starting from
  an Android root.
- `scripts/android-rootfs.py` gives each file in the Android root the
  owner, mode (setuid and setgid included) and SELinux label the image
  gives it, as budwood keeps them. The Connectivity module's checks of
  clatd pass. Roots built before need building again
  ([#228](https://github.com/gonokie/budwood/issues/228)).
- `scripts/android-rootfs.py` adds the image's product partition at
  `/product`: its apps (ModuleMetadata, WebView, the keyboard), its
  overlays and its configuration, with their owners, modes and labels.
  system_server gets past `systemReady`. Roots built before need building
  again ([#239](https://github.com/gonokie/budwood/issues/239)).

### Fixed

- A program can rename a directory of its own that it may not write to, on
  macOS 15 too, which refuses that. Newer versions do not.
- Mac apps that a downloaded budwood makes are not marked as downloads
  themselves. macOS could refuse to open them
  ([#527](https://github.com/gonokie/budwood/issues/527)).
- Flutter apps that draw with Vulkan are seen whole. Parts of Saber's pages, or
  all of them, were blank: they were drawn as triangle fans, which Metal does
  not have. Programs are now told so
  ([#464](https://github.com/gonokie/budwood/issues/464)).
- Video that Android decodes is seen, both in apps that give it a place of its
  own on the screen, as most players do, and in those that draw it with the
  GPU, as Firefox does. It was black
  ([#514](https://github.com/gonokie/budwood/issues/514)).
- Android no longer stops when an app draws after it destroyed the shaders of a
  Vulkan pipeline, as games do once they have made it
  ([#518](https://github.com/gonokie/budwood/issues/518)).
- Android's own decoders and encoders of sound and video run, so apps that leave
  that to Android are heard. They were silent before, as `MediaCodec`,
  `MediaPlayer` and `SoundPool` found no decoder. Programs get the buffers these
  share from `/dev/dma_heap/system`
  ([#510](https://github.com/gonokie/budwood/issues/510)).
- Apps are told that there is OpenGL ES 3.1. Android said it had none, and games
  made with cocos2d-x closed as soon as they had opened
  ([#508](https://github.com/gonokie/budwood/issues/508)).
- A program that opens a named pipe, or reads from one, no longer holds up its
  other threads until somebody opens the other end or writes. What goes through
  a named pipe stays among the programs budwood runs: one of the Mac's no longer
  sees it. .NET's CoreCLR, which osu! is made with, needs this to start
  ([#477](https://github.com/gonokie/budwood/issues/477)).
- A program's other threads go on while one reads much of a file, so that
  games hitch less as they load what comes into sight
  ([#474](https://github.com/gonokie/budwood/issues/474)).
- A program's other threads go on while one makes a graphics pipeline, so that
  games hitch less when something new appears
  ([#472](https://github.com/gonokie/budwood/issues/472)).
- Games no longer take the Mac for one with a single processor: there are
  `/proc/cpuinfo` and how fast each processor gets
  ([#470](https://github.com/gonokie/budwood/issues/470)).
- An app's window that fills the screen without being full screen no longer
  changes between wide and tall over and over
  ([#467](https://github.com/gonokie/budwood/issues/467)).
- Apps that draw in 16-bit colours are no longer black, such as 1010! Klooni
  and many older games
  ([#464](https://github.com/gonokie/budwood/issues/464)).
- Games that ask Android for its USB service start, as many made with SDL do
  ([#462](https://github.com/gonokie/budwood/issues/462)).
- Apps have the `PATH` that Android's init gives, and can ask how large the disk
  is. Fossify File Manager crashed without them
  ([#461](https://github.com/gonokie/budwood/issues/461)).
- Resizing an app's window no longer keeps the memory of its old pictures, about
  15 MB each time ([#438](https://github.com/gonokie/budwood/issues/438)).
- Android froze now and then when another of budwood's windows was used
  ([#433](https://github.com/gonokie/budwood/issues/433)).
- Android no longer waits 4 seconds for a picture of its screen when it turns
  its display off
  ([#415](https://github.com/gonokie/budwood/issues/415)).
- `/proc/<pid>/cmdline` shows a program's arguments as they are in its memory
  now, where programs write names. Android names each app so, and an app that
  asks what its process is called was told Zygote's name: TikTok left out its
  setup, and ended with "never init!"
  ([#391](https://github.com/gonokie/budwood/issues/391)).
- Programs that wait for `/dev/null` to be ready do not wait forever
  ([#384](https://github.com/gonokie/budwood/issues/384)).
- Android has shared storage, at `/storage/emulated/0`, so Files lists what is
  in it ([#335](https://github.com/gonokie/budwood/issues/335)).
- Gallery opens. It waited without end for a camera service, which the device
  now says it has none of ([#336](https://github.com/gonokie/budwood/issues/336)).
- A program that closes its Binder device exits, as Android's `content` command
  does: threads waiting in the device hear of it
  ([#346](https://github.com/gonokie/budwood/issues/346)).
- A one-way Binder call reaches its object even if the caller lets go of it at
  once, as budwood's own answers to Android do: the call now holds the object
  until it is read ([#336](https://github.com/gonokie/budwood/issues/336)).
- What an app draws in a surface of its own, with OpenGL as Gallery does, shows:
  its black backdrop was in front of it
  ([#336](https://github.com/gonokie/budwood/issues/336)).
- A program can ask how much is left to read in a file or pipe, as Java's
  `available()` does. Without it Android found nothing in a photo to hide from
  apps that may not know where it was taken
  ([#336](https://github.com/gonokie/budwood/issues/336)).
- The navigation bar's buttons are dark over light apps, where they were white
  on white ([#330](https://github.com/gonokie/budwood/issues/330)).
- A signal from another process no longer ends Android if the thread that last
  made a call has exited ([#342](https://github.com/gonokie/budwood/issues/342)).
- Settings opens: a started device is marked as set up, which nothing did,
  and its lock screen is off
  ([#334](https://github.com/gonokie/budwood/issues/334)).
- Android compiles its system apps on a first start. Its compiler step crashed
  looking at `/proc/self/fd/N` for an open folder, and then took a 32-bit
  compiler that the device does not have
  ([#345](https://github.com/gonokie/budwood/issues/345)).
- The window never shows a half-drawn row, such as an app without the
  navigation bar in front of it, and leaves alone what only changes behind an
  app ([#327](https://github.com/gonokie/budwood/issues/327)).
- The memory Android's graphics use is no longer in files on the Mac's disk.
  macOS could deadlock when it wrote one back while the GPU used it, and only
  a restart helped ([#313](https://github.com/gonokie/budwood/issues/313)).
- budwood no longer crashes when a program reads `/proc/PID/stat` or `status`
  of a process one of whose threads has just exited
  ([#252](https://github.com/gonokie/budwood/issues/252)).
- A Binder call keeps its place in the receiver's buffer when the receiver
  replies to the call that had the place before. The next one overwrote it,
  so services crashed or misread what they were sent
  ([#270](https://github.com/gonokie/budwood/issues/270)).
- `timerfd_create` gives alarm timers to a program with `CAP_WAKE_ALARM`.
  Without them Android's alarm service took a path that crashes, and the whole
  system with it ([#318](https://github.com/gonokie/budwood/issues/318)).
- Android's programs may use as much heap as on a phone. The limit was 16 MB,
  and system_server sometimes ran out while Android started
  ([#284](https://github.com/gonokie/budwood/issues/284)).
- Android no longer warns of an internal problem with the device: budwood says
  which release its vendor software is for, and what it needs of the system
  ([#321](https://github.com/gonokie/budwood/issues/321)).
- A thread no longer reads what a page held before the kernel wrote to it,
  when another thread had just written to the same page after a fork. Apps
  could misread any system call's results this way
  ([#270](https://github.com/gonokie/budwood/issues/270)).
- A mount hides earlier ones under its mount point, as on Linux. An app's
  own `/data/user` no longer shows the shared `/data/user/0`
  ([#255](https://github.com/gonokie/budwood/issues/255)).
- `recvmsg` and `recvfrom` take `MSG_NOSIGNAL` and `MSG_CTRUNC`, which do
  nothing there, and `recvmsg` gives `MSG_CMSG_CLOEXEC` back in
  `msg_flags`. Android reads Zygote's replies with them
  ([#250](https://github.com/gonokie/budwood/issues/250)).
- Starting budwood on a root no longer removes the sockets in its
  `/dev/socket` while another budwood uses that root
  ([#249](https://github.com/gonokie/budwood/issues/249)).
- budwood starts when an earlier one that was killed left temporary
  directories under the same process ID
  ([#249](https://github.com/gonokie/budwood/issues/249)).
- `madvise` refuses advice Linux doesn't define with `EINVAL`, as
  BoringSSL checks it does, and F2FS's `F2FS_IOC_GET_FEATURES`, which
  SQLite asks for, gives `ENOTTY`, as on any other file system
  ([#245](https://github.com/gonokie/budwood/issues/245)).
- Argument and environment strings are laid out as `execve` lays them
  out, one block in order, so programs that rename themselves in place
  (as Android's Zygote does) size it right
  ([#163](https://github.com/gonokie/budwood/issues/163)).
- The program starts in budwood's own process group and session, as a
  shell's job does on Linux, not as a session leader, so it can take a
  group of its own, as Android's Zygote does
  ([#166](https://github.com/gonokie/budwood/issues/166)).
- A blocking read, write, `poll`, `epoll_wait`, `connect` or `accept` that
  another process made ready just before it went to sleep no longer
  sleeps forever ([#131](https://github.com/gonokie/budwood/issues/131)).
- A child's descriptors are closed by the time its parent reaps it, as on
  Linux, so for example a pipe it held is at end of file
  ([#141](https://github.com/gonokie/budwood/issues/141)).
- A signal from another process reaches a process whose only thread is
  asleep in a call, or running ([#140](https://github.com/gonokie/budwood/issues/140)).
- `--root` given as a symlink to a directory
  ([#58](https://github.com/gonokie/budwood/issues/58)).
- `write` and `writev` from unreadable guest pages fail with an error
  instead of stopping the runtime.
- A program that swaps a directory for a link at the right moment, or leaves one
  in `/data` for the next start, no longer leads budwood out of the root
  ([#38](https://github.com/gonokie/budwood/issues/38)).
- Signal frames: record bounds are checked before FPSIMD state is read.
- A program with two Vulkan instances that destroys one no longer crashes
  budwood ([#368](https://github.com/gonokie/budwood/issues/368)).
- A crashing program's damaged abort message no longer makes budwood allocate
  whatever size it claims
  ([#39](https://github.com/gonokie/budwood/issues/39)).
- `sendfile` raises `SIGPIPE` on `EPIPE`.
- `accept` and `recvmsg` close the descriptors they installed when
  copying the result out fails.
- Empty memory ranges, and `MADV_FREE` limited to anonymous memory.
- `prctl` keeps the `no_new_privs` flag.
- A vCPU finishes booting before it accepts kicks.
- A parent always has `SIGCHLD` once it can collect a child, and the other way
  round, as on Linux
  ([#315](https://github.com/gonokie/budwood/issues/315)).
- Any program could signal any other: an app could end another app, or Android
  itself. `kill` and `pidfd_send_signal` now fail with `EPERM` for another
  user's process, as on Linux
  ([#408](https://github.com/gonokie/budwood/issues/408)).

## [0.1.0-alpha.1] - 2026-12-13

The first alpha, for trying out and contributing rather than real use:
Android's runtime runs unmodified from the command line, but APKs do not
yet.

### Added

- Running AArch64 Linux programs, static or position-independent, in a
  Hypervisor.framework VM per program with no guest kernel.
- Android's dynamic linker (`linker64`) and programs such as `toybox`,
  unmodified, from an Android root (`--root`).
- ART (`dalvikvm64`) running DEX files, including its compacting garbage
  collector (through `userfaultfd`) and its JIT's dual-view code cache
  (through `memfd_create`).
- The system calls behind them: files, threads and futexes, signals
  (handlers, alternate stacks, `SA_RESTART`), sleeps, pipes, eventfds,
  timerfds, `ppoll` and epoll (level- and edge-triggered), Unix domain
  sockets with descriptor passing, shared memory, and storage (`fsync` to
  stable storage, `msync`, `fallocate`, `flock`, vectored and positioned
  I/O, `sendfile`, `copy_file_range`).
- Android's log messages printed to stderr as `logcat` lines.
- `--trace` to print every system call, and `--permissive` to return
  `ENOSYS` for unimplemented ones instead of stopping.

### Known limitations

- No APKs yet: no Binder, graphics, input, networking, or more than one
  process. See the [open issues](https://github.com/gonokie/budwood/issues).
- A program with more than 64 threads stops
  ([#37](https://github.com/gonokie/budwood/issues/37)).

[Unreleased]: https://github.com/gonokie/budwood/compare/v0.1.0-beta.2...HEAD
[0.1.0-beta.2]: https://github.com/gonokie/budwood/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/gonokie/budwood/compare/v0.1.0-alpha.3...v0.1.0-beta.1
[0.1.0-alpha.3]: https://github.com/gonokie/budwood/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/gonokie/budwood/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/gonokie/budwood/releases/tag/v0.1.0-alpha.1
