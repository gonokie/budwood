# docs/android.md's linker64 recording: vhs docs/demo/linker64.tape

Output docs/demo/linker64.gif
Set Height 360
Source docs/demo/common.tape

Type "# Android's dynamic linker: which libraries toybox needs, and where they come from"
Enter
Type "budwood --root ~/android-root /system/bin/linker64 --list /system/bin/toybox"
Enter
Wait
Sleep 3s
Type "# The linker can also load and run a program itself"
Enter
Type "budwood --root ~/android-root /system/bin/linker64 /system/bin/toybox echo hello from linker64"
Enter
Wait
Sleep 3s
