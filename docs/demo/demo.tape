# The README's recording. From the repository root, with what setup.sh
# needs in place:
#
#     vhs docs/demo/demo.tape
#
# writes docs/demo/demo.gif.

Output docs/demo/demo.gif

Set Shell bash
Set FontSize 14
Set Width 1240
Set Height 400
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set WaitTimeout 30s
Set WaitPattern /^\$ *$/

Hide
Type "source docs/demo/setup.sh && clear"
Enter
Show

Type "# A Linux program, in a VM of its own, with no Linux kernel"
Enter
Type "budwood ./hello"
Enter
Wait
Sleep 1.5s
Type "budwood --trace ./hello"
Enter
Wait
Sleep 2.5s

Type "# Android 16's own programs, unmodified"
Enter
Type "budwood --root android /system/bin/toybox uname -a"
Enter
Wait
Sleep 2s

Type "# ART, Android's Java runtime, running a DEX file"
Enter
Type "time budwood --root android /apex/com.android.art/bin/dalvikvm64 -cp /data/local/tmp/hello.dex Hello 2>/dev/null"
Enter
Wait
Sleep 4s
