# docs/android.md's opening recording: vhs docs/demo/demo.tape, from the
# repository root, with BUDWOOD_ANDROID_ROOT set (see setup.sh).

Output docs/demo/demo.gif
Set Height 380
Source docs/demo/common.tape

Hide
Type `cp docs/demo/Hello.dex ~/android-root/data/local/tmp/ && export $(sed -n 's/^ *export \([^ ]*\) \(.*\)/\1=\2/p' ~/android-root/init.environ.rc ~/android-root/data/system/environ/classpath) && clear`
Enter
Wait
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
Type "budwood --root ~/android-root /system/bin/toybox uname -a"
Enter
Wait
Sleep 2s
Type "# ART, Android's Java runtime, running a DEX file"
Enter
Type "time budwood --root ~/android-root /apex/com.android.art/bin/dalvikvm64 -cp /data/local/tmp/Hello.dex Hello 2>/dev/null"
Enter
Wait
Sleep 4s
