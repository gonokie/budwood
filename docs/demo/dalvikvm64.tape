# docs/android.md's ART recording: vhs docs/demo/dalvikvm64.tape

Output docs/demo/dalvikvm64.gif
Set Height 230
Source docs/demo/common.tape

Type "cp docs/demo/Hello.dex ~/android-root/data/local/tmp/"
Enter
Wait
Type "# The environment Android's init gives every program"
Enter
Type `export $(sed -n 's/^ *export \([^ ]*\) \(.*\)/\1=\2/p' ~/android-root/init.environ.rc ~/android-root/data/system/environ/classpath)`
Enter
Wait
Sleep 1s
Type "time budwood --root ~/android-root /apex/com.android.art/bin/dalvikvm64 -cp /data/local/tmp/Hello.dex Hello 2>/dev/null"
Enter
Wait
Sleep 4s
