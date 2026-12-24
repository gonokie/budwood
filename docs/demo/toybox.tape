# docs/android.md's toybox recording: vhs docs/demo/toybox.tape

Output docs/demo/toybox.gif
Set Height 340
Source docs/demo/common.tape

Type "budwood --root ~/android-root /system/bin/toybox uname -a"
Enter
Wait
Sleep 1.5s
Type "budwood --root ~/android-root /system/bin/toybox ls /apex | head -5"
Enter
Wait
Sleep 2s
Type "budwood --root ~/android-root /system/bin/toybox sha256sum /system/build.prop"
Enter
Wait
Sleep 1.5s
Type "# Android's system properties, which budwood serves"
Enter
Type "budwood --root ~/android-root /system/bin/getprop ro.build.version.release"
Enter
Wait
Sleep 1.5s
Type "budwood --root ~/android-root /system/bin/getprop ro.product.cpu.abi"
Enter
Wait
Sleep 3s
