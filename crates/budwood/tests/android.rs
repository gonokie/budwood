//! Unmodified Android userspace, run from an Android root filesystem: the
//! dynamic linker, a toybox command, and the ART runtime running Java code.
//!
//! The root is not part of the repository. Point `BUDWOOD_ANDROID_ROOT` at
//! one (an arm64 system image with its APEXes unpacked under `/apex`, and
//! `/apex/apex-info-list.xml`); without it these tests pass without
//! running, and say so on stderr.

mod support;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;

use support::{Run, run_with};

fn android_root() -> Option<PathBuf> {
    let root = std::env::var_os("BUDWOOD_ANDROID_ROOT").map(PathBuf::from);
    if root.is_none() {
        eprintln!("BUDWOOD_ANDROID_ROOT is not set; skipping");
    }
    root
}

/// The environment init gives every program: `init.environ.rc`'s exports,
/// and the classpaths `derive_classpath` derives from the APEXes (run once,
/// as init runs it at boot).
fn environment(root: &Path) -> &'static [(String, String)] {
    static ENVIRONMENT: OnceLock<Vec<(String, String)>> = OnceLock::new();
    ENVIRONMENT.get_or_init(|| {
        let classpath = "/data/system/environ/classpath";
        // Run as init's service runs it, writing its default output file.
        let r = android(
            root,
            &[],
            "/apex/com.android.sdkext/bin/derive_classpath",
            &[],
        );
        assert_eq!(r.code, 0, "derive_classpath failed: {}", r.stderr);
        let mut variables = exports(&root.join("init.environ.rc"));
        variables.extend(exports(&root.join(classpath.trim_start_matches('/'))));
        variables.push(("PATH".into(), "/system/bin".into()));
        variables
    })
}

/// Held by a test that has zygote's socket: a root has one.
static ZYGOTE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The `export NAME VALUE` lines of an init script or environment file.
fn exports(file: &Path) -> Vec<(String, String)> {
    let text =
        std::fs::read_to_string(file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("export "))
        .filter_map(|rest| rest.split_once(' '))
        .map(|(name, value)| (name.into(), value.trim().into()))
        .collect()
}

/// Runs `program` from the root with `environment`, checking that it needed
/// nothing budwood lacks. It has no network, so that no test uses the
/// internet.
fn android(root: &Path, environment: &[(String, String)], program: &str, args: &[&str]) -> Run {
    android_with(root, &[], environment, program, args)
}

/// [`android`], with `options` for budwood besides.
fn android_with(
    root: &Path,
    options: &[&str],
    environment: &[(String, String)],
    program: &str,
    args: &[&str],
) -> Run {
    android_without(&[], root, options, environment, program, args)
}

/// [`android_with`], for a program that can do without the system calls
/// `spared`.
fn android_without(
    spared: &[&str],
    root: &Path,
    options: &[&str],
    environment: &[(String, String)],
    program: &str,
    args: &[&str],
) -> Run {
    let root = root.to_str().expect("a UTF-8 root path");
    let r = run_with(
        &[&["--root", root, "--permissive", "--no-network"], options].concat(),
        Path::new(program),
        args,
        |command| {
            // Kept open: some programs stop when their input ends, and what
            // the tests themselves were started with may have.
            command
                .stdin(Stdio::piped())
                .env_clear()
                .envs(environment.iter().map(|(k, v)| (k, v)));
        },
    );
    let missing: BTreeSet<&str> = r
        .stderr
        .lines()
        .filter_map(|line| line.strip_prefix("budwood: warning: system call "))
        .filter_map(|rest| rest.split_once(' ').map(|(name, _)| name))
        .filter(|name| !spared.contains(name))
        .collect();
    assert!(
        missing.is_empty(),
        "{program} needed {missing:?}:\n{}",
        r.stderr
    );
    r
}

/// The dex writer's encodings; this needs no Android root.
#[test]
fn dex_encodings() {
    use support::dex::{adler32, uleb128};
    assert_eq!(uleb128(0), [0]);
    assert_eq!(uleb128(0x7f), [0x7f]);
    assert_eq!(uleb128(0x80), [0x80, 0x01]);
    // The examples from the dex format specification and Wikipedia.
    assert_eq!(uleb128(624_485), [0xe5, 0x8e, 0x26]);
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
}

/// The documentation's DEX file is what the dex writer makes. Run with
/// `BUDWOOD_UPDATE_DEMO=1` to rewrite it after changing either.
#[test]
fn demo_dex_is_current() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/demo/Hello.dex");
    let dex = support::dex::hello("Hello from Java, running on budwood");
    if std::env::var_os("BUDWOOD_UPDATE_DEMO").is_some() {
        std::fs::write(&path, &dex).expect("write the demo dex");
    }
    let committed = std::fs::read(&path).expect("read docs/demo/Hello.dex");
    assert!(
        committed == dex,
        "docs/demo/Hello.dex is stale; rerun with BUDWOOD_UPDATE_DEMO=1"
    );
}

/// `log` writes through liblog to logd's socket, which budwood serves.
#[test]
fn log_messages_reach_the_terminal() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        &[],
        "/system/bin/log",
        &["-t", "budwood", "-p", "w", "hello from liblog"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = r
        .stderr
        .lines()
        .find(|line| line.starts_with("W/budwood ("))
        .unwrap_or_else(|| panic!("no log line:\n{}", r.stderr));
    assert!(line.ends_with("): hello from liblog"), "{line}");
}

#[test]
fn toybox_runs_through_the_dynamic_linker() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        environment(&root),
        "/system/bin/toybox",
        &["echo", "hello", "android"],
    )
    .success();
    assert_eq!(r.stdout, "hello android\n");
}

/// Android's C library asks budwood for names, which asks macOS, and its
/// tools connect to what they are told.
#[test]
fn names_are_looked_up_by_the_mac() {
    let Some(root) = android_root() else { return };
    let server = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = server.local_addr().expect("an address").port();
    let greeter = std::thread::spawn(move || {
        let (mut client, _) = server.accept().expect("a client");
        client.write_all(b"hello from the Mac\n").expect("written");
    });
    let allow = ["--network-allow", &format!("127.0.0.1:{port}")];
    // `nc` gives up after a time, if it can.
    let spared = ["setitimer"];
    let nc = |name: &str, port: &str| {
        let args = ["nc", "-4", name, port];
        android_without(&spared, &root, &allow, &[], "/system/bin/toybox", &args)
    };
    let r = nc("localhost", &port.to_string()).success();
    assert_eq!(r.stdout, "hello from the Mac\n");
    greeter.join().expect("greeted");
    // A name that cannot be.
    let r = nc("nobody.invalid", "80");
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("nobody.invalid"), "{}", r.stderr);

    // Two of Android's programs, on a loopback of their own.
    let script = "echo hello from a program | nc -l -p 4000 &
        until nc -4 localhost 4000; do sleep 0.1; done";
    let args = ["-c", script];
    let shell = "/system/bin/sh";
    let r = android_without(&spared, &root, &["--network"], &[], shell, &args).success();
    assert_eq!(r.stdout, "hello from a program\n");
}

/// Android's `ip` and its C library's `getifaddrs` see one network, and
/// nothing of the Mac's.
#[test]
fn network_interfaces_are_made_up() {
    let Some(root) = android_root() else { return };
    let r = android_with(
        &root,
        &["--network"],
        &[],
        "/system/bin/ip",
        &["-4", "addr"],
    )
    .success();
    let addresses: Vec<&str> = r
        .stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("inet "))
        .collect();
    let expected = [
        "127.0.0.1/8 scope host lo",
        "10.0.2.15/24 brd 10.0.2.255 scope global eth0",
    ];
    assert_eq!(addresses, expected, "{}", r.stdout);
    let args = ["link", "show", "eth0"];
    let r = android_with(&root, &["--network"], &[], "/system/bin/ip", &args).success();
    assert!(r.stdout.contains("mtu 1500"), "{}", r.stdout);
    assert!(r.stdout.contains("qlen 1000"), "{}", r.stdout);
}

/// Android has the network unless told otherwise.
#[test]
fn the_network_is_on_by_default() {
    let Some(root) = android_root() else { return };
    let interfaces = |options: &[&str]| {
        let root = root.to_str().expect("a UTF-8 root path");
        let options = [&["--root", root], options].concat();
        let ip = Path::new("/system/bin/ip");
        let r = run_with(&options, ip, &["addr"], |command| {
            command.env_clear();
        });
        r.stdout
    };
    let on = interfaces(&[]);
    assert!(on.contains("eth0"), "{on}");
    let off = interfaces(&["--no-network"]);
    assert!(!off.contains("eth0"), "{off}");
}

#[test]
fn art_reports_a_missing_class() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        environment(&root),
        "/apex/com.android.art/bin/dalvikvm64",
        &["-Xint", "NoSuchClass"],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("java.lang.ClassNotFoundException: NoSuchClass"),
        "{}",
        r.stderr
    );
    // ART finds what budwood provides for apexd.
    assert!(
        !r.stderr.contains("Failed to read /apex/apex-info-list.xml"),
        "{}",
        r.stderr
    );
}

#[test]
fn art_runs_java() {
    let Some(root) = android_root() else { return };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    std::fs::write(dir.join("hello.dex"), support::dex::hello("hello from dex"))
        .expect("write hello.dex");
    let classpath = "/data/local/tmp/budwood-tests/hello.dex";
    // Interpreted, then with the JIT as ART runs by default.
    for mode in [&["-Xint"][..], &[]] {
        let args: Vec<&str> = mode
            .iter()
            .copied()
            .chain(["-cp", classpath, "Hello"])
            .collect();
        let r = android(
            &root,
            environment(&root),
            "/apex/com.android.art/bin/dalvikvm64",
            &args,
        )
        .success();
        assert_eq!(r.stdout, "hello from dex\n", "{mode:?}");
    }
}

#[test]
fn art_collects_with_concurrent_copying() {
    let Some(root) = android_root() else { return };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    let dex = support::dex::collector_workout("copied", 10);
    std::fs::write(dir.join("copying.dex"), dex).expect("write copying.dex");
    // The boot image is built for the compacting collector, so ART runs
    // without it here.
    let r = android(
        &root,
        environment(&root),
        "/apex/com.android.art/bin/dalvikvm64",
        &[
            "-verbose:gc",
            "-Xgc:CC",
            "-cp",
            "/data/local/tmp/budwood-tests/copying.dex",
            "Hello",
        ],
    )
    .success();
    assert_eq!(r.stdout, "copied\n");
    assert!(
        r.stderr.contains("Using CollectorTypeCC GC."),
        "{}",
        r.stderr
    );
    let collections = r.stderr.matches("concurrent copying GC freed").count();
    assert!(collections >= 10, "{}", r.stderr);
}

#[test]
fn art_compacts_its_heap_with_userfaultfd() {
    let Some(root) = android_root() else { return };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    let dex = support::dex::collector_workout("collected", 20);
    std::fs::write(dir.join("workout.dex"), dex).expect("write workout.dex");
    let r = android(
        &root,
        environment(&root),
        "/apex/com.android.art/bin/dalvikvm64",
        &[
            "-verbose:gc",
            "-cp",
            "/data/local/tmp/budwood-tests/workout.dex",
            "Hello",
        ],
    )
    .success();
    assert_eq!(r.stdout, "collected\n");
    // The boot image fits the collector, so ART maps it.
    assert!(
        r.stderr.contains("Using CollectorTypeCMC GC."),
        "{}",
        r.stderr
    );
    assert!(
        !r.stderr.contains("read barrier state mismatch"),
        "{}",
        r.stderr
    );
}

#[test]
fn mnt_is_a_tmpfs_filled_as_init_fills_it() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/toybox stat -c '%A %n' /mnt/user/0/emulated/0 /mnt/pass_through/0 && \
             /system/bin/toybox readlink /mnt/sdcard && \
             echo app > /mnt/user/0/self/file && \
             /system/bin/toybox cat /mnt/installer/0/self/file /mnt/androidwritable/0/self/file",
        ],
    )
    .success();
    assert_eq!(
        r.stdout,
        "drwxrwx--- /mnt/user/0/emulated/0\ndrwx--x--- /mnt/pass_through/0\n/storage/self/primary\n\
         app\napp\n"
    );
    assert!(
        !root.join("mnt/user").exists(),
        "nothing is written to the image"
    );
}

#[test]
fn the_bpffs_holds_what_the_bpf_loaders_would_have_pinned() {
    let Some(root) = android_root() else { return };
    // What the Connectivity module checks before system_server goes on.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "cd /sys/fs/bpf && /system/bin/toybox stat -c '%A %u %g %C %n' . net_shared \
             net_shared/map_clatd_clat_egress4_map \
             net_shared/prog_clatd_schedcls_ingress6_clat_ether \
             netd_shared/map_netd_uid_owner_map \
             map_gpuMem_gpu_mem_total_map memevents/map_bpfMemEvents_ams_rb && \
             ! test -e map_timeInState_uid_time_in_state_map",
        ],
    )
    .success();
    assert_eq!(
        r.stdout,
        "drwxrwxrwt 0 0 u:object_r:fs_bpf:s0 .\n\
         drwxrwxrwt 0 0 u:object_r:fs_bpf_net_shared:s0 net_shared\n\
         -rw-rw---- 0 1000 u:object_r:fs_bpf_net_shared:s0 net_shared/map_clatd_clat_egress4_map\n\
         -r--r----- 0 1000 u:object_r:fs_bpf_net_shared:s0 \
         net_shared/prog_clatd_schedcls_ingress6_clat_ether\n\
         -r--rw---- 0 3007 u:object_r:fs_bpf_netd_readonly:s0 netd_shared/map_netd_uid_owner_map\n\
         -rw-r----- 0 1003 u:object_r:fs_bpf:s0 map_gpuMem_gpu_mem_total_map\n\
         -rw-rw---- 0 1000 u:object_r:fs_bpf_memevents:s0 memevents/map_bpfMemEvents_ams_rb\n"
    );
    assert!(
        !root.join("sys/fs").exists(),
        "nothing is written to the image"
    );
}

#[test]
fn shell_forks_pipes_and_runs_android_programs() {
    let Some(root) = android_root() else { return };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    // Its own file: `art_runs_java` writes hello.dex at the same time.
    std::fs::write(
        dir.join("forked.dex"),
        support::dex::hello("hello from forked art"),
    )
    .expect("write forked.dex");
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/toybox echo piped | /system/bin/toybox cat && \
             /apex/com.android.art/bin/dalvikvm64 -Xint -cp /data/local/tmp/budwood-tests/forked.dex Hello",
        ],
    )
    .success();
    assert_eq!(r.stdout, "piped\nhello from forked art\n");
}

#[test]
fn properties_set_in_one_process_are_seen_in_another() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "setprop sys.budwood.test hello && getprop sys.budwood.test && \
             setprop sys.budwood.test again && getprop sys.budwood.test && \
             setprop ro.budwood.once 1 && ! setprop ro.budwood.once 2 && \
             getprop ro.budwood.once && getprop ro.property_service.version",
        ],
    )
    .success();
    assert_eq!(r.stdout, "hello\nagain\n1\n2\n");
}

#[test]
fn programs_read_their_own_status() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        environment(&root),
        "/system/bin/cat",
        &["/proc/self/status"],
    )
    .success();
    let value = |label: &str| {
        let found = r.stdout.lines().find_map(|l| l.strip_prefix(label));
        found.unwrap_or_else(|| panic!("no {label}: {}", r.stdout))
    };
    assert_eq!(value("Name:\t"), "cat");
    let kb = |label| -> u64 {
        value(label)
            .trim_matches(['\t', ' ', 'k', 'B'])
            .parse()
            .unwrap()
    };
    let resident = kb("VmRSS:");
    assert!(kb("RssAnon:") > 0 && kb("RssFile:") > 0, "{}", r.stdout);
    assert!(kb("VmHWM:") >= resident && kb("VmSize:") > resident);
}

#[test]
fn an_app_sees_only_its_own_processes() {
    let Some(root) = android_root() else { return };
    // Android's init mounts `/proc` so.
    let looks = "for f in stat status cmdline cgroup; do \
                 cat /proc/$0/$f >/dev/null 2>&1 && echo $f; done; \
                 test -d /proc/$0 && echo directory; test -r /proc/$$/stat && echo own";
    let script = format!(
        "for user in 10001 1000,1000,3009 0; do echo \"as $user\"; \
         su $user sh -c '{looks}' $$; done"
    );
    let r = android(&root, &[], "/system/bin/sh", &["-c", &script]).success();
    let everything = "stat\nstatus\ncmdline\ncgroup\ndirectory\nown\n";
    assert_eq!(
        r.stdout,
        format!("as 10001\nown\nas 1000,1000,3009\n{everything}as 0\n{everything}")
    );
}

#[test]
fn an_app_cannot_signal_other_users_processes() {
    let Some(root) = android_root() else { return };
    let script = "sleep 30 & P=$!
         for user in 10001 0; do
           /system/xbin/su $user sh -c 'kill -9 $0 2>/dev/null; echo $?' $P
         done
         wait $P; echo $?
         /system/xbin/su 10001 sh -c 'sleep 30 & kill -9 $!; echo $?; wait $!; echo $?'";
    let r = android(&root, &[], "/system/bin/sh", &["-c", script]).success();
    assert_eq!(r.stdout, "1\n0\n137\n0\n137\n");
}

#[test]
fn programs_start_with_the_limits_init_sets() {
    let Some(root) = android_root() else { return };
    // init.rc's `setrlimit nice 40 40`: any priority, for anyone.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &["-c", "ulimit -e"],
    )
    .success();
    assert_eq!(r.stdout.trim(), "40");
}

#[test]
fn the_kernels_configuration_is_there_to_read() {
    let Some(root) = android_root() else { return };
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "zcat /proc/config.gz | grep -E 'VMAP_STACK|BINDER_IPC'",
        ],
    )
    .success();
    assert_eq!(
        r.stdout,
        "CONFIG_ANDROID_BINDER_IPC=y\n# CONFIG_VMAP_STACK is not set\n"
    );
}

#[test]
fn cgroups_hold_the_processes_put_in_them() {
    let Some(root) = android_root() else { return };
    // As libprocessgroup makes an app's group and later finds what is in it.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "cd /sys/fs/cgroup; stat -c '%a %u %g %n' . apps system; grep cgroup2 /proc/mounts; \
             mkdir -p apps/uid_10001/pid_7; cd apps/uid_10001/pid_7; ls; \
             sleep 100 & app=$!; echo $app > cgroup.procs; \
             [ $(cat cgroup.procs) = $app ] && cat /proc/$app/cgroup ../cgroup.events; \
             rmdir . ../pid_7 2>/dev/null || echo busy; \
             kill $(cat cgroup.procs); wait; cat cgroup.events; \
             cd ..; rmdir pid_7 && ls -d pid_7 2>/dev/null; cd ..; rmdir uid_10001 && echo gone",
        ],
    )
    .success();
    assert_eq!(
        r.stdout,
        "775 1000 1000 .\n775 1000 1000 apps\n775 1000 1000 system\n\
         cgroup2 /sys/fs/cgroup cgroup2 rw 0 0\n\
         cgroup.controllers\ncgroup.events\ncgroup.procs\ncgroup.subtree_control\n\
         0::/apps/uid_10001/pid_7\npopulated 1\nbusy\npopulated 0\ngone\n"
    );
}

#[test]
fn an_app_gets_its_own_data_back_from_the_mirror() {
    let Some(root) = android_root() else { return };
    // As Zygote does for an app: it hides everyone's data under an empty
    // tmpfs, and binds the app's own back from /data_mirror.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "same() { [ $(stat -c %i $1) = $(stat -c %i $2) ] && echo same; }; \
             same /data/data /data_mirror/data_ce/null/0; \
             same /data/user_de/0 /data_mirror/data_de/null/0; \
             same /data/misc/profiles/ref /data_mirror/ref_profiles; \
             stat -c '%a %u %g' /data_mirror; \
             mount -t tmpfs tmpfs /data/user_de && ls /data/user_de && mkdir /data/user_de/0 && \
             mount -o bind /data_mirror/data_de/null/0 /data/user_de/0 && \
             same /data/user_de/0 /data_mirror/data_de/null/0",
        ],
    )
    .success();
    assert_eq!(r.stdout, "same\nsame\nsame\n700 0 1000\nsame\n");
    assert!(
        std::fs::read_dir(root.join("data_mirror")).is_ok_and(|mut d| d.next().is_none()),
        "nothing is written to the image"
    );
}

#[test]
fn installd_runs_in_the_data_budwood_lays_out() {
    let Some(root) = android_root() else { return };
    // installd makes /data/misc/user/0 as it starts, and registers once it
    // has: it exits if what init and vold make at boot is not there.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/servicemanager & manager=$!; /system/bin/installd & installd=$!; \
             for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
               service check installd | grep -q ': found' && break; sleep 0.5; done; \
             service check installd; \
             stat -c '%a %u %g %n' /data/user /data/user/0 /data/user_de/0 /data/misc_ce/0 \
               /data/misc/user/0; \
             status=$?; kill $installd $manager; wait; exit $status",
        ],
    )
    .success();
    assert_eq!(
        r.stdout,
        "Service installd: found\n\
         511 1000 1000 /data/user\n\
         771 1000 1000 /data/user/0\n\
         771 1000 1000 /data/user_de/0\n\
         1771 1000 9998 /data/misc_ce/0\n\
         750 1000 9997 /data/misc/user/0\n"
    );
}

#[test]
fn servicemanager_serves_the_service_tool() {
    let Some(root) = android_root() else { return };
    // The tool waits for servicemanager to say it is ready, through a
    // property, before it calls it.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/servicemanager & \
             service list && service check manager && getprop servicemanager.ready; \
             status=$?; kill $!; wait; exit $status",
        ],
    )
    .success();
    // budwood's own services register as soon as servicemanager runs.
    assert_eq!(
        r.stdout,
        "Found 21 services:\n\
         0\tSurfaceFlinger: [android.ui.ISurfaceComposer]\n\
         1\tSurfaceFlingerAIDL: [android.gui.ISurfaceComposer]\n\
         2\tandroid.hardware.camera.provider.ICameraProvider/internal/0: \
         [android.hardware.camera.provider.ICameraProvider]\n\
         3\tandroid.hardware.gnss.IGnss/default: [android.hardware.gnss.IGnss]\n\
         4\tandroid.hardware.graphics.allocator.IAllocator/default: \
         [android.hardware.graphics.allocator.IAllocator]\n\
         5\tandroid.hardware.health.IHealth/default: [android.hardware.health.IHealth]\n\
         6\tandroid.hardware.media.c2.IComponentStore/default: \
         [android.hardware.media.c2.IComponentStore]\n\
         7\tandroid.hardware.power.IPower/default: [android.hardware.power.IPower]\n\
         8\tandroid.hardware.sensors.ISensors/default: \
         [android.hardware.sensors.ISensors]\n\
         9\tandroid.service.gatekeeper.IGateKeeperService: \
         [android.service.gatekeeper.IGateKeeperService]\n\
        10\tandroid.system.suspend.ISystemSuspend/default: [android.system.suspend.ISystemSuspend]\n\
         11\tapexservice: [android.apex.IApexService]\n\
         12\tdnsresolver: [android.net.IDnsResolver]\n\
         13\tmanager: [android.os.IServiceManager]\n\
         14\tmedia.audio_flinger: [android.media.IAudioFlingerService]\n\
         15\tmedia.audio_policy: [android.media.IAudioPolicyService]\n\
         16\tnetd: [android.net.INetd]\n\
         17\tstoraged: [android.os.IStoraged]\n\
         18\tsuspend_control: [android.system.suspend.ISuspendControlService]\n\
         19\tsuspend_control_internal: \
         [android.system.suspend.internal.ISuspendControlServiceInternal]\n\
         20\tvold: [android.os.IVold]\n\
         Service manager: found\ntrue\n"
    );
}

#[test]
fn control_messages_start_inits_services_when_asked() {
    let Some(root) = android_root() else { return };
    // servicemanager asks for a lazy service as init's: artd serves
    // `aidl/artd`, and registers once started.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/servicemanager & \
             until [ \"$(getprop servicemanager.ready)\" = true ]; do sleep 0.1; done; \
             getprop init.svc.artd; \
             setprop ctl.interface_start aidl/artd && \
             until service check artd | grep -q ': found'; do sleep 0.1; done; \
             getprop init.svc.artd; \
             setprop ctl.start no_such_service; echo $?; \
             kill $!; wait",
        ],
    )
    .success();
    assert_eq!(r.stdout, "\nrunning\n1\n");
}

#[test]
fn lmkds_own_client_gets_budwoods_answers() {
    let Some(root) = android_root() else { return };
    // Run with an option, lmkd asks the one running to do something.
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/lmkd --reinit; echo $?; /system/bin/lmkd --boot_completed; echo $?",
        ],
    )
    .success();
    assert_eq!(r.stdout, "0\n0\n");
    assert!(
        r.stderr.contains("lmkd updated properties successfully"),
        "{}",
        r.stderr
    );
}

/// The Vulkan library to test with: `BUDWOOD_VULKAN`, or Homebrew's
/// MoltenVK.
fn vulkan_library() -> Option<PathBuf> {
    let found = std::env::var_os("BUDWOOD_VULKAN").map(PathBuf::from);
    let library = found.unwrap_or_else(|| "/opt/homebrew/lib/libMoltenVK.dylib".into());
    library.is_file().then_some(library)
}

#[test]
fn opengl_es_draws_on_the_macs_gpu() {
    let Some(root) = android_root() else { return };
    let Some(library) = vulkan_library() else {
        eprintln!("no MoltenVK; set BUDWOOD_VULKAN to its library; skipping");
        return;
    };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    let libraries = [
        "system/lib64/libEGL.so",
        "system/lib64/libGLESv2.so",
        "system/lib64/libmediandk.so",
        "system/lib64/libnativewindow.so",
        "apex/com.android.runtime/lib64/bionic/libc.so",
    ];
    support::android_guest(&root, "gles", &libraries, &dir.join("gles"));
    let _held = ZYGOTE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Zygote's socket has hwservicemanager start, which libEGL waits for.
    let r = android_with(
        &root,
        &[
            "--socket",
            "zygote",
            "--vulkan",
            library.to_str().expect("a UTF-8 path"),
        ],
        environment(&root),
        "/data/local/tmp/budwood-tests/gles",
        &[],
    )
    .success();
    assert_eq!(
        r.stdout, "EGL 1.5\nOpenGL_ES\n6 frames\na texture\na picture\n",
        "{}",
        r.stderr
    );
    // ANGLE names the GPU it found.
    assert!(r.stderr.contains("Renderer (Vulkan 1."), "{}", r.stderr);
}

#[test]
fn vulkans_descriptors_go_to_command_buffers() {
    let Some(root) = android_root() else { return };
    let Some(library) = vulkan_library() else {
        eprintln!("no MoltenVK; set BUDWOOD_VULKAN to its library; skipping");
        return;
    };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    let libraries = [
        "system/lib64/libvulkan.so",
        "apex/com.android.runtime/lib64/bionic/libc.so",
    ];
    support::android_guest(&root, "push", &libraries, &dir.join("push"));
    let _held = ZYGOTE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let r = android_with(
        &root,
        &[
            "--socket",
            "zygote",
            "--vulkan",
            library.to_str().expect("a UTF-8 path"),
        ],
        environment(&root),
        "/data/local/tmp/budwood-tests/push",
        &[],
    )
    .success();
    assert_eq!(r.stdout, "41 42 43\n", "{}", r.stderr);
}

#[test]
fn sounds_and_videos_are_decoded() {
    let Some(root) = android_root() else { return };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    let libraries = [
        "system/lib64/libmediandk.so",
        "system/lib64/libbinder_ndk.so",
        "apex/com.android.runtime/lib64/bionic/libc.so",
    ];
    support::android_guest(&root, "decode", &libraries, &dir.join("decode"));
    let _held = ZYGOTE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let video = include_bytes!("guest/android/red.mp4");
    std::fs::write(dir.join("red.mp4"), video).expect("put the video in the root");
    for (file, wanted) in [
        (
            "/product/media/audio/ui/KeypressStandard.ogg",
            "audio/vorbis\na sound\n",
        ),
        // Red, but for what the encoder lost of it.
        (
            "/data/local/tmp/budwood-tests/red.mp4",
            "video/avc\n62 102 239\n",
        ),
    ] {
        // Zygote's socket has the media services start.
        let r = android_with(
            &root,
            &["--socket", "zygote"],
            environment(&root),
            "/data/local/tmp/budwood-tests/decode",
            &[file],
        )
        .success();
        assert_eq!(r.stdout, wanted, "{}", r.stderr);
    }
}

#[test]
fn programs_share_graphics_buffers() {
    let Some(root) = android_root() else { return };
    let dir = root.join("data/local/tmp/budwood-tests");
    std::fs::create_dir_all(&dir).expect("create the test directory in the root");
    let libraries = [
        "system/lib64/libnativewindow.so",
        "apex/com.android.runtime/lib64/bionic/libc.so",
    ];
    support::android_guest(&root, "buffers", &libraries, &dir.join("buffers"));
    let _held = ZYGOTE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Zygote's socket has servicemanager start, whatever then runs.
    let r = android_with(
        &root,
        &["--socket", "zygote"],
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "until [ \"$(getprop servicemanager.ready)\" = true ]; do sleep 0.1; done; \
             /data/local/tmp/budwood-tests/buffers; echo $?",
        ],
    )
    .success();
    assert_eq!(r.stdout, "0\n", "{}", r.stderr);
}

#[test]
fn keystore2_starts_with_zygote_and_makes_keys() {
    let Some(root) = android_root() else { return };
    if !root.join("vendor/bin/hw").is_dir() {
        eprintln!("the root has no KeyMint; build it again with --prepare; skipping");
        return;
    }
    let _held = ZYGOTE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Zygote's socket has the boot services start, whatever then runs.
    let r = android_with(
        &root,
        &["--socket", "zygote"],
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "until [ \"$(getprop servicemanager.ready)\" = true ]; do sleep 0.1; done; \
             keystore=android.system.keystore2.IKeystoreService/default; \
             until service check $keystore | grep -q ': found'; do sleep 0.1; done; \
             getprop init.svc.keystore2; \
             getprop init.svc.vendor.keymint-default; \
             keystore_cli_v2 generate --name=budwood_test --seclevel=tee && \
             keystore_cli_v2 exists --name=budwood_test; \
             keystore_cli_v2 delete --name=budwood_test",
        ],
    )
    .success();
    for expected in [
        "running\nrunning\nGenerateKey: success\n",
        "DoesKeyExists: yes\n",
        "Successfully deleted key.\n",
    ] {
        assert!(r.stdout.contains(expected), "{expected}: {}", r.stdout);
    }
}

#[test]
fn apexservice_reports_the_apexes_budwood_activated() {
    let Some(root) = android_root() else { return };
    // getActivePackages (7), then submitStagedSession (1).
    let r = android(
        &root,
        environment(&root),
        "/system/bin/sh",
        &[
            "-c",
            "/system/bin/servicemanager & \
             service call apexservice 7 && service call apexservice 1; \
             status=$?; kill $!; wait; exit $status",
        ],
    )
    .success();
    // `service call` dumps the reply's words in hex, after `Result: Parcel(`.
    let words: Vec<Vec<u32>> = r
        .stdout
        .split("Result: Parcel(")
        .skip(1)
        .map(|reply| {
            reply
                .lines()
                .filter_map(|line| line.trim().split_once(": "))
                .flat_map(|(_, rest)| rest.split_whitespace().take_while(|w| w.len() == 8))
                .map(|word| u32::from_str_radix(word, 16).unwrap())
                .collect()
        })
        .collect();
    assert_eq!(words.len(), 2, "{}", r.stdout);
    let apexes = budwood::android::installed_apexes(&root).len();
    assert!(apexes > 0);
    assert_eq!(
        words[0][..3],
        [0, u32::try_from(apexes).unwrap(), 1],
        "no exception, the count, present"
    );
    assert_eq!(
        words[1][0],
        (-7i32).cast_unsigned(),
        "EX_UNSUPPORTED_OPERATION"
    );
}
