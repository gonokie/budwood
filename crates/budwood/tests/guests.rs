//! End-to-end tests: real AArch64 Linux programs running under `budwood`.

mod support;

use std::net::{TcpListener, UdpSocket};
use std::os::unix::process::CommandExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use support::{Link, budwood, guest, run, run_with};

/// Exit status for runtime failures.
const RUNTIME_ERROR: i32 = 125;

#[test]
fn hello_prints_and_exits_zero() {
    for link in [Link::Static, Link::Pie] {
        let r = run(&[], &guest("hello", link), &[]).success();
        assert_eq!(r.stdout, "hello from the guest\n", "{link:?}");
        assert_eq!(r.stderr, "", "{link:?}");
    }
}

#[test]
fn exit_status_passes_through() {
    let exe = guest("exit_code", Link::Static);
    for (arg, expected) in [
        ("0", 0),
        ("1", 1),
        ("42", 42),
        ("255", 255),
        ("256", 0),
        ("300", 44),
    ] {
        assert_eq!(run(&[], &exe, &[arg]).code, expected, "exit({arg})");
    }
}

#[test]
fn startup_state_matches_linux() {
    for link in [Link::Static, Link::Pie] {
        let exe = guest("startup", link);
        let r = run_with(&[], &exe, &["first", "", "with space", "ünïcode"], |c| {
            c.env("BUDWOOD_TEST_A", "1").env("BUDWOOD_TEST_B", "x=y");
        })
        .success();
        let expected_argv = format!(
            "argv[0]={}\nargv[1]=first\nargv[2]=\nargv[3]=with space\nargv[4]=ünïcode\n",
            exe.display()
        );
        assert!(
            r.stdout.starts_with(&expected_argv),
            "{link:?}: {}",
            r.stdout
        );
        assert!(r.stdout.contains("env BUDWOOD_TEST_A=1\n"), "{}", r.stdout);
        assert!(
            r.stdout.contains("env BUDWOOD_TEST_B=x=y\n"),
            "{}",
            r.stdout
        );
        assert!(r.stdout.ends_with("startup ok\n"), "{}", r.stdout);
    }
}

#[test]
fn programs_can_use_all_the_cpu_is_said_to_do() {
    let r = run(&[], &guest("features", Link::Static), &[]).success();
    let names: Vec<_> = r.stdout.lines().collect();
    // What the first of Apple's CPUs had, which all others do.
    for name in ["fp", "asimd", "aes", "sha2", "crc32", "atomics", "asimddp"] {
        assert!(names.contains(&name), "{name}: {}", r.stdout);
    }
    assert_eq!(names.last(), Some(&"features ok"), "{}", r.stdout);
}

#[test]
fn low_4gib_is_usable() {
    let r = run(&[], &guest("low4g", Link::Static), &[]).success();
    assert_eq!(r.stdout, "low4g ok\n");
}

#[test]
fn registers_survive_syscalls_and_faults() {
    let r = run(&[], &guest("preserve", Link::Static), &[]).success();
    assert_eq!(r.stdout, "preserve ok\n");
}

#[test]
fn memory_management() {
    // 512 MiB of RAM backs a 256 MiB sparse mapping only because pages are
    // allocated on first touch.
    let r = run(&["--memory", "512"], &guest("memory", Link::Static), &[]).success();
    assert_eq!(r.stdout, "memory ok\n");
}

/// A server on the Mac that sends back what it gets, over TCP and UDP on
/// one port, until the test ends. Returns its port, and how many
/// connections it has had.
fn echo_server() -> (u16, Arc<AtomicUsize>) {
    let (tcp, udp) = (0..100)
        .find_map(|_| {
            let tcp = TcpListener::bind("127.0.0.1:0").expect("a port");
            let udp = UdpSocket::bind(tcp.local_addr().expect("its address")).ok()?;
            Some((tcp, udp))
        })
        .expect("a port free for both");
    let port = tcp.local_addr().expect("its address").port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut stream = stream.expect("a connection");
                let mut reader = stream.try_clone().expect("another handle");
                let _ = std::io::copy(&mut reader, &mut stream);
            });
        }
    });
    std::thread::spawn(move || {
        let mut buffer = [0; 64];
        while let Ok((n, from)) = udp.recv_from(&mut buffer) {
            let _ = udp.send_to(&buffer[..n], from);
        }
    });
    (port, connections)
}

#[test]
fn programs_talk_to_a_server_through_the_macs_sockets() {
    let exe = guest("network", Link::Static);
    let (port, connections) = echo_server();
    let allowed = format!("127.0.0.1:{port}");
    let port = port.to_string();
    let allow = ["--network-allow", &allowed];
    let r = run(&allow, &exe, &["echo", &port]).success();
    assert_eq!(r.stdout, "echo ok\n");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    // The Mac itself is out of reach unless let through, and without
    // `--network` there is nothing.
    let r = run(&["--network"], &exe, &["refused", &port]).success();
    assert_eq!(r.stdout, "refused ok\n");
    let r = run(&["--permissive"], &exe, &["none", &port]).success();
    assert_eq!(r.stdout, "none ok\n");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[test]
fn programs_meet_on_a_loopback_of_their_own() {
    let exe = guest("network", Link::Static);
    let r = run(&["--network"], &exe, &["between", "0"]).success();
    assert_eq!(r.stdout, "between ok\n");
    let r = run(&["--network"], &exe, &["pour", "4"]).success();
    assert_eq!(r.stdout, "pour ok\n");
}

/// Lets this process open as many files as one started in a Terminal.
fn few_files() -> std::io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid place for the limits.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    limit.rlim_cur = 256;
    // SAFETY: `limit` holds valid limits.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Raises the test runner's soft `RLIMIT_NOFILE` up to `wanted` so
/// `echo_server` can hold 300 concurrent connections even under macOS's
/// default shell limit of 256.
fn raise_files(wanted: libc::rlim_t) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid place for the limits.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return;
    }
    let target = wanted.min(limit.rlim_max);
    if limit.rlim_cur >= target {
        return;
    }
    limit.rlim_cur = target;
    // SAFETY: `limit` holds valid limits.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
}

#[test]
fn one_thread_waits_for_many_sockets() {
    raise_files(4096);
    let exe = guest("network", Link::Static);
    let (port, connections) = echo_server();
    let allowed = format!("127.0.0.1:{port}");
    let options = ["--network-allow", &allowed];
    let r = run_with(&options, &exe, &["many", &port.to_string()], |command| {
        // SAFETY: it only makes system calls, which a new process may.
        unsafe { command.pre_exec(few_files) };
    })
    .success();
    assert_eq!(r.stdout, "many ok\n");
    assert_eq!(connections.load(Ordering::SeqCst), 300);
}

#[test]
fn faults_become_signals() {
    let exe = guest("faults", Link::Static);
    let cases = [
        ("null-read", "SIGSEGV", "Read access to 0x0"),
        ("null-write", "SIGSEGV", "Write access to 0x8"),
        ("rodata-write", "SIGSEGV", "AccErr"),
        ("unmapped", "SIGSEGV", "MapErr"),
        ("prot-none", "SIGSEGV", "AccErr"),
        ("exec-data", "SIGSEGV", "Exec access"),
        ("kernel-read", "SIGSEGV", "Read access to 0xfffff8000"),
        ("high-address", "SIGSEGV", "MapErr"),
        ("stack-overflow", "SIGSEGV", "MapErr"),
        ("udf", "SIGILL", "undefined instruction"),
        ("brk", "SIGTRAP", "breakpoint"),
        ("privileged", "SIGILL", "undefined instruction"),
        ("sp-misaligned", "SIGBUS", "misaligned stack pointer"),
    ];
    for (what, signal, detail) in cases {
        let r = run(&[], &exe, &[what]);
        let number = match signal {
            "SIGILL" => 4,
            "SIGTRAP" => 5,
            "SIGBUS" => 7,
            "SIGSEGV" => 11,
            _ => unreachable!(),
        };
        assert_eq!(r.code, 128 + number, "{what}: {}", r.stderr);
        assert!(
            r.stderr.contains(&format!("killed by {signal}")),
            "{what}: {}",
            r.stderr
        );
        assert!(r.stderr.contains(detail), "{what}: {}", r.stderr);
    }
}

#[test]
fn threads_share_memory_and_join() {
    let exe = guest("threads", Link::Static);
    let r = run(&[], &exe, &["counting"]).success();
    assert_eq!(r.stdout, "counted 160000\n");
    let r = run(&[], &exe, &["ping-pong"]).success();
    assert_eq!(r.stdout, "ping-pong done\n");
}

#[test]
fn proc_self_task_lists_the_live_threads() {
    let r = run(&[], &guest("threads", Link::Static), &["listed"]).success();
    assert_eq!(r.stdout, "listed\n");
}

#[test]
fn a_thread_takes_blocked_signals_with_sigtimedwait() {
    let r = run(&[], &guest("threads", Link::Static), &["signal-catcher"]).success();
    assert_eq!(r.stdout, "caught 100\n");
}

#[test]
fn condition_broadcasts_requeue_waiters_onto_the_mutex() {
    let r = run(&[], &guest("threads", Link::Static), &["requeue"]).success();
    assert_eq!(r.stdout, "requeue done\n");
}

#[test]
fn a_mutex_the_kernel_hands_on_has_one_owner_at_a_time() {
    let r = run(&[], &guest("threads", Link::Static), &["owned-mutex"]).success();
    assert_eq!(r.stdout, "owned in turn\n");
}

#[test]
fn signals_reach_spinning_and_sleeping_threads() {
    let r = run(&[], &guest("threads", Link::Static), &["signal-threads"]).success();
    assert_eq!(r.stdout, "threads signalled\n");
}

#[test]
fn sleeps_keep_time_and_end_early_for_handlers() {
    let r = run(&[], &guest("threads", Link::Static), &["sleeps"]).success();
    assert_eq!(r.stdout, "slept\n");
}

#[test]
fn the_cpu_time_of_a_thread_is_its_own() {
    let r = run(&[], &guest("threads", Link::Static), &["cpu-times"]).success();
    assert_eq!(r.stdout, "counted apart\n");
}

#[test]
fn a_thread_that_yields_lets_others_run() {
    let r = run(&[], &guest("threads", Link::Static), &["yielding"]).success();
    let soon = r.stdout.strip_suffix("% too soon\n");
    let soon = soon.and_then(|percent| percent.parse().ok());
    // None, or nearly all if those that yield keep their CPUs.
    assert!(
        soon.is_some_and(|percent: u32| percent < 10),
        "{}",
        r.stdout
    );
}

#[test]
fn pipes_stream_between_blocked_threads() {
    let r = run(&[], &guest("threads", Link::Static), &["pipes"]).success();
    assert_eq!(r.stdout, "piped 1048576\n");
}

#[test]
fn a_thread_may_have_descriptors_of_its_own() {
    let r = run(&[], &guest("threads", Link::Static), &["own-files"]).success();
    assert_eq!(r.stdout, "own files\n");
}

#[test]
fn a_process_traces_anothers_threads() {
    let r = run(&[], &guest("threads", Link::Static), &["traced"]).success();
    assert_eq!(r.stdout, "traced\n");
}

#[test]
fn epoll_eventfd_timerfd_and_ppoll_wake_a_loop() {
    let r = run(&[], &guest("threads", Link::Static), &["looper"]).success();
    assert_eq!(r.stdout, "looped\n");
}

#[test]
fn an_input_that_is_dev_null_is_ready() {
    let r = run_with(
        &[],
        &guest("threads", Link::Static),
        &["polls-input"],
        |command| {
            command.stdin(std::process::Stdio::null());
        },
    )
    .success();
    assert_eq!(r.stdout, "ready\n");
}

#[test]
fn edge_triggered_epoll_reports_each_change_once() {
    let r = run(&[], &guest("threads", Link::Static), &["edge-triggered"]).success();
    assert_eq!(r.stdout, "edges\n");
}

#[test]
fn broken_pipes_fail_or_raise_sigpipe() {
    let r = run(&[], &guest("threads", Link::Static), &["broken-pipe"]);
    assert_eq!(r.code, 128 + 13, "{}", r.stderr);
    assert_eq!(r.stdout, "EPIPE\n");
}

#[test]
fn threads_see_what_the_kernel_writes_to_pages_another_copies() {
    let r = run(&[], &guest("threads", Link::Static), &["copied-pages"]).success();
    assert_eq!(r.stdout, "copied pages\n");
}

#[test]
fn unix_sockets_carry_streams_packets_and_descriptors() {
    let r = run(&[], &guest("threads", Link::Static), &["sockets"]).success();
    assert_eq!(r.stdout, "sockets\n");
}

#[test]
fn log_records_reach_stderr_as_logcat_lines() {
    let r = run(&[], &guest("threads", Link::Static), &["logd"]).success();
    assert_eq!(r.stdout, "logged\n");
    // The guest has budwood's process ID, which the lines carry.
    let lines: Vec<_> = r.stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.stderr);
    for (line, text) in lines.iter().zip(["hello", "logd"]) {
        let pid = line
            .strip_prefix("I/budwood (")
            .and_then(|rest| rest.strip_suffix(&format!("): {text}")))
            .unwrap_or_else(|| panic!("not a logcat line: {line}"));
        assert!(pid.trim_start().parse::<u32>().is_ok(), "{line}");
    }
}

#[test]
fn sa_restart_resumes_interrupted_calls() {
    let r = run(&[], &guest("threads", Link::Static), &["restart"]).success();
    assert_eq!(r.stdout, "restarted\n");
}

#[test]
fn userfaultfd_fills_pages_by_signal_and_by_handler_thread() {
    let r = run(&[], &guest("threads", Link::Static), &["userfaultfd"]).success();
    assert_eq!(r.stdout, "userfaults handled\n");
}

#[test]
fn seccomp_filters_fail_trap_and_kill() {
    let r = run(&[], &guest("signals", Link::Static), &["seccomp"]).success();
    assert_eq!(r.stdout, "filtered\n");
}

#[test]
fn timers_send_signals_to_busy_and_sleeping_programs() {
    let r = run(&[], &guest("peers", Link::Static), &["timer"]).success();
    assert_eq!(r.stdout, "alarmed\n");
}

#[test]
fn programs_make_timers_of_their_own() {
    let r = run(&[], &guest("peers", Link::Static), &["own-timers"]).success();
    assert_eq!(r.stdout, "timed\n");
}

#[test]
fn a_pidfd_tells_of_the_end_of_its_process() {
    let r = run(&[], &guest("peers", Link::Static), &["pidfd"]).success();
    assert_eq!(r.stdout, "watched\n");
}

#[test]
fn processes_read_and_write_each_others_memory() {
    let r = run(&[], &guest("peers", Link::Static), &["memory"]).success();
    assert_eq!(r.stdout, "copied\n");
}

#[test]
fn handlers_run_and_return_with_every_register() {
    let r = run(&[], &guest("signals", Link::Static), &["handler"]).success();
    assert_eq!(r.stdout, "handled\n");
}

#[test]
fn fault_handlers_can_resume_past_the_fault() {
    let exe = guest("signals", Link::Static);
    let r = run(&[], &exe, &["null-checks"]).success();
    assert_eq!(r.stdout, "null checks done\n");
    let r = run(&[], &exe, &["stack-overflow"]).success();
    assert_eq!(r.stdout, "recovered from stack overflow\n");
}

#[test]
fn sigsuspend_waits_with_its_mask_until_a_handler_runs() {
    let exe = guest("signals", Link::Static);
    for attempt in 0..5 {
        let r = run(&[], &exe, &["sigsuspend"]).success();
        assert_eq!(r.stdout, "suspended\n", "attempt {attempt}");
    }
}

#[test]
fn a_frame_cannot_return_to_a_privileged_state() {
    let r = run(&[], &guest("signals", Link::Static), &["bad-return"]);
    assert_eq!(r.code, 128 + 11, "{}", r.stderr);
    assert_eq!(r.stdout, "");
}

#[test]
fn new_threads_copy_their_creators_registers() {
    let r = run(&[], &guest("threads", Link::Static), &["registers"]).success();
    assert_eq!(r.stdout, "registers copied\n");
}

#[test]
fn the_process_ends_for_every_thread() {
    let exe = guest("threads", Link::Static);
    // One thread spins and another sleeps; exit_group stops both.
    let r = run(&[], &exe, &["exit-group"]);
    assert_eq!(r.code, 7, "{}", r.stderr);
    // A fatal signal sent to another thread kills the process.
    let r = run(&[], &exe, &["kill-thread"]);
    assert_eq!(r.code, 128 + 15, "{}", r.stderr);
    assert!(r.stderr.contains("killed by SIGTERM"), "{}", r.stderr);
    // Without exit_group, the process lasts until its last thread exits and
    // reports the main thread's status.
    let r = run(&[], &exe, &["main-exits-first"]);
    assert_eq!(r.code, 5, "{}", r.stderr);
    assert_eq!(r.stdout, "worker outlived main\n");
}

#[test]
fn discards_race_safely_with_writers_on_other_vcpus() {
    let r = run(&[], &guest("threads", Link::Static), &["discard-race"]).success();
    assert_eq!(r.stdout, "discard race done\n");
}

#[test]
fn more_than_64_threads_share_the_vcpu_pool() {
    let r = run(&[], &guest("threads", Link::Static), &["many-threads"]).success();
    assert_eq!(r.stdout, "many threads done\n");
}

#[test]
fn membarrier_synchronizes_concurrent_vcpus() {
    let r = run(&[], &guest("threads", Link::Static), &["membarrier"]).success();
    assert_eq!(r.stdout, "membarrier ok\n");
}

#[test]
fn info_syscalls() {
    let r = run(&[], &guest("syscalls", Link::Static), &["info"]).success();
    assert_eq!(r.stdout, "info ok\n");
}

#[test]
fn writev_semantics() {
    let r = run(&[], &guest("syscalls", Link::Static), &["writev"]).success();
    assert_eq!(r.stdout, "one two\nthree\n");
}

#[test]
fn large_writes_are_complete() {
    let n = 1_000_003;
    let r = run(
        &[],
        &guest("syscalls", Link::Static),
        &["big-write", &n.to_string()],
    )
    .success();
    assert_eq!(r.stdout.len(), n);
    let expected = (b'a'..=b'z').cycle().take(n);
    assert!(r.stdout.bytes().eq(expected), "pattern mismatch");
}

#[test]
fn storage_calls_a_database_makes() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("storage-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().expect("a UTF-8 path");
    let r = run(&[], &guest("syscalls", Link::Static), &["storage", path]).success();
    assert_eq!(r.stdout, "storage ok\n");
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn extended_attributes_are_kept_as_linux_keeps_them() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("xattrs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The link the guest looks at, to the file it makes.
    std::os::unix::fs::symlink("file", dir.join("link")).unwrap();
    let path = dir.to_str().expect("a UTF-8 path");
    let r = run(&[], &guest("syscalls", Link::Static), &["xattrs", path]).success();
    assert_eq!(r.stdout, "xattrs ok\n");
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn inotify_tells_of_names_made_moved_and_removed() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("inotify-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().expect("a UTF-8 path");
    let r = run(&[], &guest("syscalls", Link::Static), &["inotify", path]).success();
    assert_eq!(r.stdout, "inotify ok\n");
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn unknown_syscall_is_fatal_in_strict_mode() {
    let r = run(&[], &guest("syscalls", Link::Static), &["unknown"]);
    assert_eq!(r.code, RUNTIME_ERROR);
    assert_eq!(r.stdout, "");
    assert!(
        r.stderr
            .contains("system call unknown (1000) not implemented"),
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains("--permissive"), "{}", r.stderr);
}

#[test]
fn unknown_syscall_returns_enosys_when_permissive() {
    let r = run(
        &["--permissive"],
        &guest("syscalls", Link::Static),
        &["unknown"],
    )
    .success();
    assert_eq!(r.stdout, "unknown returned ENOSYS\n");
    assert_eq!(
        r.stderr.matches("warning").count(),
        1,
        "warn once per call: {}",
        r.stderr
    );
}

#[test]
fn trace_logs_each_syscall() {
    let r = run(&["--trace"], &guest("hello", Link::Static), &[]).success();
    assert_eq!(r.stdout, "hello from the guest\n");
    let lines: Vec<_> = r.stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.stderr);
    assert!(
        lines[0].starts_with("[budwood] write(0x1, ") && lines[0].ends_with(") = 0x15"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("[budwood] exit_group(0x0, ") && lines[1].ends_with("= exit 0"),
        "{}",
        lines[1]
    );
}

#[test]
fn runtime_errors_use_status_125() {
    let missing = std::path::Path::new("/nonexistent/program");
    let r = run(&[], missing, &[]);
    assert_eq!(r.code, RUNTIME_ERROR);
    assert!(
        r.stderr
            .contains("cannot load /nonexistent/program: cannot read: ENOENT"),
        "{}",
        r.stderr
    );

    // A host (Mach-O) binary is not a Linux program.
    let r = run(&[], std::path::Path::new(budwood()), &[]);
    assert_eq!(r.code, RUNTIME_ERROR);
    assert!(r.stderr.contains("not an ELF file"), "{}", r.stderr);

    // The root must be a directory, and may be reached through a symlink.
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("symlinked-root-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("root")).unwrap();
    std::fs::copy(guest("hello", Link::Static), dir.join("root/hello")).unwrap();
    let link = dir.join("link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(dir.join("root"), &link).unwrap();
    let r = run(
        &["--root", link.to_str().unwrap()],
        std::path::Path::new("/hello"),
        &[],
    )
    .success();
    assert_eq!(r.stdout, "hello from the guest\n");
    std::fs::remove_dir_all(&dir).unwrap();
    let file = guest("hello", Link::Static);
    let r = run(&["--root", file.to_str().unwrap()], missing, &[]);
    assert_eq!(r.code, RUNTIME_ERROR);
    assert!(r.stderr.contains("is not a directory"), "{}", r.stderr);
    let r = run(&["--root", "/nonexistent"], missing, &[]);
    assert_eq!(r.code, RUNTIME_ERROR);
    assert!(
        r.stderr.contains("root /nonexistent is not a directory"),
        "{}",
        r.stderr
    );

    // The bench guest touches one fresh page per iteration: 40 MiB here.
    let r = run(
        &["--memory", "16"],
        &guest("bench", Link::Static),
        &["10000"],
    );
    assert_eq!(r.code, RUNTIME_ERROR, "{}", r.stderr);
    assert!(r.stderr.contains("guest RAM exhausted"), "{}", r.stderr);
}

#[test]
fn usage_errors() {
    let r = run(&["--bogus"], std::path::Path::new("x"), &[]);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("unknown option --bogus"));
}

#[test]
fn root_changes_its_ids_as_on_linux() {
    // Under a root, the guest is root.
    let root = std::env::temp_dir().join(format!("budwood-credentials-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(guest("processes", Link::Static), root.join("processes")).unwrap();
    let r = run(
        &["--root", root.to_str().unwrap()],
        std::path::Path::new("/processes"),
        &["credentials"],
    )
    .success();
    assert_eq!(
        r.stdout,
        "child uid 10057\nuids 0 9999 9999 gids 0 0 0 auxv 0 9999\ncredentials ok\n"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn an_app_uses_only_files_it_may() {
    let root = std::env::temp_dir().join(format!("budwood-file-access-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(guest("processes", Link::Static), root.join("processes")).unwrap();
    let r = run(
        &["--root", root.to_str().unwrap()],
        std::path::Path::new("/processes"),
        &["file-access"],
    )
    .success();
    assert_eq!(r.stdout, "file access ok\n");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn sockets_are_made_as_androids_init_makes_them() {
    let root = std::env::temp_dir().join(format!("budwood-init-sockets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(guest("threads", Link::Static), root.join("threads")).unwrap();
    let root_str = root.to_str().unwrap();
    let r = run(
        &[
            "--root",
            root_str,
            "--socket",
            "zygote",
            "--socket",
            "usap_pool_primary:seqpacket",
        ],
        std::path::Path::new("/threads"),
        &["init-sockets"],
    )
    .success();
    assert_eq!(r.stdout, "init sockets ok\n");
    assert!(root.join("dev/socket").is_dir(), "made as init makes it");
    // Without a root there is no /dev/socket of the guest's own.
    let r = run(
        &["--socket", "zygote"],
        &guest("threads", Link::Static),
        &["init-sockets"],
    );
    assert_eq!(r.code, 125);
    assert!(r.stderr.contains("--socket needs --root"), "{}", r.stderr);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn an_app_needs_a_root_with_android() {
    let root = std::env::temp_dir().join(format!("budwood-app-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let output = std::process::Command::new(budwood())
        .arg("--root")
        .arg(&root)
        .args(["--app", "a.b"])
        .output()
        .unwrap();
    std::fs::remove_dir_all(&root).unwrap();
    let why = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{why}");
    let expected = "--app needs --root with an Android system";
    assert!(why.contains(expected), "{why}");
}

#[test]
fn an_app_keeps_the_capabilities_it_asks_for() {
    let root = std::env::temp_dir().join(format!("budwood-capabilities-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(guest("processes", Link::Static), root.join("processes")).unwrap();
    let r = run(
        &["--root", root.to_str().unwrap()],
        std::path::Path::new("/processes"),
        &["capabilities"],
    )
    .success();
    assert_eq!(
        r.stdout,
        "kept effective 0 permitted 4294967295 inheritable 0\n\
         after exec uid 2000 effective 128 permitted 128 inheritable 128\n\
         capabilities ok\n"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn record_locks_keep_processes_apart_as_sqlites_need() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("record-locks-{}", std::process::id()));
    std::fs::write(&path, [0u8; 100]).unwrap();
    let file = path.to_str().expect("a UTF-8 path");
    let r = run(
        &[],
        &guest("processes", Link::Static),
        &["record-locks", file],
    )
    .success();
    assert_eq!(r.stdout, "record locks ok\n");
    std::fs::remove_file(&path).unwrap();
}

/// As many address spaces apart as the CPU tells apart.
#[test]
fn many_processes_have_memory_of_their_own() {
    let r = run(&[], &guest("processes", Link::Static), &["many-processes"]).success();
    assert_eq!(r.stdout, "many processes ok\n");
}

/// A thread's `execve` while others fork, which flushes the memory that it
/// replaces.
#[test]
fn an_exec_waits_for_the_flushes_of_forks() {
    let r = run(
        &[],
        &guest("processes", Link::Static),
        &["exec-during-forks"],
    )
    .success();
    assert_eq!(r.stdout, "exec during forks ok\n");
}

#[test]
fn vfork_waits_for_the_childs_program_or_end() {
    let r = run(&[], &guest("processes", Link::Static), &["vfork"]).success();
    assert_eq!(r.stdout, "vfork ok\n");
}

#[test]
fn an_exec_runs_as_the_selinux_context_set_for_it() {
    let r = run(&[], &guest("processes", Link::Static), &["exec-context"]).success();
    assert_eq!(
        r.stdout,
        "before current 'u:r:su:s0' exec 'u:r:system_server:s0'\n\
         after current 'u:r:system_server:s0' exec '' fscreate ''\n\
         parent current 'u:r:su:s0'\n"
    );
}

#[test]
fn null_stdio_gives_the_program_dev_null_as_init_does() {
    let exe = guest("syscalls", Link::Static);
    let r = run(&["--stdio", "null"], &exe, &["null-stdio"]);
    // 3 says every check passed; budwood saw none of the program's output.
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert_eq!(r.stdout, "");
    assert!(!r.stderr.contains("lost"), "{}", r.stderr);
    // Without it, the program writes to budwood's own streams.
    let r = run(&["--stdio", "inherit"], &exe, &["null-stdio"]);
    assert_ne!(r.code, 3);
    assert!(r.stdout.starts_with("lost\n"), "{}", r.stdout);
}

#[test]
fn stale_dev_socket_files_are_cleared_between_runs() {
    let root = std::env::temp_dir().join(format!("budwood-dev-socket-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dev_socket = root.join("dev/socket");
    std::fs::create_dir_all(&dev_socket).unwrap();
    // A regular file under /dev/socket must survive cleanup; only socket files go.
    let keep = dev_socket.join("keep");
    std::fs::write(&keep, b"stay").unwrap();
    std::fs::copy(guest("threads", Link::Static), root.join("threads")).unwrap();

    let root_str = root.to_str().unwrap();
    for attempt in 1..=2 {
        let r = run(
            &["--root", root_str],
            std::path::Path::new("/threads"),
            &["bind-dev-socket"],
        )
        .success();
        assert_eq!(r.stdout, "bound\n", "attempt {attempt}");
        assert!(keep.exists(), "regular file kept on attempt {attempt}");
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn fork_cow_wait4_waitid_and_cross_process_kill() {
    for link in [Link::Static, Link::Pie] {
        let r = run(&[], &guest("processes", link), &["fork-wait"]).success();
        assert_eq!(r.stdout, "fork-wait ok\n", "{link:?}");
    }
}

#[test]
fn processes_read_each_others_proc_files_at_once() {
    let exe = guest("processes", Link::Static);
    for attempt in 0..3 {
        let r = run(&[], &exe, &["read-each-other"]).success();
        assert_eq!(r.stdout, "read-each-other ok\n", "attempt {attempt}");
    }
}

#[test]
fn binder_device_buffer_context_manager_and_looper() {
    for link in [Link::Static, Link::Pie] {
        let exe = guest("binder", link);
        let r = run(&[], &exe, &["device"]).success();
        assert_eq!(r.stdout, "device ok\n", "{link:?}");
    }
    let r = run(&[], &guest("binder", Link::Static), &["interrupted"]).success();
    assert_eq!(r.stdout, "interrupted ok\n");
}

#[test]
fn binder_calls_and_one_way_calls_between_processes() {
    let exe = guest("binder", Link::Static);
    for attempt in 0..10 {
        let r = run(&[], &exe, &["calls"]).success();
        assert_eq!(r.stdout, "calls ok\n", "attempt {attempt}");
    }
}

#[test]
fn binder_objects_handles_and_descriptors_between_processes() {
    let exe = guest("binder", Link::Static);
    for attempt in 0..10 {
        let r = run(&[], &exe, &["objects"]).success();
        assert_eq!(r.stdout, "objects ok\n", "attempt {attempt}");
    }
}

#[test]
fn binder_buffers_and_descriptor_arrays_between_processes() {
    let exe = guest("binder", Link::Static);
    for attempt in 0..10 {
        let r = run(&[], &exe, &["scatter"]).success();
        assert_eq!(r.stdout, "scatter ok\n", "attempt {attempt}");
    }
}

#[test]
fn binder_death_of_a_service_is_told_to_its_client() {
    let exe = guest("binder", Link::Static);
    for attempt in 0..10 {
        let r = run(&[], &exe, &["death"]).success();
        assert_eq!(r.stdout, "death ok\n", "attempt {attempt}");
    }
}

#[test]
fn the_program_starts_in_budwoods_group_and_session() {
    // budwood inherits the test's group and session, and passes them on.
    // SAFETY: getpgrp has no preconditions.
    let pgid = unsafe { libc::getpgrp() };
    // SAFETY: getsid(0) asks about the calling process.
    let sid = unsafe { libc::getsid(0) };
    let r = run(&[], &guest("processes", Link::Static), &["session"]).success();
    assert_eq!(r.stdout, format!("pgid {pgid} sid {sid}\nsession ok\n"));
}

#[test]
fn pipes_and_unix_sockets_cross_processes() {
    let exe = guest("processes", Link::Static);
    let r = run(&[], &exe, &["pipe-ipc"]).success();
    assert_eq!(r.stdout, "pipe-ipc ok\n");
    let r = run(&[], &exe, &["socket-ipc"]).success();
    assert_eq!(r.stdout, "socket-ipc ok\n");
}

#[test]
fn fork_execve_runs_another_guest_binary_and_closes_cloexec() {
    let exe = guest("processes", Link::Static);
    let exit_code = guest("exit_code", Link::Pie);
    let r = run(&[], &exe, &["fork-exec", exit_code.to_str().unwrap(), "37"]).success();
    assert_eq!(r.stdout, "fork-exec status=37\n");

    let hello = guest("hello", Link::Pie);
    let r = run(&[], &exe, &["fork-exec", hello.to_str().unwrap(), "unused"]).success();
    assert_eq!(r.stdout, "hello from the guest\nfork-exec status=0\n");

    let r = run(&[], &exe, &["mt-fork-exec", exit_code.to_str().unwrap()]).success();
    assert_eq!(r.stdout, "mt-fork-exec ok\n");
}

#[test]
fn a_reaped_child_has_closed_its_descriptors() {
    let exe = guest("processes", Link::Static);
    for attempt in 0..20 {
        let r = run(&[], &exe, &["exit-closes"]).success();
        assert_eq!(r.stdout, "exit-closes ok\n", "attempt {attempt}");
    }
}

#[test]
fn a_signal_from_another_process_ends_a_sleep() {
    let r = run(&[], &guest("processes", Link::Static), &["signal-sleeper"]).success();
    assert_eq!(r.stdout, "signal-sleeper ok\n");
}

#[test]
fn sigchld_handler_and_sa_nocldwait_work_across_processes() {
    let r = run(&[], &guest("processes", Link::Static), &["sigchld"]).success();
    assert_eq!(r.stdout, "sigchld ok\n");
}

#[test]
fn memfd_seals_and_writable_mappings_cross_processes() {
    let r = run(&[], &guest("processes", Link::Static), &["memfd-seals"]).success();
    assert_eq!(r.stdout, "memfd-seals ok\n");
}

#[test]
fn a_futex_in_a_shared_mapping_wakes_across_processes() {
    let r = run(&[], &guest("processes", Link::Static), &["shared-futex"]).success();
    assert_eq!(r.stdout, "shared-futex ok\n");
}

#[test]
fn a_file_cut_short_ends_only_who_reads_past_its_end() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cut-short-{}", std::process::id()));
    let args = ["cut-short", path.to_str().expect("a UTF-8 path")];
    let r = run(&[], &guest("processes", Link::Static), &args).success();
    assert_eq!(r.stdout, "cut-short ok\n");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn job_control_stops_and_continues_thread_groups() {
    let r = run(&[], &guest("processes", Link::Static), &["job-control"]).success();
    assert_eq!(r.stdout, "job-control ok\n");
}
