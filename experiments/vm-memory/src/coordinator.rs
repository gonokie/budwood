//! The coordinator: starts the workers, has them run each check, and
//! reports what held and how long it took.

use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::guest::{Entry, HVC_0, movz_x0};
use crate::mach::{self, Port};
use crate::memory::{Mapping, shared_object};

/// Where the shared object sits in each worker's guest, read-write.
const SHARED_IPA: u64 = 0x1_0000_0000;
/// The same object, read-only, in the second worker.
const SHARED_RO_IPA: u64 = 0x2_0000_0000;
/// The object's code page, executable, in the second worker.
const SHARED_RX_IPA: u64 = 0x3_0000_0000;
/// Private memory, for the copy-on-write hand-off.
const RAM_IPA: u64 = 0x4_0000_0000;
/// The object whose release is measured.
const RELEASE_IPA: u64 = 0x5_0000_0000;

/// The shared object: a page of words, a page of code, then two 1 MiB
/// regions, one written by each worker.
const SHARED_SIZE: usize = 4 << 20;
const READY: usize = 0x000;
const GO: usize = 0x080;
const LSE_COUNTER: usize = 0x100;
const EXCLUSIVE_COUNTER: usize = 0x180;
const PLAIN_COUNTER: usize = 0x200;
/// Message passing: data here, flag at +128, acknowledgement at +256.
const MESSAGES: usize = 0x280;
const SCRATCH: usize = 0x1000;
const CODE: usize = 0x4000;
const CODE_SIZE: usize = 0x4000;
const REGIONS: [usize; 2] = [1 << 20, 2 << 20];
const REGION_SIZE: usize = 1 << 20;

// The layout fits, and the words the guests contend on sit on cache lines
// of their own.
const _: () = {
    assert!(MESSAGES + 256 + 8 <= SCRATCH);
    assert!(SCRATCH + 8 <= CODE);
    assert!(CODE + CODE_SIZE <= REGIONS[0]);
    assert!(REGIONS[1] + REGION_SIZE <= SHARED_SIZE);
    let words = [
        READY,
        GO,
        LSE_COUNTER,
        EXCLUSIVE_COUNTER,
        PLAIN_COUNTER,
        MESSAGES,
    ];
    let mut i = 1;
    while i < words.len() {
        assert!(words[i] - words[i - 1] >= 128);
        i += 1;
    }
};

/// How long a worker may take to do anything.
const PATIENCE: Duration = Duration::from_secs(120);

/// How much each check does.
#[derive(Debug, Clone)]
pub(crate) struct Sizes {
    /// Increments per worker, for each kind of atomic.
    pub(crate) increments: u64,
    /// Messages from one worker to the other.
    pub(crate) messages: u64,
    /// Guest memory sizes to snapshot and hand off.
    pub(crate) snapshots: Vec<usize>,
    /// The shared object whose pages must be released.
    pub(crate) release: usize,
}

impl Sizes {
    /// What issue #76 asks for.
    pub(crate) fn full() -> Self {
        Self {
            increments: 10_000_000,
            messages: 1_000_000,
            snapshots: vec![64 << 20, 512 << 20, 2 << 30],
            release: 1 << 30,
        }
    }

    /// Enough to see each check work, in a few seconds.
    pub(crate) fn quick() -> Self {
        Self {
            increments: 200_000,
            messages: 50_000,
            snapshots: vec![64 << 20],
            release: 512 << 20,
        }
    }
}

/// One line of the report.
#[derive(Debug)]
struct Check {
    name: String,
    held: bool,
    detail: String,
}

/// Runs every check and writes the report; fails if any check did not hold.
pub(crate) fn main(sizes: &Sizes) -> Result<(), String> {
    let inbox = mach::new_port().map_err(|e| e.to_string())?;
    mach::pass_to_children(&[inbox]).map_err(|e| e.to_string())?;
    let mut checks = shared(sizes)?;
    for &size in &sizes.snapshots {
        checks.push(hand_off(inbox, size)?);
    }
    let mut out = io::stdout().lock();
    let report = report(&checks);
    out.write_all(report.as_bytes())
        .map_err(|e| e.to_string())?;
    match checks.iter().filter(|c| !c.held).count() {
        0 => Ok(()),
        failed => Err(format!("{failed} checks did not hold")),
    }
}

fn report(checks: &[Check]) -> String {
    let mut text = String::from("| Check | Held | Detail |\n|---|---|---|\n");
    for check in checks {
        let held = if check.held { "yes" } else { "**no**" };
        let _ = writeln!(text, "| {} | {held} | {} |", check.name, check.detail);
    }
    text
}

/// A worker process and its command pipes.
#[derive(Debug)]
struct Worker {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

/// A worker's answer to `run`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ran {
    stop: String,
    x0: u64,
    took: Duration,
}

impl Worker {
    fn spawn() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut child = Command::new(exe)
            .arg("worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("starting a worker: {e}"))?;
        let input = child.stdin.take().ok_or("no worker input")?;
        let output = BufReader::new(child.stdout.take().ok_or("no worker output")?);
        Ok(Self {
            child,
            input,
            output,
        })
    }

    fn send(&mut self, command: &str) -> Result<(), String> {
        writeln!(self.input, "{command}")
            .and_then(|()| self.input.flush())
            .map_err(|e| format!("{command}: {e}"))
    }

    /// The results of the last command sent.
    fn answer(&mut self) -> Result<Vec<String>, String> {
        let mut line = String::new();
        self.output
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        let mut words = line.split_whitespace().map(str::to_owned);
        match words.next().as_deref() {
            Some("ok") => Ok(words.collect()),
            Some("err") => Err(words.collect::<Vec<_>>().join(" ")),
            _ => Err("the worker stopped".to_owned()),
        }
    }

    fn call(&mut self, command: &str) -> Result<Vec<String>, String> {
        self.send(command)?;
        self.answer().map_err(|e| format!("{command}: {e}"))
    }

    fn start(&mut self, entry: Entry, args: [u64; 4]) -> Result<(), String> {
        let [a, b, c, d] = args;
        self.send(&format!("run {} {a:#x} {b:#x} {c:#x} {d:#x}", entry.name()))
    }

    fn finish_run(&mut self) -> Result<Ran, String> {
        let words = self.answer()?;
        match words.as_slice() {
            [stop, x0, took] => Ok(Ran {
                stop: stop.clone(),
                x0: x0.parse().map_err(|_| "bad x0")?,
                took: Duration::from_nanos(took.parse().map_err(|_| "bad time")?),
            }),
            _ => Err(format!("bad answer {words:?}")),
        }
    }

    fn run(&mut self, entry: Entry, args: [u64; 4]) -> Result<Ran, String> {
        self.start(entry, args)?;
        self.finish_run()
    }

    /// Runs `entry` and requires it to end with `hvc`; returns x0 and the
    /// time.
    fn run_ok(&mut self, entry: Entry, args: [u64; 4]) -> Result<(u64, Duration), String> {
        let ran = self.run(entry, args)?;
        if ran.stop != "hvc" {
            return Err(format!("{} stopped with {}", entry.name(), ran.stop));
        }
        Ok((ran.x0, ran.took))
    }

    /// Closes the worker's input and waits for it to exit.
    fn finish(self) -> Result<(), String> {
        let Self {
            mut child, input, ..
        } = self;
        drop(input);
        let status = child.wait().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("a worker exited with {status}"))
        }
    }
}

fn nanos(words: &[String], i: usize) -> Result<Duration, String> {
    let word = words.get(i).ok_or("missing time")?;
    Ok(Duration::from_nanos(word.parse().map_err(|_| "bad time")?))
}

fn pattern(byte: u8) -> u64 {
    u64::from_ne_bytes([byte; 8])
}

fn ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1e3)
}

fn mib(bytes: usize) -> String {
    if bytes >= 1 << 30 {
        format!("{} GiB", bytes >> 30)
    } else {
        format!("{} MiB", bytes >> 20)
    }
}

/// The shared-memory checks, with two workers that map one object.
fn shared(sizes: &Sizes) -> Result<Vec<Check>, String> {
    let object = shared_object(SHARED_SIZE).map_err(|e| e.to_string())?;
    let released = shared_object(sizes.release).map_err(|e| e.to_string())?;
    let host = Mapping::shared(object.as_raw_fd(), 0, SHARED_SIZE).map_err(|e| e.to_string())?;
    let mut workers = [Worker::spawn()?, Worker::spawn()?];
    // From here only the workers hold the object whose release is measured.
    let released_fd = released.as_raw_fd();
    drop(released);
    let fd = object.as_raw_fd();
    for w in &mut workers {
        w.call(&format!("map {fd} 0 {SHARED_SIZE:#x} {SHARED_IPA:#x} rw"))?;
    }
    workers[1].call(&format!("map {fd} 0 {SHARED_SIZE:#x} {SHARED_RO_IPA:#x} r"))?;
    workers[1].call(&format!(
        "map {fd} {CODE:#x} {CODE_SIZE:#x} {SHARED_RX_IPA:#x} rx"
    ))?;

    let mut checks = vec![visibility(&mut workers, &host)?];
    checks.push(counting(
        &mut workers,
        &host,
        Entry::AddPlain,
        PLAIN_COUNTER,
        sizes.increments,
    )?);
    checks.push(counting(
        &mut workers,
        &host,
        Entry::AddLse,
        LSE_COUNTER,
        sizes.increments,
    )?);
    checks.push(counting(
        &mut workers,
        &host,
        Entry::AddExclusive,
        EXCLUSIVE_COUNTER,
        sizes.increments,
    )?);
    checks.push(message_passing(&mut workers, &host, sizes.messages)?);
    checks.extend(permissions(&mut workers[1], &host)?);
    checks.push(release(&mut workers, released_fd, sizes.release)?);
    drop(object);
    for w in workers {
        w.finish()?;
    }
    Ok(checks)
}

/// Each worker fills a region; the other sees it.
fn visibility(workers: &mut [Worker; 2], host: &Mapping) -> Result<Check, String> {
    let patterns = [pattern(0x5a), pattern(0xc3)];
    for (i, w) in workers.iter_mut().enumerate() {
        w.run_ok(
            Entry::Fill,
            [
                SHARED_IPA + REGIONS[i] as u64,
                REGION_SIZE as u64,
                patterns[i],
                0,
            ],
        )?;
    }
    let mut wrong = 0;
    for (i, w) in workers.iter_mut().enumerate() {
        let other = 1 - i;
        let region = SHARED_IPA + REGIONS[other] as u64;
        wrong += w
            .run_ok(
                Entry::Verify,
                [region, REGION_SIZE as u64, patterns[other], 0],
            )?
            .0;
        // The coordinator, a third process, sees it too.
        if host
            .word(REGIONS[other] + REGION_SIZE - 8)
            .load(Ordering::Relaxed)
            != patterns[other]
        {
            wrong += 1;
        }
    }
    Ok(Check {
        name: "Writes in one VM are seen in the other".to_owned(),
        held: wrong == 0,
        detail: format!("1 MiB each way; {wrong} words differ"),
    })
}

/// Runs a guest entry in both workers at once: each counts itself in and
/// waits for the go, so both run together. Returns how each stopped and
/// the time from the go until both had.
fn together(
    workers: &mut [Worker; 2],
    host: &Mapping,
    runs: [(Entry, [u64; 4]); 2],
) -> Result<([Ran; 2], Duration), String> {
    let ready = host.word(READY);
    let go = host.word(GO);
    ready.store(0, Ordering::SeqCst);
    go.store(0, Ordering::SeqCst);
    for (w, (entry, args)) in workers.iter_mut().zip(runs) {
        w.start(entry, args)?;
    }
    wait_for(ready, 2)?;
    let start = Instant::now();
    go.store(1, Ordering::SeqCst);
    let first = workers[0].finish_run()?;
    let second = workers[1].finish_run()?;
    let took = start.elapsed();
    for ran in [&first, &second] {
        if ran.stop != "hvc" {
            return Err(format!("a worker stopped with {}", ran.stop));
        }
    }
    Ok(([first, second], took))
}

fn wait_for(word: &AtomicU64, value: u64) -> Result<(), String> {
    let start = Instant::now();
    while word.load(Ordering::SeqCst) != value {
        if start.elapsed() > PATIENCE {
            return Err("the workers did not start".to_owned());
        }
        std::thread::yield_now();
    }
    Ok(())
}

/// Both workers add 1 to one counter `n` times each with `entry`.
fn counting(
    workers: &mut [Worker; 2],
    host: &Mapping,
    entry: Entry,
    counter: usize,
    n: u64,
) -> Result<Check, String> {
    host.word(counter).store(0, Ordering::SeqCst);
    let args = [
        SHARED_IPA + counter as u64,
        n,
        SHARED_IPA + READY as u64,
        SHARED_IPA + GO as u64,
    ];
    let (_, took) = together(workers, host, [(entry, args), (entry, args)])?;
    let total = host.word(counter).load(Ordering::SeqCst);
    let (name, held) = match entry {
        Entry::AddLse => (
            "No increment is lost with LSE atomics (`stadd`)",
            total == 2 * n,
        ),
        Entry::AddExclusive => (
            "No increment is lost with exclusives (`ldxr`/`stxr`)",
            total == 2 * n,
        ),
        _ => (
            "Control: plain `ldr`/`str` increments are lost, so the VMs race",
            total < 2 * n,
        ),
    };
    Ok(Check {
        name: name.to_owned(),
        held,
        detail: format!(
            "{total} of {}; {:.0} ns per increment, contended",
            2 * n,
            took.as_secs_f64() * 1e9 / (2 * n) as f64
        ),
    })
}

/// One worker sends numbered messages through shared memory, the other
/// takes them, ordered only by `stlr` and `ldar`.
fn message_passing(workers: &mut [Worker; 2], host: &Mapping, n: u64) -> Result<Check, String> {
    for offset in [MESSAGES, MESSAGES + 128, MESSAGES + 256] {
        host.word(offset).store(0, Ordering::SeqCst);
    }
    let args = [
        SHARED_IPA + MESSAGES as u64,
        n,
        SHARED_IPA + READY as u64,
        SHARED_IPA + GO as u64,
    ];
    let ([_, consumed], took) = together(
        workers,
        host,
        [(Entry::Produce, args), (Entry::Consume, args)],
    )?;
    Ok(Check {
        name: "Message passing with `stlr`/`ldar` keeps order".to_owned(),
        held: consumed.x0 == 0,
        detail: format!(
            "{n} messages, {} out of order; {:.0} ns per round trip between VMs",
            consumed.x0,
            took.as_secs_f64() * 1e9 / n as f64
        ),
    })
}

/// The second worker maps the object read-write (no execute), read-only,
/// and its code page read-execute.
fn permissions(worker: &mut Worker, host: &Mapping) -> Result<Vec<Check>, String> {
    let scratch = host.word(SCRATCH);
    scratch.store(0, Ordering::SeqCst);
    let denied = worker.run(Entry::Store, [SHARED_RO_IPA + SCRATCH as u64, 0, 1, 0])?;
    let unchanged = scratch.load(Ordering::SeqCst) == 0;
    let allowed = worker.run(Entry::Store, [SHARED_IPA + SCRATCH as u64, 0, 2, 0])?;
    let stored = scratch.load(Ordering::SeqCst) == 2;

    // Code another process wrote: `movz x0, #77; hvc #0`.
    let code = [movz_x0(77), HVC_0];
    host.write(
        CODE,
        &code
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>(),
    );
    let not_executable = worker.run(Entry::Call, [SHARED_IPA + CODE as u64, 0, 0, 0])?;
    let executable = worker.run(Entry::Call, [SHARED_RX_IPA, 0, 0, 0])?;
    Ok(vec![
        Check {
            name: "Read-only holds in the VM that maps it so".to_owned(),
            held: denied.stop == "dabt" && unchanged && allowed.stop == "hvc" && stored,
            detail: format!(
                "store through the read-only mapping: {}; through the read-write one: {}",
                denied.stop, allowed.stop
            ),
        },
        Check {
            name: "No-execute holds; executable maps run code another process wrote".to_owned(),
            held: not_executable.stop == "iabt" && executable.stop == "hvc" && executable.x0 == 77,
            detail: format!(
                "jump to the read-write mapping: {}; to the read-execute one: {} (x0 = {})",
                not_executable.stop, executable.stop, executable.x0
            ),
        },
    ])
}

/// Both workers map and touch an object only they hold; its pages must
/// stay while either maps it, and be released when the last unmaps it.
fn release(workers: &mut [Worker; 2], fd: i32, size: usize) -> Result<Check, String> {
    for w in workers.iter_mut() {
        w.call(&format!("map {fd} 0 {size:#x} {RELEASE_IPA:#x} rw"))?;
        w.call(&format!("close {fd}"))?;
    }
    let fill = pattern(0x77);
    let untouched = mach::anonymous_bytes().map_err(|e| e.to_string())?;
    workers[0].run_ok(Entry::Fill, [RELEASE_IPA, size as u64, fill, 0])?;
    let (wrong, _) = workers[1].run_ok(Entry::Verify, [RELEASE_IPA, size as u64, fill, 0])?;
    let mapped = mach::anonymous_bytes().map_err(|e| e.to_string())?;
    workers[0].call(&format!("unmap {RELEASE_IPA:#x}"))?;
    let one_left = mach::anonymous_bytes().map_err(|e| e.to_string())?;
    workers[1].call(&format!("unmap {RELEASE_IPA:#x}"))?;
    let none_left = mach::anonymous_bytes().map_err(|e| e.to_string())?;

    let change = |before: u64, after: u64| i128::from(after) - i128::from(before);
    let touched = change(untouched, mapped);
    let first = -change(mapped, one_left);
    let last = -change(one_left, none_left);
    // The count is host-wide, so other processes move it a little.
    let quarter = (size / 4) as i128;
    Ok(Check {
        name: "Pages are released when the last VM unmaps them".to_owned(),
        held: wrong == 0 && touched > 3 * quarter && first < quarter && last > 3 * quarter,
        detail: format!(
            "{}: touching it took {} MiB of anonymous memory; unmapping freed {} MiB in the first VM, {} MiB in the last (host-wide count)",
            mib(size),
            touched >> 20,
            first >> 20,
            last >> 20
        ),
    })
}

/// The copy-on-write hand-off `fork` needs: a worker snapshots its guest
/// memory and a new worker maps the snapshot into its own VM.
fn hand_off(inbox: Port, size: usize) -> Result<Check, String> {
    let len = size as u64;
    let (old, new) = (pattern(0xaa), pattern(0x11));
    let mut parent = Worker::spawn()?;
    parent.call(&format!("ram {size:#x} {RAM_IPA:#x}"))?;
    let (_, touched) = parent.run_ok(Entry::Fill, [RAM_IPA, len, old, 0])?;
    let snapshot = nanos(&parent.call(&format!("snapshot {RAM_IPA:#x}"))?, 0)?;
    let entry = mach::receive_port(inbox, PATIENCE).map_err(|e| e.to_string())?;
    // The parent's writes after the snapshot fault and copy.
    let (_, rewritten) = parent.run_ok(Entry::Fill, [RAM_IPA, len, new, 0])?;

    // A new worker inherits the snapshot, as a `fork` child would.
    mach::pass_to_children(&[inbox, entry]).map_err(|e| e.to_string())?;
    let child = Worker::spawn();
    mach::pass_to_children(&[inbox]).map_err(|e| e.to_string())?;
    mach::release(entry);
    let mut child = child?;
    let times = child.call(&format!("map-entry 1 {size:#x} {RAM_IPA:#x} rw"))?;
    let (vm_map, hv_map) = (nanos(&times, 0)?, nanos(&times, 1)?);
    let (child_wrong, first_read) = child.run_ok(Entry::Verify, [RAM_IPA, len, old, 0])?;
    let (_, child_wrote) = child.run_ok(Entry::Fill, [RAM_IPA, len, pattern(0x55), 0])?;
    child.finish()?;
    let (parent_wrong, _) = parent.run_ok(Entry::Verify, [RAM_IPA, len, new, 0])?;
    parent.finish()?;
    Ok(Check {
        name: format!("Copy-on-write hand-off of {}", mib(size)),
        held: child_wrong == 0 && parent_wrong == 0,
        detail: format!(
            "snapshot {}; map in the new worker {} (`mach_vm_map`) + {} (`hv_vm_map`); \
             new worker reads it all {}, writes it all {}; parent touches it {}, \
             rewrites it after the snapshot {}; words wrong: new worker {child_wrong}, parent {parent_wrong}",
            ms(snapshot),
            ms(vm_map),
            ms(hv_map),
            ms(first_read),
            ms(child_wrote),
            ms(touched),
            ms(rewritten),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report() {
        let checks = [
            Check {
                name: "A".into(),
                held: true,
                detail: "fine".into(),
            },
            Check {
                name: "B".into(),
                held: false,
                detail: "broken".into(),
            },
        ];
        assert_eq!(
            report(&checks),
            "| Check | Held | Detail |\n|---|---|---|\n| A | yes | fine |\n| B | **no** | broken |\n"
        );
    }

    #[test]
    fn units() {
        assert_eq!(mib(64 << 20), "64 MiB");
        assert_eq!(mib(2 << 30), "2 GiB");
        assert_eq!(ms(Duration::from_micros(1500)), "1.50 ms");
        assert_eq!(pattern(0xaa), 0xaaaa_aaaa_aaaa_aaaa);
    }
}
