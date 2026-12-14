//! The benchmark: the clients' loops, the workers that run them, and the
//! coordinator that serves them and reports.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use vm_memory::memory::shared_object;

use crate::objects::{Objects, Op, Request};
use crate::transport::{Local, SLOT_SIZE, Slot, Socket, Transport, serve_slot, serve_socket};

/// How calls reach the coordinator's objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Within one process: the baseline.
    InProcess,
    /// A Unix stream socket per client thread.
    Socket,
    /// A shared memory slot per client thread; each side sleeps at once.
    SlotSleep,
    /// The same, spinning up to 50 µs before sleeping.
    SlotSpin,
}

impl Kind {
    pub(crate) const ALL: [Self; 4] = [
        Self::InProcess,
        Self::Socket,
        Self::SlotSleep,
        Self::SlotSpin,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::InProcess => "in-process",
            Self::Socket => "socket",
            Self::SlotSleep => "slot",
            Self::SlotSpin => "slot-spin",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }

    const fn spin(self) -> Duration {
        match self {
            Self::SlotSpin => Duration::from_micros(50),
            _ => Duration::ZERO,
        }
    }

    /// What the report calls it.
    const fn label(self) -> &'static str {
        match self {
            Self::InProcess => "in-process",
            Self::Socket => "Unix socket",
            Self::SlotSleep => "shared memory, sleep",
            Self::SlotSpin => "shared memory, spin 50 µs",
        }
    }
}

/// What a client thread does each round. Each writes to or wakes object
/// `a`, and reads from or waits on object `b`; the two of a pair have them
/// the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// A bare round trip.
    Null,
    /// Writes `size` bytes, then reads `size` bytes.
    PipePing,
    /// Reads `size` bytes, then writes `size` bytes.
    PipePong,
    /// Wakes, then waits.
    FutexPing,
    /// Waits, then wakes.
    FutexPong,
    /// A Binder-style call: one `WriteRead` sends the call and waits for
    /// the answer.
    Caller,
    /// A Binder-style callee: answers each call and waits for the next with
    /// one `WriteRead`.
    Callee,
}

impl Role {
    const ALL: [Self; 7] = [
        Self::Null,
        Self::PipePing,
        Self::PipePong,
        Self::FutexPing,
        Self::FutexPong,
        Self::Caller,
        Self::Callee,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::PipePing => "pipe-ping",
            Self::PipePong => "pipe-pong",
            Self::FutexPing => "futex-ping",
            Self::FutexPong => "futex-pong",
            Self::Caller => "caller",
            Self::Callee => "callee",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.name() == name)
    }

    /// Whether this role's rounds are the ones timed.
    const fn timed(self) -> bool {
        matches!(
            self,
            Self::Null | Self::PipePing | Self::FutexPing | Self::Caller
        )
    }
}

/// One client thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Client {
    pub(crate) role: Role,
    pub(crate) a: u32,
    pub(crate) b: u32,
}

impl Client {
    fn encode(&self) -> String {
        format!("{}:{}:{}", self.role.name(), self.a, self.b)
    }

    fn decode(word: &str) -> Option<Self> {
        let mut parts = word.split(':');
        let role = Role::from_name(parts.next()?)?;
        let a = parts.next()?.parse().ok()?;
        let b = parts.next()?.parse().ok()?;
        parts.next().is_none().then_some(Self { role, a, b })
    }
}

/// How long each round took, for a timed client.
#[derive(Debug, Default)]
pub(crate) struct Samples {
    pub(crate) nanos: Vec<u64>,
}

fn len_u32(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// Reads exactly `size` bytes from pipe `pipe`.
fn read_all(t: &mut dyn Transport, pipe: u32, size: usize, out: &mut Vec<u8>) -> io::Result<()> {
    let mut got = 0;
    while got < size {
        let request = Request::new(Op::PipeRead, pipe, 0).reading(len_u32(size - got)?);
        got += read_count(t.call(request, &[], out)?)?;
    }
    Ok(())
}

fn read_count(n: i64) -> io::Result<usize> {
    usize::try_from(n).map_err(|_| io::Error::other(format!("read: {n}")))
}

/// Runs `client` for `rounds` rounds after `warmup` untimed ones.
pub(crate) fn run_client(
    client: Client,
    t: &mut dyn Transport,
    rounds: usize,
    warmup: usize,
    size: usize,
) -> io::Result<Samples> {
    let data = vec![0x5a; size];
    let len = len_u32(size)?;
    let mut out = Vec::with_capacity(size);
    let mut samples = Samples::default();
    let mut seen = 0;
    let total = warmup + rounds;
    for round in 0..total {
        let start = Instant::now();
        let (a, b) = (client.a, client.b);
        match client.role {
            Role::Null => {
                t.call(Request::new(Op::Null, 0, 0), &[], &mut out)?;
            }
            Role::PipePing => {
                t.call(
                    Request::new(Op::PipeWrite, a, 0).writing(len),
                    &data,
                    &mut out,
                )?;
                read_all(t, b, size, &mut out)?;
            }
            Role::PipePong => {
                read_all(t, b, size, &mut out)?;
                t.call(
                    Request::new(Op::PipeWrite, a, 0).writing(len),
                    &data,
                    &mut out,
                )?;
            }
            Role::FutexPing => {
                t.call(Request::new(Op::FutexWake, a, 0), &[], &mut out)?;
                t.call(Request::new(Op::FutexWait, b, seen), &[], &mut out)?;
                seen += 1;
            }
            Role::FutexPong => {
                t.call(Request::new(Op::FutexWait, b, seen), &[], &mut out)?;
                seen += 1;
                t.call(Request::new(Op::FutexWake, a, 0), &[], &mut out)?;
            }
            Role::Caller => {
                // The call to `a` and the wait for the answer on `b`, in one.
                let call = Request::new(Op::WriteRead, a, b.into())
                    .writing(len)
                    .reading(len);
                let got = read_count(t.call(call, &data, &mut out)?)?;
                read_all(t, b, size - got, &mut out)?;
            }
            Role::Callee => {
                if round == 0 {
                    read_all(t, b, size, &mut out)?;
                }
                if round + 1 == total {
                    // The last answer: no call follows.
                    t.call(
                        Request::new(Op::PipeWrite, a, 0).writing(len),
                        &data,
                        &mut out,
                    )?;
                } else {
                    // The answer to `a` and the wait for the next call on `b`.
                    let answer = Request::new(Op::WriteRead, a, b.into())
                        .writing(len)
                        .reading(len);
                    let got = read_count(t.call(answer, &data, &mut out)?)?;
                    read_all(t, b, size - got, &mut out)?;
                }
            }
        }
        if client.role.timed() && round >= warmup {
            samples
                .nanos
                .push(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
        }
    }
    Ok(samples)
}

/// One measurement: clients with roles, talking through `kind`.
#[derive(Debug, Clone)]
pub(crate) struct Scenario {
    pub(crate) name: String,
    pub(crate) kind: Kind,
    pub(crate) clients: Vec<Client>,
    /// Worker processes the clients are dealt to, in turn.
    pub(crate) workers: usize,
    /// Bytes per pipe write.
    pub(crate) size: usize,
}

/// How many rounds each client runs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rounds {
    pub(crate) timed: usize,
    pub(crate) warmup: usize,
}

fn client(role: Role, a: u32, b: u32) -> Client {
    Client { role, a, b }
}

/// Every scenario, each with every transport.
pub(crate) fn scenarios() -> Vec<Scenario> {
    let mut list = Vec::new();
    let mut add = |name: &str, clients: Vec<Client>, workers: usize, size: usize| {
        for kind in Kind::ALL {
            list.push(Scenario {
                name: name.to_owned(),
                kind,
                clients: clients.clone(),
                workers,
                size,
            });
        }
    };
    add("Bare round trip", vec![client(Role::Null, 0, 0)], 1, 0);
    for (size, label) in [(1, "1 B"), (4 << 10, "4 KiB"), (64 << 10, "64 KiB")] {
        let pair = vec![client(Role::PipePing, 1, 2), client(Role::PipePong, 2, 1)];
        add(&format!("Pipe ping-pong, {label}"), pair, 2, size);
    }
    let pair = vec![client(Role::FutexPing, 1, 2), client(Role::FutexPong, 2, 1)];
    add("Futex ping-pong", pair, 2, 0);
    for threads in [2_usize, 8, 32] {
        let mut clients = Vec::new();
        for pair in 0..u32::try_from(threads / 2).unwrap_or(0) {
            let (calls, answers) = (10 * pair + 1, 10 * pair + 2);
            clients.push(client(Role::Caller, calls, answers));
            clients.push(client(Role::Callee, answers, calls));
        }
        let workers = threads.min(4);
        let name = format!("Binder-style call, {threads} threads in {workers} workers");
        add(&name, clients, workers, BINDER_SIZE);
    }
    list
}

/// The data in each call and each answer of a Binder-style call: a small
/// parcel.
pub(crate) const BINDER_SIZE: usize = 256;

/// Runs `scenario`; returns the samples of each timed client.
pub(crate) fn run(scenario: &Scenario, rounds: Rounds) -> io::Result<Vec<Samples>> {
    let objects = Arc::new(Objects::default());
    if scenario.kind == Kind::InProcess {
        let threads: Vec<_> = scenario
            .clients
            .iter()
            .map(|&c| {
                let mut local = Local(Arc::clone(&objects));
                let size = scenario.size;
                thread::spawn(move || run_client(c, &mut local, rounds.timed, rounds.warmup, size))
            })
            .collect();
        let mut all = Vec::new();
        for (t, c) in threads.into_iter().zip(&scenario.clients) {
            let samples = t
                .join()
                .map_err(|_| io::Error::other("a client panicked"))??;
            if c.role.timed() {
                all.push(samples);
            }
        }
        return Ok(all);
    }

    // The coordinator: a serving thread per client, and the client ends
    // the workers inherit.
    let mut servers = Vec::new();
    let mut ends: Vec<OwnedFd> = Vec::new();
    let mut channels = Vec::new();
    let object = match scenario.kind {
        Kind::Socket => None,
        _ => Some(shared_object(scenario.clients.len() * SLOT_SIZE)?),
    };
    for i in 0..scenario.clients.len() {
        let objects = Arc::clone(&objects);
        if let Some(object) = &object {
            let slot = Slot::map(object.as_raw_fd(), i, scenario.kind.spin())?;
            servers.push(thread::spawn(move || serve_slot(&slot, &objects)));
            channels.push(i);
        } else {
            let (client_end, server_end) = UnixStream::pair()?;
            servers.push(thread::spawn(move || serve_socket(server_end, &objects)));
            let fd = OwnedFd::from(client_end);
            inheritable(&fd)?;
            channels.push(usize::try_from(fd.as_raw_fd()).map_err(|_| io::ErrorKind::InvalidData)?);
            ends.push(fd);
        }
    }
    let shm = object.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    let mut workers = Vec::new();
    for w in 0..scenario.workers {
        let mut args = vec![
            "worker".to_owned(),
            scenario.kind.name().to_owned(),
            shm.to_string(),
            rounds.timed.to_string(),
            rounds.warmup.to_string(),
            scenario.size.to_string(),
        ];
        for (i, c) in scenario.clients.iter().enumerate() {
            if i % scenario.workers == w {
                args.push(format!("{}/{}", channels[i], c.encode()));
            }
        }
        workers.push(
            Command::new(std::env::current_exe()?)
                .args(&args)
                .stdout(Stdio::piped())
                .spawn()?,
        );
    }
    // Only the workers hold the client ends now.
    drop(ends);
    let mut all = Vec::new();
    for worker in workers {
        let output = worker.wait_with_output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "a worker exited with {}",
                output.status
            )));
        }
        for line in output.stdout.lines() {
            let line = line?;
            let nanos = line
                .split_whitespace()
                .skip(1)
                .map(str::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            all.push(Samples { nanos });
        }
    }
    for server in servers {
        server
            .join()
            .map_err(|_| io::Error::other("a server panicked"))??;
    }
    Ok(all)
}

/// Clears close-on-exec, so that the workers inherit `fd`.
fn inheritable(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: `fd` is open; this changes only its descriptor flags.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A worker: runs the clients its arguments name, a thread each, and
/// writes each timed client's samples as a line.
pub(crate) fn worker(args: &[String]) -> Result<(), String> {
    let [kind, shm, timed, warmup, size, clients @ ..] = args else {
        return Err("worker: too few arguments".to_owned());
    };
    let kind = Kind::from_name(kind).ok_or("worker: no such transport")?;
    let number = |s: &str| {
        s.parse::<usize>()
            .map_err(|_| format!("worker: bad number {s}"))
    };
    let (timed, warmup, size) = (number(timed)?, number(warmup)?, number(size)?);
    let shm: i32 = shm.parse().map_err(|_| "worker: bad descriptor")?;
    let mut threads = Vec::new();
    for word in clients {
        let (channel, c) = word.split_once('/').ok_or("worker: bad client")?;
        let channel = number(channel)?;
        let c = Client::decode(c).ok_or("worker: bad client")?;
        let mut transport: Box<dyn Transport + Send> = if kind == Kind::Socket {
            let fd = i32::try_from(channel).map_err(|e| e.to_string())?;
            // SAFETY: the coordinator passed this descriptor to this
            // process for this client alone.
            Box::new(Socket::new(unsafe { UnixStream::from_raw_fd(fd) }))
        } else {
            Box::new(Slot::map(shm, channel, kind.spin()).map_err(|e| e.to_string())?)
        };
        threads.push(thread::spawn(move || {
            let samples = run_client(c, transport.as_mut(), timed, warmup, size)?;
            transport.call(Request::new(Op::Quit, 0, 0), &[], &mut Vec::new())?;
            Ok::<_, io::Error>((c, samples))
        }));
    }
    let mut out = io::stdout().lock();
    for t in threads {
        let (c, samples) = t
            .join()
            .map_err(|_| "a client panicked")?
            .map_err(|e| e.to_string())?;
        if c.role.timed() {
            let mut line = String::from("samples");
            for n in samples.nanos {
                let _ = write!(line, " {n}");
            }
            writeln!(out, "{line}").map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Latency percentiles and throughput of a scenario's samples.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Summary {
    pub(crate) median: Duration,
    pub(crate) p95: Duration,
    pub(crate) p99: Duration,
    /// Rounds per second, all clients together.
    pub(crate) throughput: f64,
}

/// Summarizes the samples of clients that ran at once.
pub(crate) fn summarize(all: &[Samples]) -> Option<Summary> {
    let mut nanos: Vec<u64> = all.iter().flat_map(|s| s.nanos.iter().copied()).collect();
    if nanos.is_empty() {
        return None;
    }
    nanos.sort_unstable();
    let at = |p: usize| Duration::from_nanos(nanos[(nanos.len() - 1) * p / 100]);
    // The clients ran side by side: the slowest one's total is the time.
    let longest = all
        .iter()
        .map(|s| s.nanos.iter().sum::<u64>())
        .max()
        .unwrap_or(0);
    Some(Summary {
        median: at(50),
        p95: at(95),
        p99: at(99),
        throughput: nanos.len() as f64 / Duration::from_nanos(longest.max(1)).as_secs_f64(),
    })
}

fn micros(d: Duration) -> String {
    format!("{:.2} µs", d.as_secs_f64() * 1e6)
}

/// Runs every scenario and writes the report.
pub(crate) fn main(rounds: Rounds) -> Result<(), String> {
    let mut report = String::from(
        "| Operation | Transport | Median | p95 | p99 | Rounds per second |\n|---|---|---|---|---|---|\n",
    );
    for scenario in scenarios() {
        let samples = run(&scenario, rounds).map_err(|e| format!("{}: {e}", scenario.name))?;
        let s = summarize(&samples).ok_or("no samples")?;
        let _ = writeln!(
            report,
            "| {} | {} | {} | {} | {} | {:.0} |",
            scenario.name,
            scenario.kind.label(),
            micros(s.median),
            micros(s.p95),
            micros(s.p99),
            s.throughput
        );
    }
    io::stdout()
        .write_all(report.as_bytes())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_cross_the_command_line() {
        for role in Role::ALL {
            let c = client(role, 11, 12);
            assert_eq!(Client::decode(&c.encode()), Some(c));
        }
        assert_eq!(Client::decode("null:1"), None);
        assert_eq!(Client::decode("null:1:2:3"), None);
        assert_eq!(Client::decode("nothing:1:2"), None);
        for kind in Kind::ALL {
            assert_eq!(Kind::from_name(kind.name()), Some(kind));
        }
    }

    #[test]
    fn every_pair_talks_across_workers() {
        let list = scenarios();
        assert_eq!(list.len(), 8 * Kind::ALL.len());
        for s in list.iter().filter(|s| s.kind == Kind::Socket) {
            for (i, c) in s.clients.iter().enumerate() {
                if !c.role.timed() {
                    // The partner, just before it, runs in another worker.
                    assert_ne!(i % s.workers, (i - 1) % s.workers, "{}", s.name);
                    assert_eq!(
                        (c.a, c.b),
                        (s.clients[i - 1].b, s.clients[i - 1].a),
                        "{}",
                        s.name
                    );
                }
            }
        }
    }

    #[test]
    fn summaries() {
        let samples = [
            Samples {
                nanos: (1..=100).collect(),
            },
            Samples {
                nanos: vec![1000; 100],
            },
        ];
        let s = summarize(&samples).unwrap();
        assert_eq!(s.median, Duration::from_nanos(100));
        assert_eq!(s.p99, Duration::from_nanos(1000));
        // 200 rounds in the slower client's 100 µs.
        assert!((s.throughput - 2e6).abs() < 1.0, "{}", s.throughput);
        assert_eq!(summarize(&[]), None);
        assert_eq!(micros(Duration::from_nanos(1556)), "1.56 µs");
    }

    #[test]
    fn every_scenario_runs_in_process() {
        let rounds = Rounds {
            timed: 20,
            warmup: 2,
        };
        for s in scenarios().iter().filter(|s| s.kind == Kind::InProcess) {
            let samples = run(s, rounds).unwrap();
            let timed = s.clients.iter().filter(|c| c.role.timed()).count();
            assert_eq!(samples.len(), timed, "{}", s.name);
            assert!(samples.iter().all(|x| x.nanos.len() == 20), "{}", s.name);
        }
    }
}
