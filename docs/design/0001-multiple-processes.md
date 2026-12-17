# 1. Multiple processes

- **Status:** accepted. The principle and the refactor came first; the
  experiments (see [Results](#results)) then chose design B (see
  [The choice](#the-choice)).
- **Date:** 2026-12-13
- **Issues:** #6 (multiple processes), #75 (refactor), #76 and #77
  (experiments), #83 (the choice), #90 (vCPU limit)

## Context

Until now budwood has run one Linux process: one macOS process, holding one
Hypervisor.framework VM, with one vCPU per guest thread. Android needs many
processes. Zygote forks every app, apps and libraries start helpers, and the
processes talk constantly through Binder, Unix sockets and pipes. So
`fork`, `execve` and `wait4`, and kernel objects shared between processes,
are the core of milestone M2a.

Three facts constrain the design. Each was measured, not assumed:

1. **One VM per host process.** A second `hv_vm_create` in the same process
   returns `HV_BUSY`. `crates/hvf/tests/guest_execution.rs` checks this on
   every run.
2. **A forked host child cannot create a VM while its parent's VM exists.**
   It gets `HV_BUSY`, even after destroying the handle it inherited. noah
   works around this by destroying the VM, forking, and recreating it in
   both processes. Done that way, each process gets a VM over its own
   copy-on-write memory: the parent pauses about 1 ms, or about 20 ms with
   512 MiB of guest memory touched.
3. **Continuing to use Hypervisor.framework in a forked child is unsound.**
   In about 1 run in 4, the child crashed in `hv_vcpu_create` →
   `os_log_create` with `SIGSEGV`. Apple supports only async-signal-safe
   calls between `fork` and `exec`. So budwood never relies on a host
   `fork` that keeps using the framework in the child. The measurements
   are on #6.

## Decision

### The principle

**budwood's Linux implementation does not know or care how its processes
are virtualised.** Linux processes, Linux kernel objects and VMs are three
separate things in the code:

- **Kernel objects** (pipes, sockets, eventfds, epoll, futexes, and later
  Binder nodes) belong to the kernel. They don't depend on a process or a
  VM, whichever VMs their users run in.
- **A process** has an identity, threads and signals. It refers to an
  address space and a descriptor table, which `fork` and `clone` share or
  copy separately (`CLONE_VM`, `CLONE_FILES`).
- **The execution layer** (VMs, vCPUs, workers) decides where a process
  runs. Nothing above it depends on that choice.

The first step is the refactor in #75: a `Kernel` that owns the process
table and the shared objects, above a `Process` split from its address
space and descriptor table. It changes no behaviour, and it is needed
whichever design follows.

### The execution designs left

- **B. One VM for every guest process.** Each process is an address space
  in the one VM: a stage-1 page-table root with its own ASID, which budwood
  already builds. `fork` copies a process's page tables copy-on-write,
  entirely in budwood. Guest threads are scheduled onto at most 64 vCPUs,
  which #37 needs anyway.
  - Gives: shared kernel objects are plain shared memory in one process;
    no cross-process memory transfer.
  - Gives up: crash isolation between guest processes (a budwood fault
    ends them all), and macOS no longer shows a process per Android
    process.
- **C. A coordinator and a worker per guest process.** Each guest process
  runs in its own worker host process with its own VM. Workers are started
  fresh, never forked. One coordinator process owns the shared kernel
  objects. Operations on a worker's own state (private memory, private
  futexes, its own files) stay in the worker; only operations on shared
  objects go to the coordinator.
  - Gives: VM-level isolation per process, and a crash ends one worker.
  - Gives up: a coordinator round trip on every shared operation, and it
    needs memory shared and copied between workers' VMs.

Two earlier options are ruled out:

- **A** (independent workers, each with its own plumbing for every shared
  object type) is C without the single owner.
- **One host process with several VMs** is impossible by fact 1.

A pool of vCPUs moved between VMs is impossible: a vCPU belongs to its VM.
Inside one VM, that idea is B's thread scheduler.

### How B or C is chosen

By measurement, in two experiments:

- **#76: memory between two worker VMs.**
  - Is shared memory coherent across VMs, including atomics and memory
    ordering?
  - Does a copy-on-write snapshot, handed from one worker to another,
    work, and what does it cost?

  C needs both.
- **#77: the cost of a coordinator.** The latency (median, p95, p99) and the
  throughput under contention of pipe, futex and bare message round trips
  through a coordinator, compared with the same operations in one process.

If either experiment rules C out, budwood goes with B. If both succeed, the
figures and the value of crash isolation decide. This record is then
updated with the results and the choice.

### Guardrails

- **No distributed protocol in advance.** Object interfaces and ownership
  come first. Transport between processes is added only where an object is
  actually shared, and only if C is chosen.
- **A process's own operations stay direct.** Private memory, private
  futexes and file I/O never pay for sharing that does not happen.

## Results

Measured on an Apple M3 Max (10 performance and 4 efficiency cores) with
macOS 27.

### #76: memory between two worker VMs

C's memory needs hold: every check passed. The experiment is
`experiments/vm-memory`: run it with `cargo run --release -p vm-memory`. A
coordinator starts two workers with `posix_spawn`, each with its own VM, and
they run guest code at EL1 with the MMU on: Normal, inner-shareable memory,
as a Linux process's is.

**Shared memory.** One shared memory object (`shm_open`) is mapped into both
VMs.

| Check | Result |
|---|---|
| Writes in one VM are seen in the other, and by the host | yes |
| Increments with LSE atomics (`stadd`), 10 million per VM at once | none lost |
| Increments with exclusives (`ldxr`/`stxr`), the same | none lost |
| Control: plain `ldr`/`str` increments, the same | about half lost, so the VMs really ran at once |
| Message passing ordered only by `stlr`/`ldar`, 1 million messages | none out of order; 81 ns per round trip between VMs |
| A read-only mapping in one VM, read-write in the other | the store traps (stage-2 data abort) and changes nothing |
| A mapping without execute permission | jumping there traps (stage-2 instruction abort) |
| An executable mapping of code another process wrote | runs, after `ic ialluis` |
| 1 GiB touched in both VMs, then unmapped from each | first unmap frees nothing; the last frees it all |

**Copy-on-write hand-off, as `fork` needs.** Worker 1 fills its private guest
memory and makes a snapshot with `mach_make_memory_entry_64` and
`MAP_MEM_VM_COPY`. It sends the snapshot to the coordinator in a Mach
message, and the coordinator passes it to a new worker it starts. The new
worker maps it with `mach_vm_map` and `hv_vm_map`. Worker 1 then overwrites
everything, and so does the new worker. Neither sees the other's writes.

| Memory, all touched | Snapshot | Map in the new worker | New worker reads it all | Parent touches it at first | Parent rewrites it after the snapshot |
|---|---|---|---|---|---|
| 64 MiB | 1.4 ms | 0.01 ms | 7.8 ms | 6.6 ms | 15.7 ms |
| 512 MiB | 18 ms | 0.01 ms | 62 ms | 52 ms | 166 ms |
| 2 GiB | 78 ms | 0.03 ms | 238 ms | 329 ms | 935 ms |

- **Snapshotting costs about 38 ms per GiB touched.** That is the same order
  as destroying and recreating the VM around a host `fork`, about 20 ms for
  512 MiB (#6), without the crashes.
- **Mapping is lazy.** Each page costs a fault on first use instead: about
  1.8 µs for a read in the new worker, and 7 µs for a write in the parent,
  which copies the page.
- **A `fork` followed by `exec`, Zygote's pattern, pays only for the pages
  touched before the `exec`.**

**Ports.** The new worker inherits the snapshot through
`mach_ports_register`. That is an old interface, limited to three ports, but
enough here. A production design would send it to the worker in a Mach
message instead, as worker 1 sends it to the coordinator.

### #77: the cost of a coordinator

C works, at a cost. One hop through a coordinator costs about as much as
waking a sleeping thread. A Binder-style call takes about 2.5 times as long
as in one process, and about 3 times as long under load. Spinning before
sleeping brings the median back to in-process figures, but costs CPU and
long tails. The benchmark is `experiments/coordinator-cost`: run it with
`cargo run --release -p coordinator-cost`.

**What it measures.** A coordinator holds pipes and futexes, behind a lock
for each object. Clients in worker processes call it, each through its own
channel:

- a Unix stream socket;
- a shared-memory slot, where each side sleeps at once
  (`os_sync_wait_on_address`, shared);
- the same slot, but spinning for up to 50 µs before sleeping.

The baseline is the same objects called in one process, as design B would.
Figures are the median, with p99 in brackets, over 20,000 rounds after
2,000 warm-up rounds.

| Operation | In one process | Unix socket | Shared memory, sleep | Shared memory, spin |
|---|---|---|---|---|
| Bare round trip | 0.04 µs | 4.7 µs (11) | 6–7 µs (11–13) | 0.1 µs (0.2–0.8) |
| Pipe ping-pong, 1 B | 5.0 µs (10) | 24 µs (43) | 23 µs (44) | 6.2 µs (13) |
| Pipe ping-pong, 4 KiB | 11 µs (18) | 33 µs (54) | 32 µs (52) | 13 µs (24) |
| Pipe ping-pong, 64 KiB | 119 µs (135) | 316 µs (425) | 149 µs (182) | 143 µs (167) |
| Futex ping-pong | 4.9 µs (9–15) | 23 µs (42–45) | 23–31 µs (46–104) | 5.7 µs (12–20) |
| Binder-style call, 1 caller | 6.8–7.0 µs (11–16) | 17–18 µs (32–47) | 16–22 µs (33–43) | 5.0–5.9 µs (12–13) |
| Binder-style calls, 8 threads in 4 workers | 15–17 µs (25–31) | 48–49 µs (67–71) | 47–48 µs (123–131) | 19–21 µs (49–62) |
| Binder-style calls, 32 threads in 4 workers | 48–54 µs (360–620) | 162–166 µs (213–275) | 131–140 µs (680–850) | 16–18 µs (400–510) |

Each pipe and futex ping-pong round is two operations by each side, and
each operation is a round trip through the coordinator. A Binder-style call
is one `WriteRead` round trip by the caller, as `BINDER_WRITE_READ` sends a
call and waits for the answer. The callee answers with another. That makes
four hops: caller to coordinator, coordinator to callee, callee to
coordinator, coordinator to caller.

**Throughput under load.** With 32 threads, calls in one process reach
about 200,000 a second, and through the coordinator about 90,000–99,000.
Spinning reaches 190,000–210,000, while burning CPU on 64 threads.

**Against Android's tolerance.** Binder calls take tens of microseconds on
a device. Through a coordinator, one call takes 17 µs, and 48 µs with 8
threads calling at once. Both are within that range, at about 3 times the
in-process figures. With 32 threads it takes 130–170 µs, beyond it, where
one process takes about 50 µs.

**Large data belongs in shared memory.** A socket copies 64 KiB through
the kernel twice each way, which takes 2.7 times as long. Through shared
memory it takes 1.2 times as long, as Binder's own mapped buffers avoid
copies.

### #90: vCPU limit and reuse cost for one VM

Design B shares one VM across every guest process, and Android runs over a
thousand threads. Measuring the VM's vCPU cap and lifecycle cost with
`cargo bench -p hvf --bench vcpu` (Apple M3 Max, 10 performance and 4
efficiency cores, macOS 27.0.1; 2,000 rounds after 200 warm-up rounds):

- **`hv_vm_get_max_vcpu_count` returns 64**, and creating vCPUs on separate
  host threads succeeds for **64** and fails on the 65th with
  `HV_NO_RESOURCES`.
- **Slots recycle immediately.** Dropping one vCPU lets another thread
  create its replacement right away.
- **Reusing a vCPU is over 10 times faster than creating and destroying
  one.**

| Operation | Median | p99 |
|---|---|---|
| `hv_vcpu_create` | 7.5–10 µs | 15–19 µs |
| `hv_vcpu_destroy` | 4.6–5.9 µs | 12–13 µs |
| `create + destroy` | 12–16 µs | 24–28 µs |
| `create + first run + destroy` (`hvc #0`) | 13–14 µs | 24–29 µs |
| Reused vCPU: save core (38 regs: `X0`–`X30`, `FPCR`, `FPSR`, `SP_EL0`, `ELR_EL1`, `SPSR_EL1`, `TPIDR_EL0`, `TTBR0_EL1`) | 0.29–0.33 µs | 0.38–0.42 µs |
| Reused vCPU: restore core (38 regs) | 0.25–0.29 µs | 0.33–0.42 µs |
| Reused vCPU: save SIMD (`V0`–`V31`) | 0.21 µs | 0.25–0.29 µs |
| Reused vCPU: restore SIMD (`V0`–`V31`) | 0.17 µs | 0.21–0.25 µs |
| Reused vCPU: full save + restore (all 70 regs) | 0.92–1.04 µs | 1.04–1.38 µs |
| Warm `hvc` run | 0.83–0.88 µs | 0.96–1.12 µs |

Three conclusions for the scheduler (#37):

- **Threads must share vCPUs.** 64 is well below Android's thread count, so
  a guest thread can hold a vCPU only while running guest code, not while
  blocked in a system call.
- **Keep persistent vCPUs on a fixed pool of host worker threads.** Because
  Hypervisor.framework binds each vCPU to its creating host thread, a
  guest-thread-per-host-thread design would pay `create + boot shim +
  destroy` (~13–14 µs plus shim setup) on every block/wake cycle. A pool of
  worker threads (at most `min(available_parallelism, max_vcpu_count)` so
  the host is not oversubscribed) keeps its vCPUs booted and switches
  between runnable guest threads in ~1 µs, with zero register traffic when
  the same guest thread stays on its vCPU.
- **Switch SIMD registers unconditionally.** Saving and restoring all 32
  vector registers takes ~0.38 µs total, less than one guest exception
  round trip (~0.82 µs), so lazy FP/SIMD trapping through `CPACR_EL1` would
  cost more than it saves.

## The choice

**Design B: one VM for every guest process.** Both experiments showed C
can work, so the figures and the value of isolation decided:

- **Binder dominates Android, and C makes it slower.** A coordinator makes
  each operation on a shared object 2.5 to 3 times slower than in one
  process. Binder-style calls with 32 threads go beyond Android's tolerance
  (130–170 µs against about 50 µs). Spinning to avoid that burns CPU and
  leaves long tails.
- **C needs much more machinery.** It would need a protocol for every
  shared object, memory snapshots handed between processes on every `fork`
  (about 38 ms per GiB touched), and Mach ports passed between workers.
- **B needs little that is not needed anyway.** An address space per
  process, with its own ASID, extends the page tables budwood already
  builds, and the thread scheduler B needs is #37.

What B gives up, accepted:

- **No crash isolation between guest processes.** A fault in budwood ends
  them all, as a kernel bug would on Linux.
- **macOS shows one process for all of them.**
- **One VM's 64 vCPUs serve all guest threads.** The scheduler (#37)
  multiplexes them.

The kernel split (#75) keeps C open: if isolation comes to matter more,
the process table and shared objects already stand apart from how
processes run.

## Consequences

- #75 came before `fork` (#6). It was a refactor with no behaviour change,
  checked by the existing tests and mutation testing.
- `fork` (#6) copies an address space copy-on-write inside budwood: new
  page tables with a new ASID in the same VM, sharing pages until either
  side writes. `execve` replaces a process's image in place, and `wait4`
  and exit statuses live in the kernel's process table.
- Guest threads of every process share a pool of persistent vCPUs owned by
  host worker threads, scheduled by budwood (#37, #90): a thread takes a
  vCPU only while running guest code, saving and restoring its registers
  (~1 µs) instead of creating and destroying a vCPU (~13–14 µs), and
  switching between processes switches `TTBR0_EL1` and the ASID.
- The experiments stay in `experiments/` as the record of how the choice
  was made, built and tested with the rest.
