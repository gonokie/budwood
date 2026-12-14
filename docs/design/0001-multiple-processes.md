# 1. Multiple processes

- **Status:** accepted in part. The principle and the refactor are decided;
  the execution design (B or C) waits on #77. #76 found that C's memory
  needs hold (see [Results](#results)).
- **Date:** 2026-12-13
- **Issues:** #6 (multiple processes), #75 (refactor), #76 and #77
  (experiments)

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

## Consequences

- #75 comes before `fork` (#6). It is a refactor with no behaviour change,
  checked by the existing tests and mutation testing.
- Until the experiments report, `fork` work is limited to what B and C
  share:
  - copying an address space copy-on-write inside budwood;
  - `execve`, which replaces a process's image in place;
  - `wait4` and process exit statuses, in the kernel's process table.
- The README's "gives each Linux program a Hypervisor.framework VM of its
  own" stays true under C, and changes under B. It is revised when the
  choice is made.
