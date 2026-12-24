# How it works

## Why a hypervisor and no kernel

Android's userspace collides with macOS in four ways that cannot be patched
around in a native process:

| Linux/Android needs | macOS native process |
|---|---|
| Memory below 4 GiB (ART's compressed references) | `__PAGEZERO` reserves it; shrinking it gets the process killed |
| `TPIDR_EL0` as the thread pointer | The kernel resets it on context switch |
| `x18` (shadow call stack) | Reserved by the platform ABI |
| `svc #0` with Linux numbers | Traps into XNU |

Inside a VM, the program runs at EL0 with its own stage-1 page tables, so it
owns the whole 48-bit address space and every register.

```mermaid
flowchart TB
    subgraph proc["One macOS process: budwood"]
        direction TB
        subgraph vm["A Hypervisor.framework VM, with no kernel inside"]
            direction LR
            prog["<b>EL0: guest processes</b><br/>unmodified AArch64 Linux or Android code<br/>(separate ASID-tagged stage-1 page tables)"]
            shim["<b>EL1: the shim</b><br/>exception vectors forward to EL2 + TLB/I-cache flush"]
            prog -- "system calls, faults" --> shim
        end
        subgraph host["Persistent vCPU worker pool (M:N scheduler)"]
            direction LR
            exits["<b>Scheduler & exit loop</b><br/>crates/budwood"]
            lx["<b>Linux personality</b><br/>crates/lx: kernel, processes, memory,<br/>signals, files, sockets, futexes"]
            exits --> lx
        end
        shim -- "hvc exits to the host" --> exits
        exits -- "registers, resume" --> vm
    end
    lx --> macos["macOS: files, sockets, clocks, threads"]
```
 A small EL1 shim forwards each exception to the host, where Rust code
implements the Linux system call ABI. Multiple guest processes share the VM's
guest RAM and stage-2 windows while isolating virtual memory via separate
16-bit ASID-tagged stage-1 page tables (see
[`docs/design/0001-multiple-processes.md`](design/0001-multiple-processes.md)).
Guest threads are multiplexed M:N onto a pool of persistent vCPU workers so
sleeping threads hold no vCPUs. The design follows
[gVisor's KVM platform](https://gvisor.dev/docs/architecture_guide/platforms/),
[noah](https://github.com/linux-noah/noah),
[elfuse](https://github.com/sysprog21/elfuse) and
[hyper-linux](https://github.com/zw3rk/hyper-linux).

## Layout

| Crate | What it holds |
|---|---|
| `crates/hvf` | Safe bindings to Hypervisor.framework (VM, stage-2 memory, vCPUs) |
| `crates/lx` | The Linux personality: kernel process tree, ASID/PID allocators, guest RAM, page tables, VMAs, ELF loader, initial stack, exception classification, system calls. It never calls the hypervisor, so it is unit-tested and mutation-tested on its own |
| `crates/budwood` | The EL1 shim, M:N vCPU worker scheduler, exit loop, Android property/logd support, and the CLI |

## How a system call works

```mermaid
sequenceDiagram
    participant P as Program (EL0)
    participant S as Shim (EL1)
    participant H as Host thread
    participant L as crates/lx
    P->>S: svc: number in x8, arguments in x0 to x5
    S->>H: hvc stops the vCPU
    H->>L: ESR_EL1 and the registers
    Note over L: runs the call under the process lock, which a sleeping call releases
    L-->>H: result
    H->>S: writes x0, resumes the vCPU
    S->>P: eret, just past the svc
```

1. The guest executes `svc #0` at EL0. The exception goes to the shim's vector, `hvc #8; eret`.
2. The `hvc` exits to the host. The host reads `ESR_EL1` and `x8`/`x0`–`x5`, runs the call, and writes `x0`.
3. The vCPU resumes at `eret` and is back in the program. Nothing else in the guest is saved or restored.

If the host removed or weakened a mapping, it resumes the vCPU at a flush
routine instead, which invalidates the TLB and I-cache before the `eret`.

## Measured cost (M3 Max)

| | Time |
|---|---|
| Start a static program and run it to exit, VM included | ~6 ms |
| Native macOS `getppid` | ~78 ns |
| Guest `getppid` round trip | ~0.82 µs |
| Guest demand-paging fault | ~1.26 µs |

Run `cargo bench -p budwood` to measure on your machine.
