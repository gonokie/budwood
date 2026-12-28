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
owns the whole 39-bit address space, as large as on a phone, and every register.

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
| `crates/budwood` | The EL1 shim, M:N vCPU worker scheduler, exit loop, what stands in for a phone's daemons and hardware (compositor, input, sound, network and others), the windows, and the CLI |
| `crates/vulkan` | The Vulkan driver Android loads, which passes its calls to the Mac |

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

## How an Android app gets a window

Android's own framework runs unmodified: Zygote, `system_server` and the apps are
guest processes in one VM. budwood stands in for what is below them.

```mermaid
flowchart LR
    subgraph android["One hidden budwood: one Android"]
        direction TB
        apps["<b>Apps</b><br/>guest processes"]
        fw["<b>Android's framework</b><br/>Zygote, system_server"]
        comp["<b>budwood's compositor</b><br/>one display for each app"]
        apps <-- "Binder" --> fw
        apps -- "layers" --> comp
        fw -- "transactions" --> comp
    end
    w1["<b>Clock (Android)</b><br/>a Mac app"]
    w2["<b>Settings (Android)</b><br/>a Mac app"]
    comp -- "pictures, in shared memory" --> w1
    comp -- "pictures, in shared memory" --> w2
    w1 -- "touches, keys, size" --> android
    w2 -- "touches, keys, size" --> android
```

- **A display for each app.** Android takes each window for a screen that is
  plugged in. The display comes with the window, has its size, and goes with it.
  If an app wants a wide screen, Android turns the display, and the window takes
  that shape.
- **One Android for all.** Each Mac app is a process of its own, with a window
  and a place in the Dock. The first starts a hidden budwood that runs Android,
  and all of them speak to that one over a socket.
- **Drawing on the Mac's GPU.** Apps draw with Vulkan, or with OpenGL ES on top
  of it. budwood's driver passes that to MoltenVK, and so to Metal. Pictures are
  shared with the windows, not copied.

The design records say more about [processes](design/0001-multiple-processes.md),
[graphics](design/0002-vulkan.md) and [networking](design/0003-networking.md).

## Measured cost (M3 Max)

| | Time |
|---|---|
| Start a static program and run it to exit, VM included | ~6 ms |
| Native macOS `getppid` | ~78 ns |
| Guest `getppid` round trip | ~0.82 µs |
| Guest demand-paging fault | ~1.26 µs |

Run `cargo bench -p budwood` to measure on your machine.
