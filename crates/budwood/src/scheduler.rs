//! M:N scheduler and shared deadline/preemption timer for guest threads.
//!
//! Guest threads are lightweight register contexts ([`ThreadContext`])
//! multiplexed onto a pool of persistent vCPU worker threads (at most
//! `min(available_parallelism, Vm::max_vcpu_count)`). A blocked thread parks
//! its context inside its [`Waiter`]'s completion callback rather than
//! occupying a vCPU or host thread; when woken or timed out, the callback
//! returns it to the runnable queue.
//!
//! A thread of real time (`SCHED_FIFO`), as Android's mixer for sound that must
//! not be late, goes before all others, and has a vCPU taken from one of them
//! if none is free. It is trusted no further than its turn: one that uses all
//! of it waits like any other.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hvf::{VcpuHandle, Vm};
use lx::process::{Process, Tid};
use lx::sigframe::UserRegs;
use lx::syscall::Block;
use lx::wait::{WaitEnd, Waiter};

/// How long a running thread keeps its vCPU before another runnable thread
/// waiting in the queue can preempt it.
const PREEMPT_QUANTUM: Duration = Duration::from_millis(5);

/// Saved EL0 state of a guest thread when it is not loaded on a vCPU.
#[derive(Debug)]
pub(crate) struct ThreadContext {
    pub(crate) pid: u32,
    pub(crate) tid: Tid,
    pub(crate) exec_gen: u64,
    pub(crate) process: Arc<Mutex<Process>>,
    pub(crate) regs: Box<UserRegs>,
    pub(crate) tpidr_el0: u64,
    /// Whether it goes before those that are not.
    pub(crate) urgent: bool,
}

/// Work a worker thread pops from the runnable queue.
#[derive(Debug)]
pub(crate) enum Ready {
    /// Ready to run guest code (newly spawned, preempted, or already resumed).
    Run(ThreadContext),
    /// Woken from a blocking syscall; finish `block` before resuming.
    FinishSyscall {
        ctx: ThreadContext,
        block: Block,
        end: WaitEnd,
        arg0: u64,
        call: Option<String>,
    },
    /// Woken from a `userfaultfd` page wait; clear the wait before resuming.
    FinishPageWait { ctx: ThreadContext },
}

impl Ready {
    fn context(&self) -> &ThreadContext {
        match self {
            Self::Run(ctx) | Self::FinishSyscall { ctx, .. } | Self::FinishPageWait { ctx } => ctx,
        }
    }

    fn pid(&self) -> u32 {
        self.context().pid
    }

    fn tid(&self) -> Tid {
        self.context().tid
    }

    fn is_urgent(&self) -> bool {
        self.context().urgent
    }
}

/// A guest thread currently loaded on a worker's vCPU.
struct RunningSlot {
    pid: u32,
    handle: VcpuHandle,
    started_at: Instant,
    preempted: bool,
    urgent: bool,
    /// Incremented whenever the worker exits `vcpu.run()` while a `membarrier`
    /// caller is waiting for peers to pass through EL2.
    sync_seq: u64,
}

struct SchedState {
    /// The urgent ones first.
    runnable: VecDeque<Ready>,
    /// How many workers wait for one.
    idle: usize,
    running: HashMap<Tid, RunningSlot>,
    /// Processes whose exit has been initiated: queued/woken threads drop cleanly.
    dead_processes: HashSet<u32>,
    /// Processes paused by a job-control stop signal, holding their parked threads
    /// until `SIGCONT` (or `SIGKILL`).
    stopped_processes: HashMap<u32, Vec<Ready>>,
    /// All live worker vCPUs, so [`Scheduler::stop`] can kick every one while
    /// holding the lock that prevents them from being destroyed.
    workers: Vec<VcpuHandle>,
    /// Unclaimed worker slot indices (`1..max_workers`); slot 0 belongs to the
    /// main worker.
    free_worker_slots: Vec<usize>,
    /// Hard cap on worker threads (`<= Vm::max_vcpu_count()`).
    max_workers: usize,
    /// Guest threads not yet exited (running + runnable + blocked).
    live_threads: usize,
    /// Pending waiter deadlines keyed by `(when, seq)` for uniqueness.
    deadlines: BTreeMap<(Instant, u64), Arc<Waiter>>,
    next_seq: u64,
    stopping: bool,
}

impl SchedState {
    /// Puts `ready` in the queue: at its end, or after the last urgent one if
    /// it is urgent.
    fn queue(&mut self, ready: Ready) {
        if ready.is_urgent() {
            let after = self.urgent();
            self.runnable.insert(after, ready);
        } else {
            self.runnable.push_back(ready);
        }
    }

    /// How many urgent threads wait.
    fn urgent(&self) -> usize {
        let urgent = |ready: &&Ready| ready.is_urgent();
        self.runnable.iter().take_while(urgent).count()
    }

    /// The running threads that are to give up their vCPU by `now`, which are
    /// then marked: those that used their turn, and as many more, the longest
    /// running first, as urgent ones wait with no worker free.
    fn preempt(&mut self, now: Instant) -> Vec<VcpuHandle> {
        if self.runnable.is_empty() {
            return Vec::new();
        }
        let mut urgent = self.urgent().saturating_sub(self.idle);
        let mut slots: Vec<_> = self.running.values_mut().collect();
        slots.sort_by_key(|slot| slot.started_at);
        // Those on their way out make room already.
        urgent = urgent.saturating_sub(slots.iter().filter(|slot| slot.preempted).count());
        let mut handles = Vec::new();
        for slot in slots.into_iter().filter(|slot| !slot.preempted) {
            let used = now.saturating_duration_since(slot.started_at) >= PREEMPT_QUANTUM;
            if used || urgent > 0 && !slot.urgent {
                urgent = urgent.saturating_sub(1);
                slot.preempted = true;
                handles.push(slot.handle);
            }
        }
        handles
    }
}

/// Decrements `barrier_waiters` on drop so `ack_exit` / `end_running` return
/// to the fast path once a barrier wait finishes or unwinds.
struct BarrierWaiterGuard<'a>(&'a AtomicUsize);

impl Drop for BarrierWaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Coordinates runnable guest threads, running vCPUs, and waiter deadlines.
pub(crate) struct Scheduler {
    state: Mutex<SchedState>,
    wake_worker: Condvar,
    wake_timer: Condvar,
    wake_barrier: Condvar,
    barrier_waiters: AtomicUsize,
    stopping: AtomicBool,
}

impl Scheduler {
    /// Creates a scheduler whose worker pool grows up to `max_workers`
    /// (always at least 1), with slot 0 already claimed by the main worker.
    pub(crate) fn new(max_workers: usize) -> Arc<Self> {
        let max_workers = max_workers.max(1);
        Arc::new(Self {
            state: Mutex::new(SchedState {
                runnable: VecDeque::new(),
                idle: 0,
                running: HashMap::new(),
                dead_processes: HashSet::new(),
                stopped_processes: HashMap::new(),
                workers: Vec::new(),
                free_worker_slots: (1..max_workers).rev().collect(),
                max_workers,
                live_threads: 0,
                deadlines: BTreeMap::new(),
                next_seq: 0,
                stopping: false,
            }),
            wake_worker: Condvar::new(),
            wake_timer: Condvar::new(),
            wake_barrier: Condvar::new(),
            barrier_waiters: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        })
    }

    fn lock(&self) -> MutexGuard<'_, SchedState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the program is ending.
    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Registers a worker's booted vCPU so [`Scheduler::stop`] can exit it.
    pub(crate) fn register_worker(&self, handle: VcpuHandle) {
        self.lock().workers.push(handle);
    }

    /// Unregisters a worker's vCPU before it is dropped.
    pub(crate) fn unregister_worker(&self, handle: VcpuHandle) {
        self.lock().workers.retain(|&h| h != handle);
    }

    /// Claims a unique worker slot index (`1..max_workers`) if the pool has not
    /// reached `max_workers` and there are more live guest threads than
    /// workers.
    pub(crate) fn try_claim_worker_slot(&self) -> Option<usize> {
        let mut state = self.lock();
        let spawned_workers = state.max_workers - state.free_worker_slots.len();
        if state.stopping || state.live_threads <= spawned_workers {
            return None;
        }
        state.free_worker_slots.pop()
    }

    /// Returns a claimed worker slot if spawning the host thread failed.
    pub(crate) fn release_worker_slot(&self, slot: usize) {
        self.lock().free_worker_slots.push(slot);
    }

    /// Adds a newly created guest thread to the live count and runnable queue.
    pub(crate) fn add_thread(&self, ready: Ready) {
        let mut state = self.lock();
        if state.stopping {
            return;
        }
        state.live_threads += 1;
        state.queue(ready);
        self.wake_worker.notify_one();
        if !state.running.is_empty() {
            self.wake_timer.notify_one();
        }
    }

    /// Pushes an existing guest thread back onto the runnable queue, or parks
    /// it if its process is currently stopped by job control.
    pub(crate) fn enqueue(&self, ready: Ready) {
        let mut state = self.lock();
        if state.stopping {
            return;
        }
        let pid = ready.pid();
        if state.dead_processes.contains(&pid) {
            state.live_threads = state.live_threads.saturating_sub(1);
            if state.live_threads == 0 {
                self.wake_worker.notify_all();
                self.wake_timer.notify_all();
            }
            return;
        }
        if let Some(parked) = state.stopped_processes.get_mut(&pid) {
            parked.push(ready);
            return;
        }
        state.queue(ready);
        self.wake_worker.notify_one();
        if !state.running.is_empty() {
            self.wake_timer.notify_one();
        }
    }

    /// Whether process `pid` has exited and its remaining threads should stop.
    pub(crate) fn is_process_dead(&self, pid: u32) -> bool {
        self.lock().dead_processes.contains(&pid)
    }

    /// Whether process `pid` is currently paused by a job-control stop signal.
    pub(crate) fn is_process_stopped(&self, pid: u32) -> bool {
        self.lock().stopped_processes.contains_key(&pid)
    }

    /// Pauses process `pid`, moving its queued runnable threads into the
    /// stopped bucket and waiting until every running vCPU of `pid` (except
    /// `caller`) has exited and parked.
    pub(crate) fn stop_job(
        &self,
        vm: &Vm,
        pid: u32,
        caller: Option<Tid>,
    ) -> Result<(), hvf::Error> {
        let _guard = self.enter_barrier_wait();
        let mut state = self.lock();
        if state.stopping || state.dead_processes.contains(&pid) {
            return Ok(());
        }
        let mut moved = Vec::new();
        let mut kept = VecDeque::with_capacity(state.runnable.len());
        while let Some(ready) = state.runnable.pop_front() {
            if ready.pid() == pid {
                moved.push(ready);
            } else {
                kept.push_back(ready);
            }
        }
        state.runnable = kept;
        state
            .stopped_processes
            .entry(pid)
            .or_default()
            .extend(moved);
        self.drain_running(state, vm, pid, caller)
    }

    /// Resumes process `pid` after `SIGCONT`, returning every parked thread to
    /// the runnable queue.
    pub(crate) fn continue_job(&self, pid: u32) {
        let mut state = self.lock();
        if state.stopping {
            return;
        }
        let Some(parked) = state.stopped_processes.remove(&pid) else {
            return;
        };
        if parked.is_empty() {
            return;
        }
        for ready in parked {
            state.queue(ready);
        }
        self.wake_worker.notify_all();
        if !state.running.is_empty() {
            self.wake_timer.notify_one();
        }
    }

    /// Marks process `pid` as dead, drops its queued and stopped threads, and
    /// kicks every running vCPU executing a thread of `pid`.
    pub(crate) fn stop_process(
        &self,
        vm: &Vm,
        pid: u32,
        caller: Option<Tid>,
    ) -> Result<(), hvf::Error> {
        let mut state = self.lock();
        state.dead_processes.insert(pid);
        let stopped_dropped = state
            .stopped_processes
            .remove(&pid)
            .map_or(0, |parked| parked.len());
        let before = state.runnable.len();
        state.runnable.retain(|ready| ready.pid() != pid);
        let dropped = (before - state.runnable.len()) + stopped_dropped;
        state.live_threads = state.live_threads.saturating_sub(dropped);
        let handles: Vec<VcpuHandle> = state
            .running
            .iter()
            .filter(|&(&tid, slot)| slot.pid == pid && Some(tid) != caller)
            .map(|(_, slot)| slot.handle)
            .collect();
        let result = if handles.is_empty() {
            Ok(())
        } else {
            vm.exit_vcpus(&handles)
        };
        if state.live_threads == 0 {
            self.wake_worker.notify_all();
            self.wake_timer.notify_all();
        }
        self.wake_barrier.notify_all();
        result
    }

    fn enter_barrier_wait(&self) -> BarrierWaiterGuard<'_> {
        self.barrier_waiters.fetch_add(1, Ordering::SeqCst);
        BarrierWaiterGuard(&self.barrier_waiters)
    }

    /// Kicks every running vCPU of `pid` (except `exclude`) and waits until
    /// none remains loaded on a vCPU. Caller must hold a [`BarrierWaiterGuard`].
    fn drain_running(
        &self,
        mut state: MutexGuard<'_, SchedState>,
        vm: &Vm,
        pid: u32,
        exclude: Option<Tid>,
    ) -> Result<(), hvf::Error> {
        loop {
            if state.stopping {
                return Ok(());
            }
            let handles: Vec<VcpuHandle> = state
                .running
                .iter()
                .filter(|&(&tid, slot)| slot.pid == pid && Some(tid) != exclude)
                .map(|(_, slot)| slot.handle)
                .collect();
            if handles.is_empty() {
                return Ok(());
            }
            vm.exit_vcpus(&handles)?;
            state = self
                .wake_barrier
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stops every sibling thread of `pid` except `survivor` (for `execve`) and
    /// waits until no sibling remains loaded on a vCPU.
    pub(crate) fn stop_other_threads(
        &self,
        vm: &Vm,
        pid: u32,
        survivor: Tid,
    ) -> Result<(), hvf::Error> {
        let _guard = self.enter_barrier_wait();

        let mut state = self.lock();
        let before = state.runnable.len();
        state
            .runnable
            .retain(|ready| ready.pid() != pid || ready.tid() == survivor);
        let dropped = before - state.runnable.len();
        state.live_threads = state.live_threads.saturating_sub(dropped);
        self.drain_running(state, vm, pid, Some(survivor))
    }

    /// Records that a guest thread has exited.
    pub(crate) fn finish_thread(&self) {
        let mut state = self.lock();
        state.live_threads = state.live_threads.saturating_sub(1);
        if state.live_threads == 0 {
            self.wake_worker.notify_all();
            self.wake_timer.notify_all();
        }
    }

    /// Waits for the next runnable guest thread, or returns `None` when the
    /// program is stopping or every guest thread has exited.
    pub(crate) fn next_ready(&self) -> Option<Ready> {
        let mut state = self.lock();
        loop {
            if state.stopping {
                return None;
            }
            if let Some(ready) = state.runnable.pop_front() {
                return Some(ready);
            }
            if state.live_threads == 0 {
                return None;
            }
            state.idle += 1;
            state = self
                .wake_worker
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
            state.idle -= 1;
        }
    }

    /// Marks `tid` (belonging to process `pid`) as currently executing on
    /// `handle` (called before checking pending signals so no kick is missed).
    pub(crate) fn begin_running(&self, pid: u32, tid: Tid, urgent: bool, handle: VcpuHandle) {
        let mut state = self.lock();
        state.running.insert(
            tid,
            RunningSlot {
                pid,
                handle,
                started_at: Instant::now(),
                preempted: false,
                urgent,
                sync_seq: 0,
            },
        );
        if !state.runnable.is_empty() {
            self.wake_timer.notify_one();
        }
    }

    /// Marks `tid` as no longer executing on a vCPU.
    pub(crate) fn end_running(&self, tid: Tid) {
        self.lock().running.remove(&tid);
        if self.barrier_waiters.load(Ordering::SeqCst) > 0 {
            self.wake_barrier.notify_all();
        }
    }

    /// Records that `tid` has just exited `vcpu.run()` to EL2, satisfying any
    /// in-flight [`Scheduler::membarrier`]. Fast-paths to a single atomic load
    /// when no barrier is waiting.
    pub(crate) fn ack_exit(&self, tid: Tid) {
        if self.barrier_waiters.load(Ordering::SeqCst) == 0 {
            return;
        }
        let mut state = self.lock();
        if let Some(slot) = state.running.get_mut(&tid) {
            slot.sync_seq = slot.sync_seq.wrapping_add(1);
        }
        self.wake_barrier.notify_all();
    }

    /// Forces every other currently running vCPU of process `pid` through an
    /// EL2 exit (which provides both memory ordering and AArch64 context
    /// synchronization on exit and subsequent `eret`) and waits until all of
    /// them have exited.
    pub(crate) fn membarrier(&self, vm: &Vm, pid: u32, caller: Tid) -> Result<(), hvf::Error> {
        let _guard = self.enter_barrier_wait();

        let mut state = self.lock();
        if state.stopping {
            return Ok(());
        }
        let mut targets = Vec::new();
        let mut handles = Vec::new();
        for (&tid, slot) in &state.running {
            if slot.pid == pid && tid != caller {
                targets.push((tid, slot.sync_seq));
                handles.push(slot.handle);
            }
        }
        if handles.is_empty() {
            return Ok(());
        }
        // Holding `state` keeps every registered vCPU alive during the kick.
        vm.exit_vcpus(&handles)?;
        while !state.stopping
            && targets.iter().any(|&(tid, seq)| {
                state
                    .running
                    .get(&tid)
                    .is_some_and(|slot| slot.sync_seq == seq)
            })
        {
            state = self
                .wake_barrier
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        Ok(())
    }

    /// Whether any thread waits for a vCPU.
    pub(crate) fn has_waiting(&self) -> bool {
        !self.lock().runnable.is_empty()
    }

    /// Returns whether `tid` should yield its vCPU to another runnable thread,
    /// resetting its preemption flag if it stays on the vCPU.
    pub(crate) fn should_yield(&self, tid: Tid) -> bool {
        let mut state = self.lock();
        let has_waiting = !state.runnable.is_empty();
        if let Some(slot) = state.running.get_mut(&tid)
            && slot.preempted
        {
            slot.preempted = false;
            if has_waiting {
                return true;
            }
            slot.started_at = Instant::now();
        }
        false
    }

    /// Stops the vCPUs currently running any of `tids`.
    pub(crate) fn kick_threads(&self, vm: &Vm, tids: &[Tid]) -> Result<(), hvf::Error> {
        if tids.is_empty() {
            return Ok(());
        }
        let state = self.lock();
        let handles: Vec<VcpuHandle> = tids
            .iter()
            .filter_map(|t| state.running.get(t).map(|slot| slot.handle))
            .collect();
        if !handles.is_empty() {
            // Holding `state` keeps every registered vCPU alive during the call.
            vm.exit_vcpus(&handles)?;
        }
        Ok(())
    }

    /// Stops every worker and the timer thread.
    pub(crate) fn stop(&self, vm: &Vm) -> Result<(), hvf::Error> {
        self.stopping.store(true, Ordering::SeqCst);
        let mut state = self.lock();
        state.stopping = true;
        state.runnable.clear();
        state.deadlines.clear();
        let handles = state.workers.clone();
        let result = if handles.is_empty() {
            Ok(())
        } else {
            vm.exit_vcpus(&handles)
        };
        self.wake_worker.notify_all();
        self.wake_timer.notify_all();
        self.wake_barrier.notify_all();
        result
    }

    /// Schedules `waiter.timeout()` at `deadline` unless `waiter` ends first.
    pub(crate) fn register_deadline(&self, deadline: Instant, waiter: Arc<Waiter>) {
        if waiter.ended().is_some() {
            return;
        }
        let mut state = self.lock();
        if state.stopping {
            return;
        }
        let seq = state.next_seq;
        state.next_seq = seq.wrapping_add(1);
        let earlier = state
            .deadlines
            .first_key_value()
            .is_none_or(|((first, _), _)| deadline < *first);
        state.deadlines.insert((deadline, seq), waiter);
        if earlier {
            self.wake_timer.notify_one();
        }
    }

    /// Drives waiter deadlines and preempts long-running vCPUs whenever other
    /// guest threads are waiting in `runnable`.
    pub(crate) fn run_timer(&self, vm: &Vm) {
        loop {
            let expired = {
                let mut state = self.lock();
                if state.stopping || state.live_threads == 0 {
                    return;
                }
                let now = Instant::now();
                let mut due = Vec::new();
                while let Some((&(when, seq), _)) = state.deadlines.first_key_value() {
                    if when > now {
                        break;
                    }
                    if let Some(waiter) = state.deadlines.remove(&(when, seq)) {
                        due.push(waiter);
                    }
                }
                // Drop already-ended waiters at the head so we do not wake needlessly.
                while let Some((&key, waiter)) = state.deadlines.first_key_value() {
                    if waiter.ended().is_some() {
                        state.deadlines.remove(&key);
                    } else {
                        break;
                    }
                }
                let preempted = state.preempt(now);
                if !preempted.is_empty() {
                    // Best effort: the vCPU may exit on its own first.
                    let _ = vm.exit_vcpus(&preempted);
                }
                if !due.is_empty() {
                    due
                } else {
                    let next_deadline = state
                        .deadlines
                        .first_key_value()
                        .map(|(&(when, _), _)| when);
                    let next_preempt = if state.runnable.is_empty() {
                        None
                    } else {
                        state
                            .running
                            .values()
                            .filter(|slot| !slot.preempted)
                            .map(|slot| slot.started_at + PREEMPT_QUANTUM)
                            .min()
                    };
                    let wake_at = match (next_deadline, next_preempt) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    let _guard = match wake_at {
                        None => self
                            .wake_timer
                            .wait(state)
                            .unwrap_or_else(PoisonError::into_inner),
                        Some(at) => {
                            let wait = at.saturating_duration_since(Instant::now());
                            if wait.is_zero() {
                                continue;
                            }
                            self.wake_timer
                                .wait_timeout(state, wait)
                                .unwrap_or_else(PoisonError::into_inner)
                                .0
                        }
                    };
                    continue;
                }
            };
            // Invoke callbacks after releasing `self.state` so `on_end` can
            // enqueue woken threads without re-locking `self.state`.
            for waiter in expired {
                waiter.timeout();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_ctx(tid: Tid) -> ThreadContext {
        let kernel = lx::kernel::Kernel::new();
        let ram = Arc::new(lx::mem::GuestRam::new(lx::layout::RAM_IPA_BASE, 64 * 4096).unwrap());
        let mm = lx::mm::AddressSpace::new(ram).unwrap();
        let ids = lx::process::Identity {
            pid: tid,
            ppid: 1,
            uid: 0,
            gid: 0,
        };
        let proc = Process::new(
            &kernel,
            mm,
            ids,
            lx::fs::Root::new(std::path::Path::new("/")),
            b"/",
        )
        .unwrap();
        ThreadContext {
            pid: tid,
            tid,
            exec_gen: 0,
            process: Arc::new(Mutex::new(proc)),
            regs: Box::new(UserRegs::default()),
            tpidr_el0: 0,
            urgent: false,
        }
    }

    #[test]
    fn urgent_threads_go_first_in_their_own_order() {
        let sched = Scheduler::new(2);
        let thread = |tid, urgent| {
            Ready::Run(ThreadContext {
                urgent,
                ..dummy_ctx(tid)
            })
        };
        for (tid, urgent) in [(1, false), (2, true), (3, false), (4, true)] {
            sched.add_thread(thread(tid, urgent));
        }
        assert_eq!(sched.lock().urgent(), 2);
        let next = || sched.next_ready().unwrap().tid();
        assert_eq!([next(), next()], [2, 4]);
        // One that used its turn is queued as others are.
        sched.enqueue(thread(2, false));
        assert_eq!([next(), next(), next()], [1, 3, 2]);
    }

    #[test]
    fn worker_slots_cap_at_max_workers() {
        let sched = Scheduler::new(2);
        // Only 1 live thread and 1 worker already claimed: no second worker needed.
        sched.add_thread(Ready::Run(dummy_ctx(1)));
        assert_eq!(sched.try_claim_worker_slot(), None);

        // Second live thread claims slot 1; third thread hits cap of 2.
        sched.add_thread(Ready::Run(dummy_ctx(2)));
        assert_eq!(sched.try_claim_worker_slot(), Some(1));
        sched.add_thread(Ready::Run(dummy_ctx(3)));
        assert_eq!(sched.try_claim_worker_slot(), None);

        // Releasing a failed spawn makes slot 1 claimable again.
        sched.release_worker_slot(1);
        assert_eq!(sched.try_claim_worker_slot(), Some(1));
    }

    #[test]
    fn fifo_runnable_queue_and_exit_wake_workers() {
        let sched = Scheduler::new(4);
        sched.add_thread(Ready::Run(dummy_ctx(10)));
        sched.add_thread(Ready::Run(dummy_ctx(20)));
        match sched.next_ready() {
            Some(Ready::Run(ctx)) => assert_eq!(ctx.tid, 10),
            other => panic!("expected tid 10, got {other:?}"),
        }
        match sched.next_ready() {
            Some(Ready::Run(ctx)) => assert_eq!(ctx.tid, 20),
            other => panic!("expected tid 20, got {other:?}"),
        }
        sched.finish_thread();
        sched.finish_thread();
        assert!(sched.next_ready().is_none());
    }

    #[test]
    fn dead_process_threads_drop_on_enqueue() {
        let sched = Scheduler::new(2);
        let mut ctx1 = dummy_ctx(10);
        ctx1.pid = 10;
        let mut ctx2 = dummy_ctx(11);
        ctx2.pid = 10;
        sched.add_thread(Ready::Run(ctx1));
        sched.add_thread(Ready::Run(ctx2));
        // Pop ctx1, mark pid 10 dead, re-enqueue ctx1: both drop and live_threads reaches 0.
        let popped = sched.next_ready().unwrap();
        {
            let mut state = sched.lock();
            state.dead_processes.insert(10);
            let before = state.runnable.len();
            state.runnable.retain(|r| r.pid() != 10);
            state.live_threads -= before - state.runnable.len();
        }
        assert!(sched.is_process_dead(10));
        sched.enqueue(popped);
        assert!(sched.next_ready().is_none());
    }

    #[test]
    fn stopped_job_parks_and_resumes_on_continue() {
        let sched = Scheduler::new(2);
        let mut ctx1 = dummy_ctx(20);
        ctx1.pid = 20;
        let mut ctx2 = dummy_ctx(21);
        ctx2.pid = 20;
        sched.add_thread(Ready::Run(ctx1));
        sched.add_thread(Ready::Run(ctx2));
        let popped = sched.next_ready().unwrap();
        // Mark pid 20 stopped and park both threads via enqueue.
        sched.lock().stopped_processes.insert(20, Vec::new());
        assert!(sched.is_process_stopped(20));
        let second = sched.next_ready().unwrap();
        sched.enqueue(popped);
        sched.enqueue(second);
        // Continuing restores both threads to the runnable queue.
        sched.continue_job(20);
        assert!(!sched.is_process_stopped(20));
        assert!(sched.next_ready().is_some());
        assert!(sched.next_ready().is_some());
        sched.finish_thread();
        sched.finish_thread();
        assert!(sched.next_ready().is_none());
    }
}
