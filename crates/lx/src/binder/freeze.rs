//! Freezing a process, before its threads are stopped: calls to it are
//! refused, so that no caller waits for one that will not answer.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Context, Proc, State};
use crate::errno::Errno;
use crate::vendor::Later;

/// `BR_FROZEN_REPLY`: a call was refused, as its receiver is frozen.
pub const BR_FROZEN_REPLY: u32 = 0x7212;
/// `BR_TRANSACTION_PENDING_FROZEN`: a one-way call waits in a frozen process,
/// said in place of `BR_TRANSACTION_COMPLETE`.
pub const BR_TRANSACTION_PENDING_FROZEN: u32 = 0x7214;

/// How often calls still under way are looked at, and for how long at most,
/// as no signal cuts it short.
const STEP: Duration = Duration::from_millis(1);
const LONGEST: Duration = Duration::from_secs(1);

/// Whether a Binder process is frozen, and what came since it last was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Freezing {
    frozen: bool,
    /// A call that waits for a reply came, and was refused.
    refused: bool,
    /// A one-way call came.
    oneway: bool,
}

impl Freezing {
    /// Whether a call may come, one way if `oneway`: not one that waits for
    /// a reply while frozen. Notes it if frozen.
    pub(super) fn admit(&mut self, oneway: bool) -> bool {
        self.refused |= self.frozen && !oneway;
        self.oneway |= self.frozen && oneway;
        !self.frozen || oneway
    }

    /// What the sender of a one-way call is told, if not that it is done.
    pub(super) fn holds_up(self) -> bool {
        self.frozen
    }
}

impl State {
    /// Whether process `id` has calls under way: to it, or its own.
    fn busy(&self, id: u64) -> bool {
        self.transactions.values().any(|txn| txn.to_proc == id)
            || self.procs[&id].threads.values().any(|t| t.stack.is_some())
    }

    /// The Binder processes, one for each time it opened the device, of the
    /// process `pid`.
    pub(super) fn of_pid(&mut self, pid: u32) -> impl Iterator<Item = &mut Proc> {
        self.procs
            .values_mut()
            .filter(move |proc| proc.pid == Some(pid))
    }

    fn is_busy(&self, pid: u32) -> bool {
        let mut own = self.procs.iter().filter(|(_, p)| p.pid == Some(pid));
        own.any(|(&id, _)| self.busy(id))
    }
}

/// What `BINDER_GET_FROZEN_INFO` tells of a process: `sync_recv` and
/// `async_recv`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Frozen {
    /// 1 if it refused a call while frozen, and 2 if it has calls under way.
    pub sync: u32,
    /// 1 if a one-way call came while frozen.
    pub oneway: u32,
}

/// What process `pid` got while frozen, on all of `devices`: `EINVAL` if it
/// uses none.
pub fn frozen_info(devices: &[Arc<Context>], pid: u32) -> Result<Frozen, Errno> {
    let mut found = None;
    for device in devices {
        let mut state = device.lock();
        let busy = u32::from(state.is_busy(pid)) * 2;
        for proc in state.of_pid(pid) {
            let info: &mut Frozen = found.get_or_insert_default();
            info.sync |= u32::from(proc.freezing.refused) + busy;
            info.oneway |= u32::from(proc.freezing.oneway);
        }
    }
    found.ok_or(Errno::EINVAL)
}

/// Lets calls to process `pid` through again on all of `devices`, or none if
/// `frozen`: `EINVAL` if it uses none of them.
fn set_frozen(devices: &[Arc<Context>], pid: u32, frozen: bool) -> Result<(), Errno> {
    let mut found = Err(Errno::EINVAL);
    for device in devices {
        for proc in device.lock().of_pid(pid) {
            proc.freezing = Freezing {
                frozen,
                ..Freezing::default()
            };
            found = Ok(());
        }
    }
    found
}

/// A process being frozen, while the calls under way end.
#[derive(Debug)]
pub struct Freeze {
    devices: Vec<Arc<Context>>,
    pid: u32,
    limit: Duration,
}

impl Freeze {
    /// Refuses calls to process `pid` on all of `devices` from now on. Running
    /// the rest waits for those under way to end.
    pub fn start(devices: Vec<Arc<Context>>, pid: u32, limit: Duration) -> Result<Self, Errno> {
        set_frozen(&devices, pid, true)?;
        Ok(Self {
            devices,
            pid,
            limit: limit.min(LONGEST),
        })
    }

    /// Ends the freezing of process `pid`.
    pub fn undo(devices: &[Arc<Context>], pid: u32) -> Result<(), Errno> {
        set_frozen(devices, pid, false)
    }

    fn is_busy(&self) -> bool {
        self.devices.iter().any(|d| d.lock().is_busy(self.pid))
    }

    /// Waits for the calls under way to end: `EAGAIN`, and the process is
    /// not frozen, if some have not in time.
    fn finish(&self) -> Result<(), Errno> {
        let start = Instant::now();
        while self.is_busy() {
            if start.elapsed() >= self.limit {
                // It may have gone meanwhile, which is no matter.
                let _ = Self::undo(&self.devices, self.pid);
                return Err(Errno::EAGAIN);
            }
            std::thread::sleep(STEP);
        }
        Ok(())
    }
}

impl Later for Freeze {
    fn run(&self) -> u64 {
        self.finish().map_or_else(Errno::as_syscall_return, |()| 0)
    }
}
