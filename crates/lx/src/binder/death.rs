//! Binder death notifications (`linkToDeath`): a process asks, by handle,
//! to hear when the process of the node behind it goes.
//!
//! As on Linux:
//!
//! - A reference has at most one notification, with the cookie it was
//!   asked for with.
//! - When the node's process goes, each process with a notification on it
//!   reads `BR_DEAD_BINDER` with the cookie, which ends its read as a
//!   transaction does (what it does next may be a call), and answers with
//!   `BC_DEAD_BINDER_DONE`. Asking about a node that is already dead tells
//!   at once.
//! - Clearing a notification is answered with
//!   `BR_CLEAR_DEATH_NOTIFICATION_DONE`: at once, or if the node died and
//!   that was not yet answered, after the answer.
//! - Notifications asked for or cleared by a looper thread are told to
//!   that thread; the rest, and every death, to the process.
//! - A notification goes with its reference, and with its process.

use super::{Item, State, Tid, Work};

/// `BR_DEAD_BINDER`: a node a notification was asked for has died, with
/// the notification's cookie.
pub const BR_DEAD_BINDER: u32 = 0x8008_720f;
/// `BR_CLEAR_DEATH_NOTIFICATION_DONE`: a notification was cleared, with
/// its cookie.
pub const BR_CLEAR_DEATH_NOTIFICATION_DONE: u32 = 0x8008_7210;

/// A death notification, of process `proc`.
#[derive(Debug)]
pub(super) struct Death {
    proc: u64,
    cookie: u64,
    state: DeathState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeathState {
    /// Waiting for the node to die, or told of its death and answered.
    Armed,
    /// The node died: `BR_DEAD_BINDER` to read, and once `read`, the
    /// answer to wait for; `clear` if the notification was cleared
    /// meanwhile.
    Dead { read: bool, clear: bool },
    /// Cleared: `BR_CLEAR_DEATH_NOTIFICATION_DONE` to read.
    Cleared,
}

impl State {
    /// Gives process `proc` news of notification `id`: to its thread `tid`
    /// if given and a looper, otherwise to any of its looper threads.
    fn give_death(&mut self, proc: u64, tid: Option<Tid>, id: u64) {
        match tid {
            Some(tid) if self.thread(proc, tid).is_looper() => {
                self.give_thread(proc, tid, Item::now(Work::Death(id)));
            }
            _ => self.give_proc(proc, Work::Death(id)),
        }
    }

    /// `BC_REQUEST_DEATH_NOTIFICATION` from thread `tid` of process `me`.
    /// A handle it has not, or one with a notification already, is
    /// ignored, as on Linux.
    pub(super) fn request_death(&mut self, me: u64, tid: Tid, desc: u32, cookie: u64) {
        let Some(reference) = self.proc(me).refs.get(&desc) else {
            return;
        };
        if reference.death.is_some() {
            return;
        }
        let node = reference.node;
        let dead = self.nodes.get(&node).is_none_or(|n| n.owner.is_none());
        let id = self.new_id();
        let state = if dead {
            DeathState::Dead {
                read: false,
                clear: false,
            }
        } else {
            DeathState::Armed
        };
        self.deaths.insert(
            id,
            Death {
                proc: me,
                cookie,
                state,
            },
        );
        self.proc(me).refs.get_mut(&desc).expect("just found").death = Some(id);
        if dead {
            self.give_death(me, Some(tid), id);
        }
    }

    /// `BC_CLEAR_DEATH_NOTIFICATION` from thread `tid` of process `me`. A
    /// handle without a notification with that cookie is ignored, as on
    /// Linux.
    pub(super) fn clear_death(&mut self, me: u64, tid: Tid, desc: u32, cookie: u64) {
        let Some(id) = self.proc(me).refs.get(&desc).and_then(|r| r.death) else {
            return;
        };
        if self.deaths[&id].cookie != cookie {
            return;
        }
        self.proc(me).refs.get_mut(&desc).expect("just found").death = None;
        let death = self
            .deaths
            .get_mut(&id)
            .expect("a reference's notification");
        match death.state {
            DeathState::Armed => {
                death.state = DeathState::Cleared;
                self.give_death(me, Some(tid), id);
            }
            DeathState::Dead { read, .. } => death.state = DeathState::Dead { read, clear: true },
            DeathState::Cleared => unreachable!("a cleared notification is no reference's"),
        }
    }

    /// `BC_DEAD_BINDER_DONE` from thread `tid` of process `me`: the death
    /// it was told of with `cookie` is answered. Anything else is ignored.
    pub(super) fn dead_binder_done(&mut self, me: u64, tid: Tid, cookie: u64) {
        let Some((&id, death)) = self.deaths.iter_mut().find(|(_, d)| {
            d.proc == me
                && d.cookie == cookie
                && matches!(d.state, DeathState::Dead { read: true, .. })
        }) else {
            return;
        };
        if death.state
            == (DeathState::Dead {
                read: true,
                clear: true,
            })
        {
            death.state = DeathState::Cleared;
            self.give_death(me, Some(tid), id);
        } else {
            death.state = DeathState::Armed;
        }
    }

    /// The process of node `node` went: the notifications on it are told.
    pub(super) fn node_died(&mut self, node: u64) {
        let armed: Vec<(u64, u64)> = self
            .procs
            .iter()
            .filter_map(|(&proc, p)| {
                let desc = p.descs.get(&node)?;
                Some((proc, p.refs[desc].death?))
            })
            .filter(|(_, id)| self.deaths[id].state == DeathState::Armed)
            .collect();
        for (proc, id) in armed {
            let death = self.deaths.get_mut(&id).expect("just found");
            death.state = DeathState::Dead {
                read: false,
                clear: false,
            };
            self.give_proc(proc, Work::Death(id));
        }
    }

    /// Notification `id` goes with its reference.
    pub(super) fn forget_death(&mut self, id: Option<u64>) {
        if let Some(id) = id {
            self.deaths.remove(&id);
        }
    }

    /// Process `me` goes, with its notifications.
    pub(super) fn release_deaths(&mut self, me: u64) {
        self.deaths.retain(|_, death| death.proc != me);
    }

    /// Reads news of notification `id` into `out`: whether it ends the
    /// read, as `BR_DEAD_BINDER` does.
    pub(super) fn read_death(&mut self, id: u64, out: &mut Vec<u8>) -> bool {
        let Some(death) = self.deaths.get_mut(&id) else {
            return false;
        };
        let cookie = death.cookie;
        let (command, ends) = match death.state {
            DeathState::Dead { read: false, clear } => {
                death.state = DeathState::Dead { read: true, clear };
                (BR_DEAD_BINDER, true)
            }
            DeathState::Cleared => {
                self.deaths.remove(&id);
                (BR_CLEAR_DEATH_NOTIFICATION_DONE, false)
            }
            DeathState::Armed | DeathState::Dead { read: true, .. } => {
                unreachable!("news is given only of a death or a clearing")
            }
        };
        out.extend_from_slice(&command.to_le_bytes());
        out.extend_from_slice(&cookie.to_le_bytes());
        ends
    }
}
