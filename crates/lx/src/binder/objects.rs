//! Binder nodes, references and the objects transactions carry.
//!
//! A node is a Binder object a process serves, known to it by its address
//! and cookie. Another process knows it by a reference, through a handle:
//! a number it alone uses. Sending a node gives the receiver a reference
//! (and the node a handle there); sending a handle gives the receiver one
//! of its own, or the node itself if it is the receiver's. Handle 0 is
//! always the context manager's node.
//!
//! As on Linux, a node counts the references to it, strong and weak, and
//! tells the process that serves it when it gains or loses its first of
//! each (`BR_INCREFS`, `BR_ACQUIRE`, `BR_RELEASE`, `BR_DECREFS`), so that
//! the process keeps the object alive while others use it; the process
//! answers the first two (`BC_INCREFS_DONE`, `BC_ACQUIRE_DONE`). A node
//! whose process has gone stays for the references to it, dead, until the
//! last goes.

use std::sync::Arc;

use super::{BR_FAILED_REPLY, Failure, Item, State, Tid, Work};
use crate::errno::Errno;
use crate::fs::Description;

/// `BINDER_TYPE_BINDER`: a strong reference to the sender's own object.
pub const BINDER_TYPE_BINDER: u32 = 0x7362_2a85;
/// `BINDER_TYPE_WEAK_BINDER`.
pub const BINDER_TYPE_WEAK_BINDER: u32 = 0x7762_2a85;
/// `BINDER_TYPE_HANDLE`: a strong reference, by the sender's handle.
pub const BINDER_TYPE_HANDLE: u32 = 0x7368_2a85;
/// `BINDER_TYPE_WEAK_HANDLE`.
pub const BINDER_TYPE_WEAK_HANDLE: u32 = 0x7768_2a85;
/// `BINDER_TYPE_FD`: a file descriptor.
pub const BINDER_TYPE_FD: u32 = 0x6664_2a85;
/// `BINDER_TYPE_FDA`: an array of file descriptors in a buffer object.
pub const BINDER_TYPE_FDA: u32 = 0x6664_6185;
/// `BINDER_TYPE_PTR`: a buffer object, for scatter-gather transactions.
pub const BINDER_TYPE_PTR: u32 = 0x7074_2a85;
/// `BINDER_BUFFER_FLAG_HAS_PARENT`: a buffer object's address is also
/// written into its parent's buffer.
pub const BINDER_BUFFER_FLAG_HAS_PARENT: u32 = 0x01;

/// `FLAT_BINDER_FLAG_ACCEPTS_FDS`: calls to the node may carry
/// file descriptors.
pub const FLAT_BINDER_FLAG_ACCEPTS_FDS: u32 = 0x100;
/// `FLAT_BINDER_FLAG_TXN_SECURITY_CTX`: calls to the node carry the
/// caller's security context.
pub const FLAT_BINDER_FLAG_TXN_SECURITY_CTX: u32 = 0x1000;

/// `BR_INCREFS`: a node has a first weak reference.
pub const BR_INCREFS: u32 = 0x8010_7207;
/// `BR_ACQUIRE`: a node has a first strong reference.
pub const BR_ACQUIRE: u32 = 0x8010_7208;
/// `BR_RELEASE`: a node lost its last strong reference.
pub const BR_RELEASE: u32 = 0x8010_7209;
/// `BR_DECREFS`: a node lost its last reference.
pub const BR_DECREFS: u32 = 0x8010_720a;

/// The size of a `flat_binder_object` or `binder_fd_object`.
const OBJECT_SIZE: usize = 24;
/// The size of a `binder_buffer_object`: its type and flags, then its
/// buffer's address and length, its parent's index and the offset in the
/// parent's buffer to write the address at.
const BUFFER_OBJECT_SIZE: usize = 40;
/// The size of a `binder_fd_array_object`: its type and padding, then how
/// many descriptors, its parent's index and their offset in its buffer.
const FD_ARRAY_OBJECT_SIZE: usize = 32;

/// A change to a reference, from `BC_INCREFS` and the like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChange {
    /// `BC_INCREFS`.
    IncWeak,
    /// `BC_ACQUIRE`.
    IncStrong,
    /// `BC_RELEASE`.
    DecStrong,
    /// `BC_DECREFS`.
    DecWeak,
}

/// A transaction's objects could not be sent as they are: a bad offset,
/// an object out of bounds, or an unknown type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectError;

/// The objects in `data` at `offsets`, checked as Linux checks them: each
/// aligned to 4 bytes, after the one before, within the data, and of a
/// known type. Their offsets and types.
pub fn objects(data: &[u8], offsets: &[u64]) -> Result<Vec<(usize, u32)>, ObjectError> {
    let mut found = Vec::with_capacity(offsets.len());
    let mut min = 0;
    for &offset in offsets {
        let at = usize::try_from(offset).map_err(|_| ObjectError)?;
        if at % 4 != 0 || at < min {
            return Err(ObjectError);
        }
        let kind = u32_at(data, at).ok_or(ObjectError)?;
        let size = match kind {
            BINDER_TYPE_BINDER
            | BINDER_TYPE_WEAK_BINDER
            | BINDER_TYPE_HANDLE
            | BINDER_TYPE_WEAK_HANDLE
            | BINDER_TYPE_FD => OBJECT_SIZE,
            BINDER_TYPE_PTR => BUFFER_OBJECT_SIZE,
            BINDER_TYPE_FDA => FD_ARRAY_OBJECT_SIZE,
            _ => return Err(ObjectError),
        };
        if data.len().checked_sub(at).is_none_or(|room| room < size) {
            return Err(ObjectError);
        }
        found.push((at, kind));
        min = at + size;
    }
    Ok(found)
}

/// The buffers the buffer objects among `objects` (as [`objects`] found
/// them in `data`) point to, in their order: each one's address in the
/// sender and its length.
pub fn buffers(data: &[u8], objects: &[(usize, u32)]) -> Vec<(u64, u64)> {
    objects
        .iter()
        .filter(|&&(_, kind)| kind == BINDER_TYPE_PTR)
        .map(|&(at, _)| (u64_at(data, at + 8), u64_at(data, at + 16)))
        .collect()
}

/// A transaction's buffers, as the receiver gets them: their contents,
/// fixed up as objects are translated, and where they go.
#[derive(Debug)]
pub(super) struct Scatter {
    /// Each buffer's contents.
    pub(super) buffers: Vec<Vec<u8>>,
    /// Each one's offset in the receiver's allocation.
    pub(super) offsets: Vec<u64>,
    /// The allocation's guest address.
    pub(super) at: u64,
}

impl Scatter {
    /// The receiver's address of buffer `index`.
    fn address(&self, index: usize) -> u64 {
        self.at + self.offsets[index]
    }
}

/// Where the last buffer object's fixups were, as Linux keeps it to check
/// their order: that object's index, and the least offset in its buffer
/// the next fixup may be at.
type LastFixup = Option<(usize, u64)>;

/// The index of the buffer object `parent` names as parent of object
/// `index`, and of its buffer: `EINVAL` unless it is a buffer object
/// before it.
fn parent_buffer(
    objects: &[(usize, u32)],
    buffer_of: &[Option<usize>],
    index: usize,
    parent: u64,
) -> Result<(usize, usize), Failure> {
    let parent = usize::try_from(parent)
        .ok()
        .filter(|&parent| parent < index && objects[parent].1 == BINDER_TYPE_PTR)
        .ok_or((BR_FAILED_REPLY, Errno::EINVAL))?;
    Ok((parent, buffer_of[parent].expect("a buffer object's")))
}

/// Whether a fixup at `offset` in the buffer of object `parent` comes in
/// order after `last`, as Linux's `binder_validate_fixup` has it: the
/// parent must be the last buffer object fixed up or one of its
/// ancestors, and the offset past those already fixed up in it.
fn fixup_in_order(
    data: &[u8],
    objects: &[(usize, u32)],
    last: LastFixup,
    parent: usize,
    offset: u64,
) -> bool {
    let Some((mut object, mut min)) = last else {
        return false;
    };
    while object != parent {
        let at = objects[object].0;
        if u32_at(data, at + 4).expect("checked bounds") & BINDER_BUFFER_FLAG_HAS_PARENT == 0 {
            return false;
        }
        min = u64_at(data, at + 32).saturating_add(8);
        object = usize::try_from(u64_at(data, at + 24)).expect("a checked parent");
    }
    offset >= min
}

/// Translates buffer object `index`, at `at` in `data`: its address
/// becomes its buffer's in the receiver, written in its parent's buffer
/// too if it has one.
fn fix_buffer(
    data: &mut [u8],
    objects: &[(usize, u32)],
    buffer_of: &[Option<usize>],
    index: usize,
    scatter: &mut Scatter,
    last: &mut LastFixup,
) -> Result<(), Failure> {
    let at = objects[index].0;
    let own = buffer_of[index].expect("a buffer object's");
    let address = scatter.address(own);
    put_u64(data, at + 8, address);
    if u32_at(data, at + 4).expect("checked bounds") & BINDER_BUFFER_FLAG_HAS_PARENT != 0 {
        let (parent, buffer) = parent_buffer(objects, buffer_of, index, u64_at(data, at + 24))?;
        let offset = u64_at(data, at + 32);
        let parent_buffer = &mut scatter.buffers[buffer];
        let fits = usize::try_from(offset).ok().filter(|&offset| {
            offset
                .checked_add(8)
                .is_some_and(|end| end <= parent_buffer.len())
        });
        let Some(offset_in) = fits else {
            return Err((BR_FAILED_REPLY, Errno::EINVAL));
        };
        if !fixup_in_order(data, objects, *last, parent, offset) {
            return Err((BR_FAILED_REPLY, Errno::EINVAL));
        }
        put_u64(parent_buffer, offset_in, address);
    }
    *last = Some((index, 0));
    Ok(())
}

/// Translates descriptor array object `index`: each descriptor in its
/// parent's buffer becomes one the receiver is given for the same file.
#[expect(clippy::too_many_arguments, reason = "one object of a translation")]
fn fix_fds(
    data: &[u8],
    objects: &[(usize, u32)],
    buffer_of: &[Option<usize>],
    index: usize,
    scatter: &Scatter,
    last: &mut LastFixup,
    files: &dyn Fn(u32) -> Option<Arc<Description>>,
    done: &mut Translated,
) -> Result<(), Failure> {
    let at = objects[index].0;
    let count = u64_at(data, at + 8);
    let (parent, buffer) = parent_buffer(objects, buffer_of, index, u64_at(data, at + 16))?;
    let offset = u64_at(data, at + 24);
    let parent_buffer = &scatter.buffers[buffer];
    let span = count
        .checked_mul(4)
        .and_then(|len| Some((offset, offset.checked_add(len)?)))
        .filter(|&(start, end)| start % 4 == 0 && end <= parent_buffer.len() as u64);
    let Some((start, end)) = span else {
        return Err((BR_FAILED_REPLY, Errno::EINVAL));
    };
    if !fixup_in_order(data, objects, *last, parent, start) {
        return Err((BR_FAILED_REPLY, Errno::EINVAL));
    }
    for fd_at in (start..end).step_by(4) {
        let fd = u32_at(
            parent_buffer,
            usize::try_from(fd_at).expect("within a buffer"),
        )
        .expect("checked bounds");
        let file = files(fd).ok_or((BR_FAILED_REPLY, Errno::EBADF))?;
        done.files.push((scatter.offsets[buffer] + fd_at, file));
    }
    *last = Some((parent, end));
    Ok(())
}

pub(super) fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

pub(super) fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("checked bounds"))
}

fn put_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A node: an object a process serves.
#[derive(Debug, Default)]
pub(super) struct Node {
    /// The process serving it, until it goes.
    pub(super) owner: Option<u64>,
    pub(super) ptr: u64,
    pub(super) cookie: u64,
    pub(super) accept_fds: bool,
    pub(super) security_ctx: bool,
    /// Whether a one-way call to it is being served.
    pub(super) has_async: bool,
    /// The one-way calls waiting for that one to be done.
    pub(super) async_todo: std::collections::VecDeque<u64>,
    /// References to it from other processes, and how many are strong.
    refs: u32,
    internal_strong: u32,
    /// References from its own process: for objects in buffers it
    /// received, and for what it was told and has yet to answer.
    pub(super) local_strong: u32,
    local_weak: u32,
    /// What its process was told it has.
    has_strong: bool,
    has_weak: bool,
    /// `BR_ACQUIRE` or `BR_INCREFS` not yet answered.
    pending_strong: bool,
    pending_weak: bool,
    /// Whether its process has a `Work::Node` to read for it.
    queued: bool,
    /// Whether it is one of the runtime's that is there only while programs
    /// refer to it.
    is_lent: bool,
}

impl Node {
    /// Whether it has strong references, and any references.
    fn wanted(&self) -> (bool, bool) {
        let strong = self.internal_strong > 0 || self.local_strong > 0;
        let weak = strong || self.refs > 0 || self.local_weak > 0;
        (strong, weak)
    }
}

/// A process's reference to a node.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ref {
    pub(super) node: u64,
    strong: u32,
    weak: u32,
    /// Its death notification.
    pub(super) death: Option<u64>,
}

/// A reference an object in a buffer holds until the buffer is freed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    /// On the receiver's reference with this handle.
    Ref { desc: u32, strong: bool },
    /// On the receiver's own node.
    Node { node: u64, strong: bool },
}

/// What translating a transaction's objects gave.
#[derive(Debug, Default)]
pub(super) struct Translated {
    pub(super) holds: Vec<Hold>,
    /// The files to install in the receiver, by offset in the data of the
    /// descriptor to write.
    pub(super) files: Vec<(u64, Arc<Description>)>,
}

impl State {
    /// The node of process `me` at `ptr`, new if there is none, with
    /// `cookie` and `flags`: `EINVAL` if it has another cookie.
    fn local_node(&mut self, me: u64, ptr: u64, cookie: u64, flags: u32) -> Result<u64, Failure> {
        if let Some(&id) = self.proc(me).nodes.get(&ptr) {
            return if self.nodes[&id].cookie == cookie {
                Ok(id)
            } else {
                Err((BR_FAILED_REPLY, Errno::EINVAL))
            };
        }
        let id = self.new_node(me, ptr, cookie, flags);
        Ok(id)
    }

    /// A new node of process `me`.
    pub(super) fn new_node(&mut self, me: u64, ptr: u64, cookie: u64, flags: u32) -> u64 {
        let id = self.new_id();
        self.nodes.insert(
            id,
            Node {
                owner: Some(me),
                ptr,
                cookie,
                accept_fds: flags & FLAT_BINDER_FLAG_ACCEPTS_FDS != 0,
                security_ctx: flags & FLAT_BINDER_FLAG_TXN_SECURITY_CTX != 0,
                ..Node::default()
            },
        );
        self.proc(me).nodes.insert(ptr, id);
        id
    }

    /// Makes `node` one its process holds itself, strongly (and so weakly
    /// too), as it is told it does: the context manager's.
    pub(super) fn hold_forever(&mut self, node: u64) {
        let node = self.nodes.get_mut(&node).expect("a new node");
        node.local_strong += 1;
        node.has_strong = true;
        node.has_weak = true;
    }

    /// Has `node`, one of the runtime's own, go once no program refers to it.
    pub(super) fn lend(&mut self, node: u64) {
        self.nodes.get_mut(&node).expect("a new node").is_lent = true;
        self.lent.push(node);
    }

    /// Lets go of those lent nodes that reached nobody.
    pub(super) fn take_back(&mut self) {
        for node in std::mem::take(&mut self.lent) {
            self.node_changed(node, None);
        }
    }

    /// Gives process `proc` a reference to `node`, strong if `strong`: its
    /// handle. A first reference to a node that a thread of its own
    /// process, `sender`, is sending is reported to that thread with what
    /// it reads next, as on Linux.
    fn inc_ref(&mut self, proc: u64, node: u64, strong: bool, sender: Option<Tid>) -> u32 {
        let manager = self.manager;
        let desc = match self.proc(proc).descs.get(&node) {
            Some(&desc) => desc,
            None => {
                let target = self.proc(proc);
                // The context manager is handle 0; the rest count from 1.
                let mut desc = u32::from(manager != Some(node));
                for &used in target.refs.range(desc..).map(|(d, _)| d) {
                    if used != desc {
                        break;
                    }
                    desc += 1;
                }
                target.refs.insert(
                    desc,
                    Ref {
                        node,
                        strong: 0,
                        weak: 0,
                        death: None,
                    },
                );
                target.descs.insert(node, desc);
                self.nodes.get_mut(&node).expect("a live node").refs += 1;
                desc
            }
        };
        let reference = self
            .procs
            .get_mut(&proc)
            .and_then(|p| p.refs.get_mut(&desc))
            .expect("just found");
        if strong {
            if reference.strong == 0 {
                self.nodes
                    .get_mut(&node)
                    .expect("referenced")
                    .internal_strong += 1;
            }
            reference.strong += 1;
        } else {
            reference.weak += 1;
        }
        self.node_changed(node, sender);
        desc
    }

    /// Takes a strong or weak count from process `proc`'s reference with
    /// handle `desc`, which goes when it has none. A count it does not
    /// have is ignored, as on Linux.
    fn dec_ref(&mut self, proc: u64, desc: u32, strong: bool) {
        let Some(reference) = self
            .procs
            .get_mut(&proc)
            .and_then(|p| p.refs.get_mut(&desc))
        else {
            return;
        };
        let node = reference.node;
        let count = if strong {
            &mut reference.strong
        } else {
            &mut reference.weak
        };
        let Some(left) = count.checked_sub(1) else {
            return;
        };
        *count = left;
        let gone = reference.strong == 0 && reference.weak == 0;
        if gone {
            let target = self.proc(proc);
            let death = target.refs.remove(&desc).and_then(|r| r.death);
            target.descs.remove(&node);
            self.forget_death(death);
        }
        if let Some(node_state) = self.nodes.get_mut(&node) {
            if strong && left == 0 {
                node_state.internal_strong -= 1;
            }
            if gone {
                node_state.refs -= 1;
            }
        }
        self.node_changed(node, None);
    }

    /// `BC_INCREFS` and the like from process `me`. Handle 0 reaches the
    /// context manager even without a reference yet.
    pub(super) fn update_ref(&mut self, me: u64, desc: u32, change: RefChange) {
        let increment = matches!(change, RefChange::IncWeak | RefChange::IncStrong);
        let strong = matches!(change, RefChange::IncStrong | RefChange::DecStrong);
        let node = match self.proc(me).refs.get(&desc) {
            Some(reference) => reference.node,
            None if increment && desc == 0 => match self.manager {
                Some(manager) if self.nodes[&manager].owner != Some(me) => manager,
                _ => return,
            },
            None => return,
        };
        if increment {
            self.inc_ref(me, node, strong, None);
        } else {
            self.dec_ref(me, desc, strong);
        }
    }

    /// `BC_INCREFS_DONE` or `BC_ACQUIRE_DONE` (`strong`) from process `me`
    /// for its node at `ptr` with `cookie`. Anything else is ignored.
    pub(super) fn node_done(&mut self, me: u64, ptr: u64, cookie: u64, strong: bool) {
        let Some(&id) = self.proc(me).nodes.get(&ptr) else {
            return;
        };
        let node = self.nodes.get_mut(&id).expect("its node");
        if node.cookie != cookie {
            return;
        }
        if strong && node.pending_strong {
            node.pending_strong = false;
            node.local_strong -= 1;
        } else if !strong && node.pending_weak {
            node.pending_weak = false;
            node.local_weak -= 1;
        } else {
            return;
        }
        self.node_changed(id, None);
    }

    /// The node behind process `me`'s handle `desc`.
    pub(super) fn ref_node(&self, me: u64, desc: u32) -> Option<u64> {
        self.procs.get(&me)?.refs.get(&desc).map(|r| r.node)
    }

    /// `BINDER_GET_NODE_INFO_FOR_REF`: the strong and weak counts of the
    /// node behind handle `desc`, as Linux reports them.
    pub(super) fn node_counts(&self, node: u64) -> (u32, u32) {
        let node = &self.nodes[&node];
        (node.local_strong + node.internal_strong, node.local_weak)
    }

    /// The counts of `node` changed: its process is told what it has to
    /// be (through its thread `sender`, if given, with what that thread
    /// reads next), and a node no one wants is forgotten.
    fn node_changed(&mut self, id: u64, sender: Option<Tid>) {
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        let (strong, weak) = node.wanted();
        if node.is_lent {
            // The runtime is told nothing.
            if !weak {
                self.forget_node(id);
                let gone = self.hosted.remove(&id);
                self.retired.extend(gone.map(|hosted| hosted.service));
            }
            return;
        }
        let Some(owner) = node.owner else {
            if node.refs == 0 {
                self.nodes.remove(&id);
            }
            return;
        };
        if (strong, weak) == (node.has_strong, node.has_weak) {
            if !weak {
                self.forget_node(id);
            }
            return;
        }
        if node.queued {
            return;
        }
        node.queued = true;
        match sender {
            Some(tid) => self.thread(owner, tid).todo.push_back(Item {
                work: Work::Node(id),
                deferred: true,
            }),
            None => self.give_proc(owner, Work::Node(id)),
        }
    }

    /// Removes a node no one refers to, which its process no longer holds.
    fn forget_node(&mut self, id: u64) {
        if let Some(node) = self.nodes.remove(&id)
            && let Some(proc) = node.owner.and_then(|owner| self.procs.get_mut(&owner))
        {
            proc.nodes.remove(&node.ptr);
        }
    }

    /// Reads `Work::Node` for `id`: the returns that tell its process what
    /// it has now, as Linux words them.
    pub(super) fn read_node(&mut self, id: u64, out: &mut Vec<u8>) {
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        node.queued = false;
        let (strong, weak) = node.wanted();
        let (had_strong, had_weak) = (node.has_strong, node.has_weak);
        let mut tell = |command: u32| {
            out.extend_from_slice(&command.to_le_bytes());
            out.extend_from_slice(&node.ptr.to_le_bytes());
            out.extend_from_slice(&node.cookie.to_le_bytes());
        };
        if weak && !had_weak {
            tell(BR_INCREFS);
        }
        if strong && !had_strong {
            tell(BR_ACQUIRE);
        }
        if !strong && had_strong {
            tell(BR_RELEASE);
        }
        if !weak && had_weak {
            tell(BR_DECREFS);
        }
        if weak && !had_weak {
            node.has_weak = true;
            node.pending_weak = true;
            node.local_weak += 1;
        }
        if strong && !had_strong {
            node.has_strong = true;
            node.pending_strong = true;
            node.local_strong += 1;
        }
        // One that has no weak references left goes, so only its strong
        // ones can be lost and it stay.
        node.has_strong &= strong;
        if !weak {
            self.forget_node(id);
        }
    }

    /// Translates the objects in `data` at `objects` from process `me`'s
    /// thread `tid` for process `target`, as `objects` checked them, with
    /// the buffers the buffer objects among them point to in `scatter`. On
    /// failure, the references it took are released.
    #[expect(clippy::too_many_arguments, reason = "what a transaction carries")]
    pub(super) fn translate(
        &mut self,
        (me, tid): (u64, Tid),
        target: u64,
        data: &mut [u8],
        objects: &[(usize, u32)],
        scatter: &mut Scatter,
        files: &dyn Fn(u32) -> Option<Arc<Description>>,
        accept_fds: bool,
    ) -> Result<Translated, Failure> {
        let mut done = Translated::default();
        // Each object's buffer, if it is a buffer object.
        let mut buffer_of = Vec::with_capacity(objects.len());
        let mut buffers = 0;
        let mut last = None;
        for (index, &(at, kind)) in objects.iter().enumerate() {
            let result = match kind {
                BINDER_TYPE_PTR => {
                    buffer_of.push(Some(buffers));
                    buffers += 1;
                    fix_buffer(data, objects, &buffer_of, index, scatter, &mut last)
                }
                BINDER_TYPE_FDA => {
                    buffer_of.push(None);
                    if accept_fds {
                        fix_fds(
                            data, objects, &buffer_of, index, scatter, &mut last, files, &mut done,
                        )
                    } else {
                        Err((BR_FAILED_REPLY, Errno::EPERM))
                    }
                }
                _ => {
                    buffer_of.push(None);
                    self.translate_one(
                        (me, tid),
                        target,
                        data,
                        at,
                        kind,
                        files,
                        accept_fds,
                        &mut done,
                    )
                }
            };
            if let Err(failure) = result {
                self.release_holds(target, done.holds);
                return Err(failure);
            }
        }
        Ok(done)
    }

    #[expect(clippy::too_many_arguments, reason = "one object of a translation")]
    fn translate_one(
        &mut self,
        sender: (u64, Tid),
        target: u64,
        data: &mut [u8],
        at: usize,
        kind: u32,
        files: &dyn Fn(u32) -> Option<Arc<Description>>,
        accept_fds: bool,
        done: &mut Translated,
    ) -> Result<(), Failure> {
        let me = sender.0;
        let strong = matches!(kind, BINDER_TYPE_BINDER | BINDER_TYPE_HANDLE);
        match kind {
            BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => {
                let flags = u32_at(data, at + 4).expect("checked bounds");
                let (ptr, cookie) = (u64_at(data, at + 8), u64_at(data, at + 16));
                let node = self.local_node(me, ptr, cookie, flags)?;
                let desc = self.inc_ref(target, node, strong, Some(sender.1));
                done.holds.push(Hold::Ref { desc, strong });
                let handle = if strong {
                    BINDER_TYPE_HANDLE
                } else {
                    BINDER_TYPE_WEAK_HANDLE
                };
                put_u32(data, at, handle);
                put_u64(data, at + 8, u64::from(desc));
                put_u64(data, at + 16, 0);
            }
            BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                #[expect(clippy::cast_possible_truncation, reason = "a handle is 32 bits")]
                let desc = u64_at(data, at + 8) as u32;
                let node = self
                    .ref_node(me, desc)
                    .ok_or((BR_FAILED_REPLY, Errno::EINVAL))?;
                let owner = self.nodes.get(&node).and_then(|n| n.owner);
                if owner == Some(target) {
                    let node_state = self.nodes.get_mut(&node).expect("a live node");
                    if strong {
                        node_state.local_strong += 1;
                    } else {
                        node_state.local_weak += 1;
                    }
                    let (ptr, cookie) = (node_state.ptr, node_state.cookie);
                    self.node_changed(node, None);
                    done.holds.push(Hold::Node { node, strong });
                    let binder = if strong {
                        BINDER_TYPE_BINDER
                    } else {
                        BINDER_TYPE_WEAK_BINDER
                    };
                    put_u32(data, at, binder);
                    put_u64(data, at + 8, ptr);
                    put_u64(data, at + 16, cookie);
                } else {
                    let desc = self.inc_ref(target, node, strong, None);
                    done.holds.push(Hold::Ref { desc, strong });
                    put_u64(data, at + 8, u64::from(desc));
                    put_u64(data, at + 16, 0);
                }
            }
            _ => {
                if !accept_fds {
                    return Err((BR_FAILED_REPLY, Errno::EPERM));
                }
                let fd = u32_at(data, at + 8).expect("checked bounds");
                let file = files(fd).ok_or((BR_FAILED_REPLY, Errno::EBADF))?;
                done.files.push(((at + 8) as u64, file));
            }
        }
        Ok(())
    }

    /// Releases the references a buffer's objects held, in process `proc`.
    pub(super) fn release_holds(&mut self, proc: u64, holds: Vec<Hold>) {
        for hold in holds {
            match hold {
                Hold::Ref { desc, strong } => self.dec_ref(proc, desc, strong),
                Hold::Node { node, strong } => {
                    if let Some(node_state) = self.nodes.get_mut(&node) {
                        if strong {
                            node_state.local_strong = node_state.local_strong.saturating_sub(1);
                        } else {
                            node_state.local_weak = node_state.local_weak.saturating_sub(1);
                        }
                        self.node_changed(node, None);
                    }
                }
            }
        }
    }

    /// Process `me` goes: its nodes die, and its references go.
    pub(super) fn release_objects(&mut self, me: u64) {
        let proc = self.proc(me);
        let nodes: Vec<u64> = std::mem::take(&mut proc.nodes).into_values().collect();
        let refs: Vec<(u32, Ref)> = std::mem::take(&mut proc.refs).into_iter().collect();
        proc.descs.clear();
        self.release_deaths(me);
        for id in nodes {
            self.node_died(id);
            let node = self.nodes.get_mut(&id).expect("its node");
            node.owner = None;
            let waiting = std::mem::take(&mut node.async_todo);
            if node.refs == 0 {
                self.nodes.remove(&id);
            }
            for txn in waiting {
                self.drop_unread(txn);
            }
        }
        for (_, reference) in refs {
            if let Some(node) = self.nodes.get_mut(&reference.node) {
                node.refs -= 1;
                if reference.strong > 0 {
                    node.internal_strong -= 1;
                }
            }
            self.node_changed(reference.node, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(kind: u32, flags: u32, binder: u64, cookie: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&kind.to_le_bytes());
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&binder.to_le_bytes());
        bytes.extend_from_slice(&cookie.to_le_bytes());
        bytes
    }

    #[test]
    fn objects_are_checked_as_linux_checks_them() {
        let mut data = object(BINDER_TYPE_BINDER, 0, 1, 2);
        data.extend(object(BINDER_TYPE_FD, 0, 3, 0));
        assert_eq!(
            objects(&data, &[0, 24]),
            Ok(vec![(0, BINDER_TYPE_BINDER), (24, BINDER_TYPE_FD)])
        );
        assert_eq!(objects(&data, &[]), Ok(vec![]));
        // Each a valid object but for where it is.
        let mut unaligned = vec![0, 0];
        unaligned.extend(object(BINDER_TYPE_FD, 0, 3, 0));
        assert_eq!(objects(&unaligned, &[2]), Err(ObjectError), "unaligned");
        let mut overlapping = data.clone();
        put_u32(&mut overlapping, 20, BINDER_TYPE_FD);
        assert_eq!(objects(&overlapping, &[20]).map(|o| o.len()), Ok(1));
        assert_eq!(
            objects(&overlapping, &[0, 20]),
            Err(ObjectError),
            "overlapping"
        );
        assert_eq!(objects(&data, &[28]), Err(ObjectError), "past the end");
        assert_eq!(objects(&data, &[48]), Err(ObjectError), "no header");
        assert_eq!(objects(&data, &[u64::MAX]), Err(ObjectError));
        assert_eq!(objects(&data[..47], &[24]), Err(ObjectError), "short");
        assert_eq!(objects(&data[..48], &[24]).map(|o| o.len()), Ok(1), "exact");
        let mut unknown = object(0x1234, 0, 0, 0);
        assert_eq!(objects(&unknown, &[0]), Err(ObjectError));
        // Buffer objects take 40 bytes, and descriptor arrays 32.
        let mut big = vec![0; 40];
        for (kind, size) in [(BINDER_TYPE_PTR, 40), (BINDER_TYPE_FDA, 32)] {
            put_u32(&mut big, 0, kind);
            assert_eq!(objects(&big[..size], &[0]), Ok(vec![(0, kind)]));
            assert_eq!(objects(&big[..size - 1], &[0]), Err(ObjectError), "short");
        }
        for kind in [
            BINDER_TYPE_WEAK_BINDER,
            BINDER_TYPE_HANDLE,
            BINDER_TYPE_WEAK_HANDLE,
        ] {
            put_u32(&mut unknown, 0, kind);
            assert_eq!(objects(&unknown, &[0]), Ok(vec![(0, kind)]));
        }
    }
}
