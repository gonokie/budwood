//! Binder services the runtime answers itself.
//!
//! A [`HostService`] is a node of the runtime's own Binder process, which
//! no guest thread serves: a call to it is answered on the host as it is
//! sent, and its reply reaches the caller as any other would. Replies
//! carry data, the runtime's services and files; the binders a call sends
//! become the runtime's handles, which a service may keep and call back,
//! one way: with a reply, or later, through [`Callbacks`], which can also
//! make a call that is replied to. Each service is registered with the context
//! manager under its name, as a service would register itself, once a
//! process becomes the manager (again, if one goes and another comes), so
//! that guest processes find it through servicemanager like any other.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use super::objects::{self, BINDER_TYPE_BINDER, BINDER_TYPE_HANDLE, u32_at, u64_at};
use super::parcel::{Parcel, Then};
use super::{
    BR_FAILED_REPLY, BR_TRANSACTION_COMPLETE, Context, Failure, Item, Payload, RefChange, Sender,
    State, TF_ACCEPT_FDS, TF_ONE_WAY, Transaction, TransactionData, Work,
};
use crate::errno::Errno;
use crate::fs::Description;
use crate::process::Tid;

/// `PING_TRANSACTION`, `'_PNG'`: whether the node is there.
pub const PING_TRANSACTION: u32 = 0x5f50_4e47;
/// `INTERFACE_TRANSACTION`, `'_NTF'`: the node's interface descriptor.
pub const INTERFACE_TRANSACTION: u32 = 0x5f4e_5446;
/// `LAST_CALL_TRANSACTION`: the last code an interface's own calls use.
pub const LAST_CALL_TRANSACTION: u32 = 0x00ff_ffff;
/// `getInterfaceVersion()`, which every stable AIDL interface has: its
/// last code.
pub const GET_INTERFACE_VERSION: u32 = LAST_CALL_TRANSACTION;
/// `getInterfaceHash()`, which every stable AIDL interface has: the code
/// before.
pub const GET_INTERFACE_HASH: u32 = LAST_CALL_TRANSACTION - 1;
/// `UNKNOWN_TRANSACTION`, libbinder's status for a code a node does not
/// know: `-EBADMSG`.
pub const UNKNOWN_TRANSACTION: i32 = -74;
/// `BAD_VALUE`, libbinder's status for a call whose arguments cannot be
/// read: `-EINVAL`.
pub const BAD_VALUE: i32 = -22;
/// `TF_STATUS_CODE`: a reply that is only a status, as libbinder sends
/// when a call fails before its node answers.
pub const TF_STATUS_CODE: u32 = 0x08;

/// servicemanager's interface.
pub const SERVICE_MANAGER: &str = "android.os.IServiceManager";
/// `IServiceManager.addService(name, service, allowIsolated,
/// dumpPriority)`'s code.
pub const ADD_SERVICE: u32 = 5;
/// `DUMP_FLAG_PRIORITY_DEFAULT`.
pub const DUMP_FLAG_PRIORITY_DEFAULT: i32 = 8;

/// The thread of the runtime's own process that sends its calls.
const HOST_TID: Tid = 0;
/// That thread, as the calls it sends give it: root's.
const HOST_SENDER: Sender = Sender {
    tid: HOST_TID,
    pid: 0,
    euid: 0,
};

/// A frozen version of a stable AIDL interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// Its number.
    pub number: i32,
    /// Its hash, as the interface's frozen definition gives it.
    pub hash: &'static str,
}

/// The Binder objects a call to a service carries, by their offsets in its
/// data.
#[derive(Debug, Default, Clone)]
pub struct Objects {
    /// The runtime's own services, which a caller had from the runtime.
    pub services: Vec<(usize, Arc<dyn HostService>)>,
    /// The binders of other processes, as the runtime's handles to them.
    pub binders: Vec<(usize, u32)>,
    /// The files.
    pub files: Vec<(usize, Arc<Description>)>,
}

impl Objects {
    /// The handle to the binder at `at`, if there is another process's.
    pub fn binder(&self, at: usize) -> Option<u32> {
        let found = self.binders.iter().find(|(offset, _)| *offset == at);
        found.map(|&(_, handle)| handle)
    }

    /// The runtime's service at `at`, if there is one.
    pub fn service(&self, at: usize) -> Option<&Arc<dyn HostService>> {
        let found = self.services.iter().find(|(offset, _)| *offset == at);
        found.map(|(_, service)| service)
    }

    /// The file at `at`, if there is one.
    pub fn file(&self, at: usize) -> Option<&Arc<Description>> {
        let found = self.files.iter().find(|(offset, _)| *offset == at);
        found.map(|(_, file)| file)
    }
}

/// How a service calls the handles it keeps when nothing calls it.
#[derive(Debug, Default, Clone)]
pub struct Callbacks(Weak<Context>);

impl Callbacks {
    /// Calls on `context`.
    pub(super) fn new(context: &Arc<Context>) -> Self {
        Self(Arc::downgrade(context))
    }

    /// Sends the one-way `calls`, in order: each to which handle, with
    /// which code and parcel. Then lets go of the handles in `done`, each
    /// kept once ([`Parcel::keep`]) for each time it is named. It locks the
    /// device, so a service must not use it while it answers a call, nor
    /// hold a lock that answering one takes.
    pub fn send(&self, calls: Vec<(u32, u32, Parcel)>, done: &[u32]) {
        let Some(context) = self.0.upgrade() else {
            return;
        };
        let mut state = context.lock();
        let Some(host) = state.host else {
            return;
        };
        for (handle, code, parcel) in calls {
            state.send_from_host(handle, code, parcel);
        }
        for &handle in done {
            state.update_ref(host, handle, RefChange::DecStrong);
        }
    }

    /// Whether process `pid` has the device open. As for [`Callbacks::send`], a
    /// service must not use it while it answers.
    pub fn is_there(&self, pid: u32) -> bool {
        let is_its = |proc: &super::Proc| proc.pid == Some(pid);
        let context = self.0.upgrade();
        context.is_some_and(|context| context.lock().procs.values().any(is_its))
    }

    /// Makes call `code`, with `parcel`, to `handle`, and gives the reply to
    /// `on_reply` once it comes. It does not wait for that. As for
    /// [`Callbacks::send`], a service must not use it while it answers.
    pub fn ask(&self, handle: u32, code: u32, parcel: Parcel, on_reply: OnReply) {
        let Some(context) = self.0.upgrade() else {
            return;
        };
        let mut state = context.lock();
        if state.host.is_some() {
            state.ask_from_host(handle, code, parcel, on_reply);
        }
    }
}

/// What takes the reply to a call the runtime made: its data and objects, or
/// nothing if the call failed. What it returns only asks the runtime to keep
/// handles ([`Parcel::keep`]) and send one-way calls ([`Parcel::then_call`]);
/// after a failure it is ignored. It runs with the device locked, as
/// [`HostService::call`] does.
pub type OnReply = Box<dyn FnOnce(Option<(&[u8], &Objects)>) -> Parcel + Send>;

/// The calls the runtime waits for replies to, by the thread of its own
/// process each is from: a thread waits for one at a time.
#[derive(Default)]
pub(super) struct Asked(BTreeMap<Tid, Asks>);

/// What waits for a reply to the runtime.
enum Asks {
    Service(OnReply),
    /// A call to a service, which is answered after.
    First(Waits),
}

/// A call to a service that asks something before it answers
/// ([`Parcel::ask_first`]): from thread `sender` of process `me`.
struct Waits {
    me: u64,
    sender: Sender,
    flags: u32,
    then: Then,
    /// What the call sent, which is held until it is answered.
    holds: Vec<objects::Hold>,
}

impl std::fmt::Debug for Asked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

/// What a call or a reply to the runtime carries.
struct Taken {
    data: Vec<u8>,
    objects: Objects,
    /// What it holds until it is answered.
    holds: Vec<objects::Hold>,
}

/// A service the runtime answers, on the host.
pub trait HostService: Send + Sync + std::fmt::Debug {
    /// Its interface descriptor, as `INTERFACE_TRANSACTION` gives it.
    fn descriptor(&self) -> &str;

    /// Answers call `code` with parcel `data` from `sender`: the reply, or
    /// the status a call that failed gives. The reply may carry the
    /// runtime's services ([`Parcel::service`]) and files
    /// ([`Parcel::file`]), and no other object, and may ask the runtime to
    /// keep handles ([`Parcel::keep`]) and to send one-way calls after it
    /// ([`Parcel::then_call`]). It runs with the device locked, so it must
    /// not use Binder itself.
    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32>;

    /// Answers a call as [`HostService::call`] does, where `binders` are
    /// the runtime's handles to the binders the call sends, in the order
    /// it sends them: a service that takes callbacks answers here.
    fn call_with_binders(
        &self,
        code: u32,
        data: &[u8],
        binders: &[u32],
        sender: Sender,
    ) -> Result<Parcel, i32> {
        let _ = binders;
        self.call(code, data, sender)
    }

    /// Answers a call as [`HostService::call`] does, where `objects` are the
    /// binders and files it carries: a service that takes files answers
    /// here.
    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        sender: Sender,
    ) -> Result<Parcel, i32> {
        let binders: Vec<u32> = objects.binders.iter().map(|&(_, handle)| handle).collect();
        self.call_with_binders(code, data, &binders, sender)
    }

    /// Tells it, as it is first served by name, how it can call back later.
    fn served(&self, _callbacks: Callbacks) {}

    /// The version of its stable AIDL interface, if it has one: the
    /// runtime answers `getInterfaceVersion` and `getInterfaceHash` with
    /// it, as every stub does.
    fn version(&self) -> Option<Version> {
        None
    }
}

/// What hears calls that programs make to each other, as they are sent.
pub trait Ear: Send + Sync + std::fmt::Debug {
    /// Hears call `code` with parcel `data` from `sender`, which goes on as it
    /// is. `objects` are the binders it carries, not files: the runtime's
    /// handles to them are let go of after, but for those the answer keeps. It
    /// runs with the device locked, so it must not use Binder itself.
    fn hear(&self, code: u32, data: &[u8], objects: &Objects, sender: Sender) -> Heard;
}

/// What an [`Ear`] does with handles.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// Those it keeps, once more for each time one is named.
    pub keeps: Vec<u32>,
    /// Those it kept before and lets go of, once for each time.
    pub done: Vec<u32>,
}

/// The calls that one [`Ear`] hears.
#[derive(Debug)]
pub(super) struct Listens {
    interface: &'static str,
    codes: &'static [u32],
    ear: Arc<dyn Ear>,
}

/// A service, and the name it is registered under, if it is: one a reply
/// carried is reached through that reply alone.
#[derive(Debug, Clone)]
pub(super) struct Hosted {
    name: Option<String>,
    pub(super) service: Arc<dyn HostService>,
}

/// Whether `a` and `b` are the same service.
fn same(a: &Arc<dyn HostService>, b: &Arc<dyn HostService>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

/// What `service` answers call `code` with: the calls every node answers,
/// those every stable interface does, and its own.
fn answer(
    service: &dyn HostService,
    code: u32,
    data: &[u8],
    objects: &Objects,
    sender: Sender,
) -> Result<Parcel, i32> {
    match (code, service.version()) {
        (GET_INTERFACE_VERSION, Some(version)) => Parcel::ok(|r| {
            r.i32(version.number);
        }),
        (GET_INTERFACE_HASH, Some(version)) => Parcel::ok(|r| {
            r.string(Some(version.hash));
        }),
        (PING_TRANSACTION, _) => Ok(Parcel::new()),
        (INTERFACE_TRANSACTION, _) => {
            let mut reply = Parcel::new();
            reply.string(Some(service.descriptor()));
            Ok(reply)
        }
        (1..=LAST_CALL_TRANSACTION, _) => service.call_with_objects(code, data, objects, sender),
        _ => Err(UNKNOWN_TRANSACTION),
    }
}

impl State {
    /// The runtime's own Binder process, new if it has none yet.
    fn host_proc(&mut self) -> u64 {
        if let Some(id) = self.host {
            return id;
        }
        let id = self.new_id();
        self.procs.insert(id, super::Proc::default());
        self.host = Some(id);
        id
    }

    /// Serves `service` as `name`: a node of the runtime's own process,
    /// registered with the context manager now if there is one.
    pub(super) fn serve(&mut self, name: &str, service: Arc<dyn HostService>) {
        let node = self.host_node(Some(name.to_owned()), service);
        if self.manager.is_some() {
            self.register(node);
        }
    }

    /// A new node of the runtime's own process for `service`, which it
    /// holds as long as it lives if it has a `name`, by which any program may
    /// ask for it, and else as long as one refers to it.
    fn host_node(&mut self, name: Option<String>, service: Arc<dyn HostService>) -> u64 {
        let host = self.host_proc();
        // Any address its other nodes do not have: IDs only grow.
        let ptr = self.last_id;
        let node = self.new_node(host, ptr, 0, 0);
        if name.is_some() {
            self.hold_forever(node);
        } else {
            self.lend(node);
        }
        self.hosted.insert(node, Hosted { name, service });
        node
    }

    /// The address of `service`'s node, new if a reply carries it and no
    /// program has it.
    fn host_ptr(&mut self, service: Arc<dyn HostService>) -> u64 {
        let found = self.hosted.iter().find(|(_, h)| same(&h.service, &service));
        let node = match found {
            Some((&node, _)) => node,
            None => self.host_node(None, service),
        };
        self.nodes[&node].ptr
    }

    /// Registers every service the runtime answers with a new context
    /// manager.
    pub(super) fn register_all(&mut self) {
        let nodes: Vec<u64> = self
            .hosted
            .iter()
            .filter_map(|(&node, h)| h.name.as_ref().map(|_| node))
            .collect();
        let manager = self.manager.expect("a manager to register with");
        for node in nodes {
            // Queued for the manager's process all at once, not one after
            // another as one-way calls to a node are: then each is read
            // before any call made once the manager is up, and every
            // service is there for the first client.
            self.nodes.get_mut(&manager).expect("its node").has_async = false;
            self.register(node);
        }
    }

    /// Registers the runtime's service at `node` with the context
    /// manager: a one-way `addService`, as nothing waits for its reply.
    fn register(&mut self, node: u64) {
        let Some(host) = self.host else {
            return;
        };
        let Some(name) = self.hosted.get(&node).and_then(|h| h.name.clone()) else {
            return;
        };
        let mut data = Parcel::new();
        data.interface_token(SERVICE_MANAGER)
            .string(Some(&name))
            .binder(self.nodes[&node].ptr, 0)
            .bool(false)
            .i32(DUMP_FLAG_PRIORITY_DEFAULT);
        let (data, offsets) = data.into_parts();
        let tr = TransactionData {
            code: ADD_SERVICE,
            flags: TF_ONE_WAY,
            ..TransactionData::default()
        };
        let payload = Payload {
            data,
            offsets,
            buffers: Vec::new(),
            files: &|_| None,
        };
        // A manager that cannot take it (it has no buffer) is not one that
        // serves: the next one is registered with.
        let _ = self.call(host, HOST_SENDER, &tr, Ok(payload));
        // Nothing reads what the runtime's own thread is told.
        self.thread(host, HOST_TID).todo.clear();
    }

    /// Has `ear` hear the calls with `codes` of `interface`.
    pub(super) fn overhear(
        &mut self,
        interface: &'static str,
        codes: &'static [u32],
        ear: Arc<dyn Ear>,
    ) {
        self.host_proc();
        self.ears.push(Listens {
            interface,
            codes,
            ear,
        });
    }

    /// Who hears call `code` with parcel `data`, if any does.
    pub(super) fn ear(&self, code: u32, data: &[u8]) -> Option<Arc<dyn Ear>> {
        // Most calls end here, by their code.
        let mut ears = self.ears.iter().filter(|one| one.codes.contains(&code));
        let interface = |one: &Listens| {
            let named = super::parcel::Reader::new(data).interface_token();
            named.as_deref() == Some(one.interface)
        };
        ears.find(|one| interface(one))
            .map(|one| Arc::clone(&one.ear))
    }

    /// Has `ear` hear call `code` from thread `sender` of process `me`, with
    /// this data and the offsets of its objects. One that carries more than
    /// binders is not heard.
    pub(super) fn tell(
        &mut self,
        ear: &dyn Ear,
        (me, sender): (u64, Sender),
        code: u32,
        (data, offsets): (Vec<u8>, Vec<u64>),
    ) {
        let payload = Payload {
            data,
            offsets,
            buffers: Vec::new(),
            files: &|_| None,
        };
        let Ok(taken) = self.take_for_host((me, sender.tid), payload) else {
            return;
        };
        let heard = ear.hear(code, &taken.data, &taken.objects, sender);
        self.bury(taken.objects);
        let host = self.host.expect("the runtime's own process");
        for handle in heard.keeps {
            self.update_ref(host, handle, RefChange::IncStrong);
        }
        for handle in heard.done {
            self.update_ref(host, handle, RefChange::DecStrong);
        }
        self.release_holds(host, taken.holds);
    }

    /// The names of the services the runtime answers.
    pub(super) fn hosted_names(&self) -> Vec<&str> {
        self.hosted
            .values()
            .filter_map(|h| h.name.as_deref())
            .collect()
    }

    /// The runtime's service at `node`, if it is one.
    pub(super) fn hosted(&self, node: u64) -> Option<Arc<dyn HostService>> {
        self.hosted.get(&node).map(|h| Arc::clone(&h.service))
    }

    /// Answers a call from thread `sender` of process `me` to the
    /// runtime's `service`: its reply goes into the caller's buffer, read
    /// along with the call's `BR_TRANSACTION_COMPLETE`. The binders the
    /// call sends become the runtime's handles, held while it is answered
    /// and after only if the service keeps them; the one-way calls the
    /// reply asks for are sent once it is. The runtime takes no buffer
    /// objects, which only HIDL sends (`EINVAL`).
    pub(super) fn answer_hosted(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        payload: Payload<'_>,
        service: &dyn HostService,
    ) -> Result<(), Failure> {
        let host = self.host.expect("a service the runtime answers");
        let taken = self.take_for_host((me, sender.tid), payload)?;
        let answered = answer(service, tr.code, &taken.data, &taken.objects, sender);
        self.bury(taken.objects);
        let mut answered = answered;
        let first = answered.as_mut().ok().and_then(Parcel::take_first);
        let result = match first {
            Some(first) if tr.flags & TF_ONE_WAY == 0 => {
                let waits = Waits {
                    me,
                    sender,
                    flags: tr.flags,
                    then: first.then,
                    holds: taken.holds,
                };
                self.ask_as(first.handle, first.code, first.parcel, Asks::First(waits));
                return Ok(());
            }
            _ => self.answer_with(me, sender, tr, answered),
        };
        self.release_holds(host, taken.holds);
        result
    }

    /// Sends the reply `answered`, and the calls it asks to send after.
    fn answer_with(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        answered: Result<Parcel, i32>,
    ) -> Result<(), Failure> {
        let mut calls = Vec::new();
        let result = self.reply_hosted(me, sender, tr, answered, &mut calls);
        for (handle, code, parcel) in calls {
            self.send_from_host(handle, code, parcel);
        }
        result
    }

    /// Answers the call that `waits` for `reply`, unless its caller has gone.
    fn answer_waiting(&mut self, waits: Waits, reply: Option<(&[u8], &Objects)>) {
        let Waits {
            me,
            sender,
            flags,
            then,
            holds,
        } = waits;
        let answered = then(reply);
        if self.live_thread((me, sender.tid)).is_some() {
            let tr = TransactionData {
                flags,
                ..TransactionData::default()
            };
            if let Err((command, errno)) = self.answer_with(me, sender, &tr, answered) {
                self.thread(me, sender.tid).fail(command, errno);
            }
        }
        let host = self.host.expect("the runtime's own process");
        self.release_holds(host, holds);
    }

    /// Lets go of the files among `objects` once the lock is released.
    fn bury(&mut self, objects: Objects) {
        let files = objects.files.into_iter().map(|(_, file)| file);
        self.graveyard.extend(files);
    }

    /// Takes `payload`, sent to the runtime by thread `sender` of a Binder
    /// process. It takes no buffer objects, which only HIDL sends
    /// (`EINVAL`).
    fn take_for_host(
        &mut self,
        sender: (u64, Tid),
        payload: Payload<'_>,
    ) -> Result<Taken, Failure> {
        let host = self.host.expect("the runtime's own process");
        let Payload {
            mut data,
            offsets,
            buffers,
            files,
        } = payload;
        let found = objects::objects(&data, &offsets)
            .ok()
            .filter(|_| buffers.is_empty())
            .ok_or((BR_FAILED_REPLY, Errno::EINVAL))?;
        let mut none = objects::Scatter {
            buffers,
            offsets: Vec::new(),
            at: 0,
        };
        let translated = self.translate(sender, host, &mut data, &found, &mut none, files, true)?;
        let nodes = &self.procs[&host].nodes;
        let objects = Objects {
            services: found
                .iter()
                .filter(|&&(at, _)| u32_at(&data, at) == Some(BINDER_TYPE_BINDER))
                .filter_map(|&(at, _)| {
                    let node = nodes.get(&u64_at(&data, at + 8))?;
                    Some((at, Arc::clone(&self.hosted.get(node)?.service)))
                })
                .collect(),
            binders: found
                .iter()
                .filter(|&&(at, _)| u32_at(&data, at) == Some(BINDER_TYPE_HANDLE))
                .filter_map(|&(at, _)| Some((at, u32_at(&data, at + 8)?)))
                .collect(),
            files: translated
                .files
                .into_iter()
                // A descriptor is 8 bytes into its object.
                .filter_map(|(fd, file)| Some((usize::try_from(fd).ok()? - 8, file)))
                .collect(),
        };
        Ok(Taken {
            data,
            objects,
            holds: translated.holds,
        })
    }

    /// Makes a call that is replied to; see [`Callbacks::ask`].
    fn ask_from_host(&mut self, handle: u32, code: u32, parcel: Parcel, on_reply: OnReply) {
        self.ask_as(handle, code, parcel, Asks::Service(on_reply));
    }

    fn ask_as(&mut self, handle: u32, code: u32, parcel: Parcel, asks: Asks) {
        let host = self.host.expect("the runtime's own process");
        let mut free = HOST_TID + 1;
        while self.asked.0.contains_key(&free) {
            free += 1;
        }
        self.asked.0.insert(free, asks);
        let sender = Sender {
            tid: free,
            ..HOST_SENDER
        };
        match self.call_from_host(sender, handle, code, 0, parcel) {
            // Nothing reads what the runtime's own thread is told.
            Ok(()) => self.thread(host, free).todo.clear(),
            Err(_) => self.host_reply_failed(free),
        }
    }

    /// Whether `id` is the runtime's own Binder process.
    pub(super) fn is_host(&self, id: u64) -> bool {
        self.host == Some(id)
    }

    /// Takes the reply `tr` with `payload` from thread `replier` of a Binder
    /// process, to the call the runtime's thread `tid` made. `complete` is
    /// done once the replier was told of what it sent.
    pub(super) fn take_reply(
        &mut self,
        replier: (u64, Tid),
        tid: Tid,
        tr: &TransactionData,
        payload: Result<Payload<'_>, Errno>,
        complete: impl FnOnce(&mut Self),
    ) {
        let taken = payload
            .map_err(|errno| (BR_FAILED_REPLY, errno))
            .and_then(|payload| self.take_for_host(replier, payload));
        complete(self);
        let host = self.host.expect("the runtime's own process");
        // A reply that is only a status is a call that failed.
        let failed = tr.flags & TF_STATUS_CODE != 0;
        let Some(taken) = taken.ok() else {
            self.host_reply_failed(tid);
            return;
        };
        if failed {
            self.host_reply_failed(tid);
        } else {
            let reply = Some((&taken.data[..], &taken.objects));
            match self.asked_by(tid) {
                Some(Asks::Service(on_reply)) => {
                    let mut then = on_reply(reply);
                    for handle in then.take_kept() {
                        self.update_ref(host, handle, RefChange::IncStrong);
                    }
                    for (handle, code, parcel) in then.take_calls() {
                        self.send_from_host(handle, code, parcel);
                    }
                }
                Some(Asks::First(waits)) => self.answer_waiting(waits, reply),
                None => {}
            }
        }
        self.bury(taken.objects);
        self.release_holds(host, taken.holds);
    }

    /// Who takes the reply to the call of the runtime's thread `tid`, which
    /// is then done.
    fn asked_by(&mut self, tid: Tid) -> Option<Asks> {
        let host = self.host.expect("the runtime's own process");
        self.proc(host).threads.remove(&tid);
        self.asked.0.remove(&tid)
    }

    /// Tells who waits for the reply to the call of the runtime's thread
    /// `tid` that none comes.
    pub(super) fn host_reply_failed(&mut self, tid: Tid) {
        match self.asked_by(tid) {
            Some(Asks::Service(on_reply)) => {
                on_reply(None);
            }
            Some(Asks::First(waits)) => self.answer_waiting(waits, None),
            None => {}
        }
    }

    /// Sends the reply `answered` to a call from thread `sender` of
    /// process `me`, and gives what it asks to call after in `calls`.
    fn reply_hosted(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        answered: Result<Parcel, i32>,
        calls: &mut Vec<(u32, u32, Parcel)>,
    ) -> Result<(), Failure> {
        let host = self.host.expect("a service the runtime answers");
        let answered = answered.map(|mut parcel| {
            for desc in parcel.take_kept() {
                self.update_ref(host, desc, RefChange::IncStrong);
            }
            *calls = parcel.take_calls();
            parcel
        });
        if tr.flags & TF_ONE_WAY != 0 {
            self.thread(me, sender.tid)
                .todo
                .push_back(Item::now(Work::Return(BR_TRANSACTION_COMPLETE)));
            return Ok(());
        }
        let reply_tr = TransactionData {
            flags: if answered.is_ok() { 0 } else { TF_STATUS_CODE },
            ..TransactionData::default()
        };
        let (data, offsets, files) = match answered {
            Ok(parcel) => self.host_parts(parcel),
            Err(status) => (status.to_le_bytes().to_vec(), Vec::new(), Vec::new()),
        };
        let reply = Payload {
            data,
            offsets,
            buffers: Vec::new(),
            files: &|number| files.get(usize::try_from(number).ok()?).cloned(),
        };
        // Files go back only to a caller that takes them, as from any
        // other replier.
        let accept_fds = tr.flags & TF_ACCEPT_FDS != 0;
        let copied = self.copy_in(
            (host, HOST_TID),
            me,
            &reply_tr,
            reply,
            accept_fds,
            false,
            None,
        );
        // Nothing reads what the runtime's own thread is told.
        self.thread(host, HOST_TID).todo.clear();
        let copied = copied?;
        self.thread(me, sender.tid).todo.push_back(Item {
            work: Work::Return(BR_TRANSACTION_COMPLETE),
            deferred: true,
        });
        let id = self.new_id();
        self.transactions.insert(
            id,
            Transaction {
                from: None,
                from_parent: None,
                to_proc: me,
                to_thread: Some(sender.tid),
                to_parent: None,
                reply: true,
                received: false,
                data: copied.data,
                security_ctx: None,
                files: copied.files,
            },
        );
        self.give_thread(me, sender.tid, Item::now(Work::Transaction(id)));
        Ok(())
    }

    /// What the runtime sends of `parcel`: its data, with the nodes of the
    /// services in it filled in, its objects' offsets, and its files.
    fn host_parts(&mut self, mut parcel: Parcel) -> (Vec<u8>, Vec<u64>, Vec<Arc<Description>>) {
        self.take_back();
        let files = parcel.take_files();
        let services = parcel.take_services();
        let (mut data, offsets) = parcel.into_parts();
        for (at, service) in services {
            let ptr = self.host_ptr(service);
            let at = usize::try_from(at).expect("in the parcel") + 8;
            data[at..at + 8].copy_from_slice(&ptr.to_le_bytes());
        }
        (data, offsets, files)
    }

    /// Sends the one-way call `code`, with `parcel`, from the runtime's
    /// thread to its handle `handle`. A call that cannot go is dropped, as
    /// a one-way call's failure tells its sender nothing it could act on.
    fn send_from_host(&mut self, handle: u32, code: u32, parcel: Parcel) {
        let host = self.host.expect("a service the runtime answers");
        let _ = self.call_from_host(HOST_SENDER, handle, code, TF_ONE_WAY, parcel);
        self.thread(host, HOST_TID).todo.clear();
    }

    /// Makes call `code` with `parcel` and `flags` from `sender`, a thread
    /// of the runtime's own process, to its handle `handle`.
    fn call_from_host(
        &mut self,
        sender: Sender,
        handle: u32,
        code: u32,
        flags: u32,
        parcel: Parcel,
    ) -> Result<(), Failure> {
        let host = self.host.expect("a service the runtime answers");
        let (data, offsets, files) = self.host_parts(parcel);
        let tr = TransactionData {
            target: u64::from(handle),
            code,
            flags,
            ..TransactionData::default()
        };
        let payload = Payload {
            data,
            offsets,
            buffers: Vec::new(),
            files: &|number| files.get(usize::try_from(number).ok()?).cloned(),
        };
        self.call(host, sender, &tr, Ok(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_dropped_once_the_device_is_unlocked() {
        let context = Context::new(crate::binder::DEVICES[0]);
        // Dropping one of these locks the device.
        let device = crate::binder::Binder::open(&context, 1);
        let file = Arc::new(Description::binder(device, 0));
        let held = Arc::downgrade(&file);
        let mut state = context.lock();
        state.bury(Objects {
            files: vec![(0, file)],
            ..Objects::default()
        });
        assert_eq!(held.strong_count(), 1);
        drop(state);
        assert_eq!(held.strong_count(), 0);
    }

    #[test]
    fn stable_interfaces_end_with_their_version_and_hash() {
        // As every AIDL stub numbers them: the version last, the hash before.
        assert_eq!(GET_INTERFACE_VERSION, 16_777_215);
        assert_eq!(GET_INTERFACE_HASH, 16_777_214);
    }

    /// A service that answers every call of its own with its code.
    #[derive(Debug)]
    struct Echo(Option<Version>);

    impl HostService for Echo {
        fn descriptor(&self) -> &str {
            "echo"
        }

        fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
            Parcel::ok(|r| {
                r.i32(i32::try_from(code).expect("a call's code"));
            })
        }

        fn version(&self) -> Option<Version> {
            self.0
        }
    }

    #[test]
    fn the_runtime_answers_a_stable_interfaces_version_and_hash() {
        let reply = |service: &Echo, code| {
            answer(service, code, &[], &Objects::default(), HOST_SENDER).map(Parcel::into_data)
        };
        let ok = |write: &dyn Fn(&mut Parcel)| Parcel::ok(|r| write(r)).map(Parcel::into_data);
        let stable = Echo(Some(Version {
            number: 3,
            hash: "abc",
        }));
        assert_eq!(
            reply(&stable, GET_INTERFACE_VERSION),
            ok(&|r| {
                r.i32(3);
            })
        );
        assert_eq!(
            reply(&stable, GET_INTERFACE_HASH),
            ok(&|r| {
                r.string(Some("abc"));
            })
        );
        assert_eq!(
            reply(&stable, 7),
            ok(&|r| {
                r.i32(7);
            })
        );
        // A service of no stable interface answers them as its own.
        let unstable = Echo(None);
        for code in [GET_INTERFACE_VERSION, GET_INTERFACE_HASH] {
            let own = i32::try_from(code).expect("a call's code");
            assert_eq!(
                reply(&unstable, code),
                ok(&|r| {
                    r.i32(own);
                })
            );
        }
        assert_eq!(
            reply(&stable, LAST_CALL_TRANSACTION + 1),
            Err(UNKNOWN_TRANSACTION)
        );
    }

    #[test]
    fn statuses_are_libbinders() {
        // Linux's errno values, negated, whatever the host's are.
        assert_eq!(UNKNOWN_TRANSACTION, -74, "-EBADMSG");
        assert_eq!(BAD_VALUE, -22, "-EINVAL");
    }
}
