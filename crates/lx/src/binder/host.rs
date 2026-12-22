//! Binder services the runtime answers itself.
//!
//! A [`HostService`] is a node of the runtime's own Binder process, which
//! no guest thread serves: a call to it is answered on the host as it is
//! sent, and its reply reaches the caller as any other would. Replies
//! carry data, the runtime's services and files; the binders a call sends
//! become the runtime's handles, which a service may keep and call back,
//! one way: with a reply, or later, through [`Callbacks`]. Each service is registered with the context
//! manager under its name, as a service would register itself, once a
//! process becomes the manager (again, if one goes and another comes), so
//! that guest processes find it through servicemanager like any other.

use std::sync::{Arc, Weak};

use super::objects::{self, BINDER_TYPE_BINDER, BINDER_TYPE_HANDLE, u32_at, u64_at};
use super::parcel::Parcel;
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

/// A service, and the name it is registered under, if it is: one a reply
/// carried is reached through that reply alone.
#[derive(Debug, Clone)]
pub(super) struct Hosted {
    name: Option<String>,
    service: Arc<dyn HostService>,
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
    /// holds as long as it lives.
    fn host_node(&mut self, name: Option<String>, service: Arc<dyn HostService>) -> u64 {
        let host = self.host_proc();
        // Any address its other nodes do not have: IDs only grow.
        let ptr = self.last_id;
        let node = self.new_node(host, ptr, 0, 0);
        self.hold_forever(node);
        self.hosted.insert(node, Hosted { name, service });
        node
    }

    /// The address of `service`'s node, new if a reply carries it for the
    /// first time.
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
        let translated = self.translate(
            (me, sender.tid),
            host,
            &mut data,
            &found,
            &mut none,
            files,
            true,
        )?;
        let nodes = &self.procs[&host].nodes;
        let sent = Objects {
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
        let answered = answer(service, tr.code, &data, &sent, sender);
        self.graveyard
            .extend(sent.files.into_iter().map(|(_, file)| file));
        let mut calls = Vec::new();
        let result = self.reply_hosted(me, sender, tr, answered, &mut calls);
        for (handle, code, parcel) in calls {
            self.send_from_host(handle, code, parcel);
        }
        self.release_holds(host, translated.holds);
        result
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
        let (data, offsets, files) = self.host_parts(parcel);
        let tr = TransactionData {
            target: u64::from(handle),
            code,
            flags: TF_ONE_WAY,
            ..TransactionData::default()
        };
        let payload = Payload {
            data,
            offsets,
            buffers: Vec::new(),
            files: &|number| files.get(usize::try_from(number).ok()?).cloned(),
        };
        let _ = self.call(host, HOST_SENDER, &tr, Ok(payload));
        self.thread(host, HOST_TID).todo.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
