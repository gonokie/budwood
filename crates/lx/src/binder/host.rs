//! Binder services the runtime answers itself.
//!
//! A [`HostService`] is a node of the runtime's own Binder process, which
//! no guest thread serves: a call to it is answered on the host as it is
//! sent, and its reply reaches the caller as any other would. Replies
//! carry plain data only. Each service is registered with the context
//! manager under its name, as a service would register itself, once a
//! process becomes the manager (again, if one goes and another comes), so
//! that guest processes find it through servicemanager like any other.

use std::sync::Arc;

use super::parcel::Parcel;
use super::{
    BR_TRANSACTION_COMPLETE, Failure, Item, Payload, Sender, State, TF_ACCEPT_FDS, TF_ONE_WAY,
    Transaction, TransactionData, Work,
};
use crate::process::Tid;

/// `PING_TRANSACTION`, `'_PNG'`: whether the node is there.
pub const PING_TRANSACTION: u32 = 0x5f50_4e47;
/// `INTERFACE_TRANSACTION`, `'_NTF'`: the node's interface descriptor.
pub const INTERFACE_TRANSACTION: u32 = 0x5f4e_5446;
/// `LAST_CALL_TRANSACTION`: the last code an interface's own calls use.
pub const LAST_CALL_TRANSACTION: u32 = 0x00ff_ffff;
/// `UNKNOWN_TRANSACTION`, libbinder's status for a code a node does not
/// know: `-EBADMSG`.
pub const UNKNOWN_TRANSACTION: i32 = -74;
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

/// A service the runtime answers, on the host.
pub trait HostService: Send + Sync + std::fmt::Debug {
    /// Its interface descriptor, as `INTERFACE_TRANSACTION` gives it.
    fn descriptor(&self) -> &str;

    /// Answers call `code` with parcel `data` from `sender`: the reply, or
    /// the status a call that failed gives. The reply may carry the
    /// runtime's services ([`Parcel::service`]) and files ([`Parcel::file`]),
    /// and no other object. It
    /// runs with the device locked, so it must not use Binder itself.
    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32>;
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
/// and its own.
fn answer(
    service: &dyn HostService,
    code: u32,
    data: &[u8],
    sender: Sender,
) -> Result<Parcel, i32> {
    match code {
        PING_TRANSACTION => Ok(Parcel::new()),
        INTERFACE_TRANSACTION => {
            let mut reply = Parcel::new();
            reply.string(Some(service.descriptor()));
            Ok(reply)
        }
        1..=LAST_CALL_TRANSACTION => service.call(code, data, sender),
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
        let sender = Sender {
            tid: HOST_TID,
            pid: 0,
            euid: 0,
        };
        let payload = Payload {
            data,
            offsets,
            files: &|_| None,
        };
        // A manager that cannot take it (it has no buffer) is not one that
        // serves: the next one is registered with.
        let _ = self.call(host, sender, &tr, Ok(payload));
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
    /// along with the call's `BR_TRANSACTION_COMPLETE`. Of what the call
    /// sent, only its data is looked at: objects in it are not translated,
    /// and descriptors not taken.
    pub(super) fn answer_hosted(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        data: &[u8],
        service: &dyn HostService,
    ) -> Result<(), Failure> {
        let host = self.host.expect("a service the runtime answers");
        let answered = answer(service, tr.code, data, sender);
        let thread = self.thread(me, sender.tid);
        if tr.flags & TF_ONE_WAY != 0 {
            thread
                .todo
                .push_back(Item::now(Work::Return(BR_TRANSACTION_COMPLETE)));
            return Ok(());
        }
        let mut files = Vec::new();
        let ((data, offsets), flags) = match answered {
            Ok(mut parcel) => {
                files = parcel.take_files();
                let services = parcel.take_services();
                let (mut data, offsets) = parcel.into_parts();
                for (at, service) in services {
                    let ptr = self.host_ptr(service);
                    let at = usize::try_from(at).expect("in the reply") + 8;
                    data[at..at + 8].copy_from_slice(&ptr.to_le_bytes());
                }
                ((data, offsets), 0)
            }
            Err(status) => ((status.to_le_bytes().to_vec(), Vec::new()), TF_STATUS_CODE),
        };
        let reply_tr = TransactionData {
            flags,
            ..TransactionData::default()
        };
        let reply = Payload {
            data,
            offsets,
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
                data: copied.data,
                security_ctx: None,
                files: copied.files,
            },
        );
        self.give_thread(me, sender.tid, Item::now(Work::Transaction(id)));
        Ok(())
    }
}
