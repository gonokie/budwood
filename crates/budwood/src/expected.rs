//! Services of Android's that budwood calls: servicemanager tells of them
//! once they are there.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{Callbacks, HostService, SERVICE_MANAGER, UNKNOWN_TRANSACTION};
use lx::binder::parcel::Parcel;

/// `IServiceManager.registerForNotifications`'s code, and
/// `IServiceCallback.onRegistration`'s.
const REGISTER_FOR_NOTIFICATIONS: u32 = 7;
const ON_REGISTRATION: u32 = 1;

/// What is told of a service, by its handle, each time one is registered.
type OnService = Box<dyn Fn(u32) + Send + Sync>;

/// Has `on_service` told of the service `name`, now if it is there. The
/// handle it is given is kept. It runs while a call is answered, so it must
/// not use Binder. There must be a context manager.
pub(crate) fn expect(callbacks: &Callbacks, name: &str, on_service: OnService) {
    let mut call = Parcel::new();
    call.interface_token(SERVICE_MANAGER)
        .string(Some(name))
        .service(Arc::new(Expected(on_service)));
    callbacks.send(vec![(0, REGISTER_FOR_NOTIFICATIONS, call)], &[]);
}

/// `IServiceCallback`, which servicemanager tells.
struct Expected(OnService);

impl std::fmt::Debug for Expected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Expected")
    }
}

impl HostService for Expected {
    fn descriptor(&self) -> &str {
        "android.os.IServiceCallback"
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_binders(code, data, &[], sender)
    }

    fn call_with_binders(
        &self,
        code: u32,
        _data: &[u8],
        binders: &[u32],
        _sender: Sender,
    ) -> Result<Parcel, i32> {
        if code != ON_REGISTRATION {
            return Err(UNKNOWN_TRANSACTION);
        }
        let mut reply = Parcel::new();
        if let &[service] = binders {
            reply.keep(service);
            (self.0)(service);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn it_is_told_of_the_service() {
        let told = Arc::new(Mutex::new(Vec::new()));
        let services = Arc::clone(&told);
        let expected = Expected(Box::new(move |service| {
            services.lock().unwrap().push(service);
        }));
        let sender = Sender {
            tid: 1,
            pid: 1,
            euid: 1000,
        };
        let call = |code, binders: &[u32]| expected.call_with_binders(code, &[], binders, sender);
        assert_eq!(call(1, &[7]).unwrap().kept(), [7]);
        assert!(call(1, &[]).unwrap().kept().is_empty());
        assert!(matches!(call(2, &[8]), Err(UNKNOWN_TRANSACTION)));
        assert_eq!(*told.lock().unwrap(), [7]);
    }
}
