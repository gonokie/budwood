//! What the tests of budwood's Binder services share.

use lx::binder::Sender;
use lx::binder::host::HostService;
use lx::binder::parcel::Parcel;

/// A system process's thread, calling.
pub(crate) const SENDER: Sender = Sender {
    tid: 1,
    pid: 1,
    euid: 1000,
};

/// What `service` replies to call `code` with no arguments: its data.
pub(crate) fn reply(service: &dyn HostService, code: u32) -> Result<Vec<u8>, i32> {
    service.call(code, &[], SENDER).map(Parcel::into_data)
}

/// A parcel of 32-bit words.
pub(crate) fn words(words: &[i32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}
