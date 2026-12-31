//! What the tests of budwood's Binder services share.

use std::ops::Deref;
use std::path::{Path, PathBuf};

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

/// The bytes that `hex` has.
pub(crate) fn bytes(hex: &str) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).expect("hex");
    let two = hex.as_bytes().as_chunks::<2>().0.iter();
    two.map(|&[high, low]| u8::try_from(digit(high) << 4 | digit(low)).expect("a byte"))
        .collect()
}

/// A directory of a test's own, which is removed after.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        let name = format!("budwood-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).expect("a new directory");
        Self(path)
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
