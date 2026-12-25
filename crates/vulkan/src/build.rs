//! Making pipelines without the process: others of its threads go on.
//!
//! The host compiles shaders for them, which can take long.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::host::{Arguments, Entry};
use crate::marshal::Copies;
use crate::memory::Host;
use crate::registry::Object;
use crate::wait::{Going, Waits};

/// The functions whose work is done so.
pub(crate) fn builds(name: &str) -> bool {
    matches!(
        name,
        "vkCreateGraphicsPipelines" | "vkCreateComputePipelines"
    )
}

/// Pipelines being made. It needs neither the driver nor the program, and
/// until it is dropped its device stays.
#[derive(Debug)]
pub struct Build {
    host: Host,
    entry: Entry,
    arguments: Arguments,
    copies: Copies,
    /// What the host returned, once it has.
    returned: Mutex<Option<u64>>,
    ended: Condvar,
    /// Dropped after all else is done.
    _going: Going,
}

impl Build {
    /// A call to `entry` with `arguments`, whose first is the device, and
    /// which point to `copies`.
    pub(crate) fn new(
        host: Host,
        (entry, arguments): (Entry, Arguments),
        copies: Copies,
        waits: &Arc<Waits>,
    ) -> Self {
        Self {
            host,
            entry,
            arguments,
            copies,
            returned: Mutex::new(None),
            ended: Condvar::new(),
            _going: Waits::start(waits),
        }
    }

    fn returned(&self) -> MutexGuard<'_, Option<u64>> {
        // Every change leaves it whole.
        self.returned.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes them.
    pub fn run(&self) {
        // SAFETY: the function is the host's, and its arguments are of
        // copies that live as long as this, and of the host's objects: the
        // driver destroys none of those before this has ended.
        let returned = unsafe { self.host.library.call(self.entry, &self.arguments) };
        *self.returned() = Some(returned);
        self.ended.notify_all();
    }

    /// Returns once they are made, or could not be, if `object` is one that
    /// they are made with.
    pub(crate) fn end_with(&self, object: (Object, u64)) {
        if self.copies.passed.contains(&object) {
            let going = |returned: &mut Option<u64>| returned.is_none();
            drop(self.ended.wait_while(self.returned(), going));
        }
    }

    /// What the host returned, if it has, and the copies it wrote them to.
    /// They are then no longer destroyed with this.
    pub(crate) fn take(mut self) -> Option<(u64, Copies)> {
        let returned = (*self.returned())?;
        Some((returned, std::mem::take(&mut self.copies)))
    }
}

impl Drop for Build {
    /// Destroys the pipelines that nobody took.
    fn drop(&mut self) {
        for pipeline in self.copies.written() {
            let whole = [self.arguments.whole[0], pipeline, 0];
            // SAFETY: both are live, and nobody else knows the pipeline.
            unsafe { self.host.call("vkDestroyPipeline", &whole) };
        }
    }
}
