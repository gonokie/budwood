//! Listens with the Mac's microphone, for the app that is this Mac app.
//!
//! macOS asks the user, at the first, whether the app may, and shows its
//! indicator while it does. It listens only while an app in Android records
//! (`microphone.rs`). A program that is no Mac app does not, as macOS would ask
//! for the Terminal it runs in.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use super::block::Block;
use super::film::{Device, may, queue_of};
use super::{Id, dispatch_async_f, far, pooled};
use crate::bundle;
use crate::core_audio::input::Input;
use crate::link::Message;
use crate::microphone;

#[link(name = "AVFoundation", kind = "framework")]
unsafe extern "C" {
    static AVMediaTypeAudio: Id;
}

/// Whether Android wants to hear.
static WANTED: AtomicBool = AtomicBool::new(false);

/// Listens, or no longer.
pub(super) fn want(wanted: bool) {
    if bundle::is_own() {
        WANTED.store(wanted, Ordering::Relaxed);
        soon();
    } else if wanted {
        microphone::cannot_listen();
    }
}

fn soon() {
    static QUEUE: OnceLock<usize> = OnceLock::new();
    let queue = queue_of(&QUEUE, c"budwood.listen");
    // SAFETY: a function that takes nothing, on a queue that is never freed.
    unsafe { dispatch_async_f(queue, null_mut(), follow) };
}

/// The user has said whether it may.
static ANSWERED: Block<unsafe extern "C" fn(Id, bool)> = Block::new(answered);

unsafe extern "C" fn answered(_: Id, _: bool) {
    soon();
}

/// Starts or stops as is wanted, on its queue.
unsafe extern "C" fn follow(_: *mut c_void) {
    static INPUT: Mutex<Option<Input>> = Mutex::new(None);
    pooled(|| {
        let mut input = INPUT.lock().unwrap_or_else(PoisonError::into_inner);
        if !WANTED.load(Ordering::Relaxed) {
            *input = None;
        } else if input.is_none() && may(&microphone()) {
            *input = Input::listen(heard);
            if input.is_none() {
                eprintln!("budwood: an app wants to record sound, and the Mac has no microphone");
            }
        }
    });
}

fn microphone() -> Device {
    Device {
        // SAFETY: a constant of the framework's.
        media: unsafe { AVMediaTypeAudio },
        why: "NSMicrophoneUsageDescription",
        does: "listen",
        setting: "Microphone",
        answered: &ANSWERED,
    }
}

fn heard(samples: &[u8]) {
    far::far().say(Message::Sound {
        samples: samples.to_vec(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_is_no_mac_app_does_not_listen() {
        want(true);
        assert!(!WANTED.load(Ordering::Relaxed));
    }
}
