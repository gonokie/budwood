//! Shows the notifications of the app that is this Mac app, as macOS shows
//! those of others, and how many there are at its icon in the Dock.
//!
//! macOS asks the user, at the first, whether the app may. It shows none while
//! the app is in front. One that is clicked brings the app's window to the
//! front, and does in it what Android's app wants (`notices.rs`).

use std::collections::BTreeSet;
use std::ffi::{CStr, c_char, c_ulong, c_void};
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::app::{class_addMethod, objc_allocateClassPair, objc_registerClassPair};
use super::{Id, app, class, far, objc_msgSend, pooled, sel_registerName, selector, soon, string};
use crate::bundle;

#[link(name = "UserNotifications", kind = "framework")]
unsafe extern "C" {}

unsafe extern "C" {
    static _NSConcreteGlobalBlock: [*const c_void; 32];
}

/// `UNAuthorizationOptions`: a count at the icon, and what is shown.
const MAY: u64 = 1 | 4;
/// `UNNotificationInterruptionLevelPassive`: it is only listed.
const PASSIVE: u64 = 0;

/// A block, as clang lays it out.
#[repr(C)]
struct Block<F> {
    class: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: F,
    size: *const Size,
}

/// What a block without anything of its own says of itself.
#[repr(C)]
struct Size {
    reserved: c_ulong,
    size: c_ulong,
}

/// What macOS calls once it knows whether the app may.
type OnMay = unsafe extern "C" fn(*const c_void, bool, Id);

// SAFETY: neither is ever changed.
unsafe impl Sync for Block<OnMay> {}

static SIZE: Size = Size {
    reserved: 0,
    size: size_of::<Block<OnMay>>() as c_ulong,
};

/// `BLOCK_IS_GLOBAL`: it is never copied or freed.
const IS_GLOBAL: i32 = 1 << 28;

static ON_MAY: Block<OnMay> = Block {
    class: (&raw const _NSConcreteGlobalBlock).cast(),
    flags: IS_GLOBAL,
    reserved: 0,
    invoke: may,
    size: &raw const SIZE,
};

/// A notification to show.
#[derive(Debug)]
struct Notice {
    key: String,
    title: String,
    text: String,
    quiet: bool,
}

/// Those that wait for the user to let the app show them.
static WAIT: Mutex<Vec<Notice>> = Mutex::new(Vec::new());
/// The keys of those there are.
static THERE: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// macOS's center for them. Only a Mac app has one.
fn center() -> Id {
    let center = class(c"UNUserNotificationCenter");
    send!(center, c"currentNotificationCenter"; Id)
}

fn text(text: &str) -> Id {
    // One with a NUL in it is shown up to that.
    let text = text.split('\0').next().unwrap_or_default();
    string(&std::ffi::CString::new(text).unwrap_or_default())
}

/// Has clicks be heard, if this is a Mac app. Before the app has started, so
/// that it hears the one that started it.
pub(super) fn prepare() {
    if !bundle::is_own() {
        return;
    }
    let method = clicked as *const c_void;
    let name = c"userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:";
    // SAFETY: a new class of a name of budwood's own, made once.
    let made = unsafe { objc_allocateClassPair(class(c"NSObject"), c"BudwoodNotices".as_ptr(), 0) };
    // SAFETY: the class is not registered yet, and the method takes three
    // objects and returns nothing, as its type says.
    unsafe { class_addMethod(made, selector(name), method, c"v@:@@@?".as_ptr()) };
    // SAFETY: made above.
    unsafe { objc_registerClassPair(made) };
    // The center does not keep it, so nothing lets go of it.
    let delegate = send!(made, c"new"; Id);
    send!(center(), c"setDelegate:", delegate => Id; ());
}

/// A notification was clicked.
unsafe extern "C" fn clicked(_: Id, _: Id, _: Id, response: Id, done: Id) {
    let notification = send!(response, c"notification"; Id);
    let request = send!(notification, c"request"; Id);
    let key = send!(request, c"identifier"; Id);
    let key = send!(key, c"UTF8String"; *const c_char);
    if !key.is_null() {
        // SAFETY: a C string, which lives as long as the response.
        let key = unsafe { CStr::from_ptr(key) };
        far::far().noticed(&key.to_string_lossy());
    }
    soon(front, null_mut());
    if !done.is_null() {
        // SAFETY: a block that takes nothing, which macOS waits for.
        let block = unsafe { &*done.cast::<Block<unsafe extern "C" fn(Id)>>() };
        // SAFETY: as above.
        unsafe { (block.invoke)(done) };
    }
}

unsafe extern "C" fn front(_: *mut c_void) {
    pooled(app::to_front);
}

/// Shows a notification, in place of the one there is with its `key`: only in
/// the list if it is `quiet`.
pub(super) fn show(key: String, title: String, text: String, quiet: bool) {
    if !bundle::is_own() {
        return;
    }
    lock(&THERE).insert(key.clone());
    lock(&WAIT).push(Notice {
        key,
        title,
        text,
        quiet,
    });
    soon(ask, null_mut());
}

/// Takes the one with `key` away.
pub(super) fn hide(key: &str) {
    if !bundle::is_own() || !lock(&THERE).remove(key) {
        return;
    }
    lock(&WAIT).retain(|notice| notice.key != key);
    pooled(|| {
        let keys = send!(class(c"NSArray"), c"arrayWithObject:", text(key) => Id; Id);
        send!(center(), c"removeDeliveredNotificationsWithIdentifiers:", keys => Id; ());
    });
    soon(count, null_mut());
}

/// Asks whether the app may show them, which macOS asks the user once.
unsafe extern "C" fn ask(_: *mut c_void) {
    pooled(|| {
        send!(
            center(),
            c"requestAuthorizationWithOptions:completionHandler:",
            MAY => u64,
            &raw const ON_MAY => *const Block<OnMay>;
            ()
        );
    });
}

/// It may, or not: shows those that waited, or forgets them.
unsafe extern "C" fn may(_: *const c_void, may: bool, _: Id) {
    let notices = std::mem::take(&mut *lock(&WAIT));
    if !may {
        return;
    }
    pooled(|| {
        for notice in notices {
            add(&notice);
        }
    });
    soon(count, null_mut());
}

fn add(notice: &Notice) {
    let content = send!(class(c"UNMutableNotificationContent"), c"new"; Id);
    send!(content, c"setTitle:", text(&notice.title) => Id; ());
    send!(content, c"setBody:", text(&notice.text) => Id; ());
    if notice.quiet {
        send!(content, c"setInterruptionLevel:", PASSIVE => u64; ());
    }
    let request = send!(
        class(c"UNNotificationRequest"),
        c"requestWithIdentifier:content:trigger:",
        text(&notice.key) => Id,
        content => Id,
        null_mut() => Id;
        Id
    );
    send!(content, c"release"; ());
    send!(
        center(),
        c"addNotificationRequest:withCompletionHandler:",
        request => Id,
        null_mut() => Id;
        ()
    );
}

/// Shows at the app's icon how many there are.
unsafe extern "C" fn count(_: *mut c_void) {
    let count = lock(&THERE).len();
    pooled(|| {
        let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
        let tile = send!(app, c"dockTile"; Id);
        let label = if count == 0 {
            null_mut()
        } else {
            text(&count.to_string())
        };
        send!(tile, c"setBadgeLabel:", label => Id; ());
    });
}
