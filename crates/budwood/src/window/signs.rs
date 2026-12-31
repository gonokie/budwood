//! Signs in to an app with the Mac's own browser, where the user's passwords
//! are, and where they may be signed in already.
//!
//! macOS has sessions for that: it asks the user, opens the page in their
//! browser, and gives what the page leads back to only to who began it. If it
//! cannot, Android's browser shows the page.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};

use super::app::{class_addMethod, objc_allocateClassPair, objc_registerClassPair};
use super::block::Block;
use super::{Id, app, class, far, objc_msgSend, pooled, sel_registerName, selector, soon, string};

#[link(name = "AuthenticationServices", kind = "framework")]
unsafe extern "C" {}

/// `ASWebAuthenticationSessionErrorCodeCanceledLogin`: the user did not want it.
const CANCELED: i64 = 1;

/// What macOS calls once it is over: with a link, or why there is none.
type OnEnd = unsafe extern "C" fn(*const c_void, Id, Id);

static ON_END: Block<OnEnd> = Block::new(ended);

/// The session there is, or null. Only the main thread has it.
static SESSION: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// Has the user sign in at the page `link`, which leads back to a link with
/// `scheme`. One begun before ends.
pub(super) fn begin(link: &str, scheme: &str) {
    let (Ok(link), Ok(scheme)) = (CString::new(link), CString::new(scheme)) else {
        far::far().signed(None);
        return;
    };
    soon(start, Box::into_raw(Box::new((link, scheme))).cast());
}

unsafe extern "C" fn start(asked: *mut c_void) {
    // SAFETY: `begin` made it for this alone.
    let asked = unsafe { Box::from_raw(asked.cast::<(CString, CString)>()) };
    if !pooled(|| open(&asked.0, &asked.1)) {
        far::far().signed(None);
    }
}

/// Lets go of the session there is.
fn forget() {
    let session = SESSION.swap(null_mut(), Ordering::Relaxed);
    send!(session, c"cancel"; ());
    send!(session, c"release"; ());
}

/// Whether macOS began a session.
fn open(link: &CStr, scheme: &CStr) -> bool {
    forget();
    let link = send!(class(c"NSURL"), c"URLWithString:", string(link) => Id; Id);
    if link.is_null() {
        return false;
    }
    let session = send!(class(c"ASWebAuthenticationSession"), c"alloc"; Id);
    let session = send!(
        session,
        c"initWithURL:callbackURLScheme:completionHandler:",
        link => Id,
        string(scheme) => Id,
        &raw const ON_END => *const Block<OnEnd>;
        Id
    );
    SESSION.store(session, Ordering::Relaxed);
    send!(session, c"setPresentationContextProvider:", provider() => Id; ());
    send!(session, c"start"; bool)
}

/// What tells macOS which window it is for. There is one, kept for good.
fn provider() -> Id {
    static PROVIDER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    unsafe extern "C" fn window(_: Id, _: Id, _: Id) -> Id {
        app::first_window()
    }
    let provider = PROVIDER.load(Ordering::Relaxed);
    if !provider.is_null() {
        return provider;
    }
    // SAFETY: a new class of a name of budwood's own, made once.
    let made = unsafe { objc_allocateClassPair(class(c"NSObject"), c"BudwoodSigns".as_ptr(), 0) };
    let name = selector(c"presentationAnchorForWebAuthenticationSession:");
    // SAFETY: the class is not registered yet, and the method takes and returns
    // an object, as its type says.
    unsafe { class_addMethod(made, name, window as *const c_void, c"@@:@".as_ptr()) };
    // SAFETY: made above.
    unsafe { objc_registerClassPair(made) };
    let provider = send!(made, c"new"; Id);
    PROVIDER.store(provider, Ordering::Relaxed);
    provider
}

/// The session is over. macOS says so on the main thread.
unsafe extern "C" fn ended(_: *const c_void, link: Id, error: Id) {
    if link.is_null() {
        // One that another took the place of was cancelled too.
        if send!(error, c"code"; i64) != CANCELED {
            far::far().signed(None);
        }
        return;
    }
    let link = send!(link, c"absoluteString"; Id);
    let link = send!(link, c"UTF8String"; *const c_char);
    if !link.is_null() {
        // SAFETY: a C string, which lives as long as the link.
        let link = unsafe { CStr::from_ptr(link) }.to_string_lossy();
        far::far().signed(Some(link.into_owned()));
        app::to_front();
    }
}
