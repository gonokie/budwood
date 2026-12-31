//! The Mac's clipboard: what is pasted into Android's text fields, and what its
//! apps copy ([`crate::clipboard`]).

use std::ffi::{CStr, c_void};

use super::notify::text;
use super::{Id, class, objc_msgSend, pooled, sel_registerName, soon, string, writing};
use crate::clipboard::Copied;

/// `NSPasteboardTypeString`.
const TEXT: &CStr = c"public.utf8-plain-text";
/// What programs that keep what was copied leave alone, by an agreement
/// (nspasteboard.org).
const CONCEALED: &CStr = c"org.nspasteboard.ConcealedType";
/// `NSPasteboardContentsCurrentHostOnly`: not for the user's other devices.
const THIS_MAC: u64 = 1;
/// The most that is pasted, in bytes: Android's apps take no more than a
/// megabyte at once, of all that is said to them.
const LONGEST: usize = 256 << 10;

/// The Mac's own.
fn general() -> Id {
    send!(class(c"NSPasteboard"), c"generalPasteboard"; Id)
}

/// The text the user pastes, or why there is none.
pub(super) fn text_to_paste() -> Result<String, &'static str> {
    text_on(general())
}

fn text_on(board: Id) -> Result<String, &'static str> {
    let written = send!(board, c"stringForType:", string(TEXT) => Id; Id);
    let text = writing::read(written);
    if text.is_empty() {
        Err("there is no text on the clipboard")
    } else if text.len() > LONGEST {
        Err("the text on the clipboard is too long for Android")
    } else {
        // Android ends a line as Unix does.
        Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
    }
}

/// Puts what an app copied there, if the user uses the app: another Mac app's
/// user does not expect what they copied to be gone.
pub(crate) fn put(copied: Copied) {
    unsafe extern "C" fn put(copied: *mut c_void) {
        // SAFETY: made below for this alone.
        let copied = unsafe { Box::from_raw(copied.cast::<Copied>()) };
        pooled(|| {
            let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            if send!(app, c"isActive"; bool) {
                put_on(general(), &copied);
            }
        });
    }
    soon(put, Box::into_raw(Box::new(copied)).cast());
}

fn put_on(board: Id, copied: &Copied) {
    let options = if copied.hidden { THIS_MAC } else { 0 };
    send!(board, c"prepareForNewContentsWithOptions:", options => u64; i64);
    let copied_text = text(&copied.text);
    send!(board, c"setString:forType:", copied_text => Id, string(TEXT) => Id; bool);
    if copied.hidden {
        send!(board, c"setString:forType:", string(c"") => Id, string(CONCEALED) => Id; bool);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_goes_there_and_back() {
        pooled(|| {
            // One that no other program knows.
            let board = send!(class(c"NSPasteboard"), c"pasteboardWithUniqueName"; Id);
            assert!(text_on(board).is_err(), "nothing yet");
            let has = |kind: &CStr| {
                let types = send!(board, c"types"; Id);
                send!(types, c"containsObject:", string(kind) => Id; bool)
            };
            let put = |text: &str, hidden| {
                let text = text.into();
                put_on(board, &Copied { text, hidden });
            };
            put("héllo 👋", false);
            assert_eq!(text_on(board), Ok("héllo 👋".into()));
            assert!(!has(CONCEALED));
            put("secret", true);
            assert_eq!(text_on(board), Ok("secret".into()));
            assert!(has(CONCEALED));
            put("a\r\nb\rc\nd", false);
            assert_eq!(text_on(board), Ok("a\nb\nc\nd".into()));
            put(&"a".repeat(LONGEST + 1), false);
            assert!(text_on(board).is_err(), "too long");
            send!(board, c"releaseGlobally"; ());
        });
    }

    #[test]
    fn macos_calls_text_so() {
        #[link(name = "AppKit", kind = "framework")]
        unsafe extern "C" {
            static NSPasteboardTypeString: Id;
        }
        pooled(|| {
            // SAFETY: a constant of the framework's.
            let is = unsafe { NSPasteboardTypeString };
            assert!(send!(is, c"isEqualToString:", string(TEXT) => Id; bool));
        });
    }
}
