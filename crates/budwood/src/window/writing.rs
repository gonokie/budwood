//! What macOS's input methods and its emoji write to.
//!
//! A key whose Mac layout types it is Android's to read (`layout.rs`). With an
//! input method, as for Chinese or Japanese, several keys together write a word,
//! of which macOS shows choices. Then the keys go to that, as long as Android
//! has a text field to write in, and what it writes goes there (`text.rs`). A
//! key it has no use for, such as Return with nothing begun, is Android's again.

use std::ffi::{CStr, c_char, c_void};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use super::app::{class_addMethod, objc_allocateClassPair, objc_registerClassPair};
use super::{Id, Point, Rect, class, controls, drops, objc_msgSend, sel_registerName, selector};
use crate::layout;
use crate::text::{self, Text};

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getProtocol(name: *const c_char) -> Id;
    fn class_addProtocol(class: Id, protocol: Id) -> bool;
}

/// `NSRange`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct Range {
    at: u64,
    len: u64,
}

/// `NSNotFound`.
const NOWHERE: u64 = i64::MAX.cast_unsigned();
/// How tall a line of text about is, in points.
const LINE: f64 = 24.0;

/// What is written and not finished yet.
static BEGUN: Mutex<String> = Mutex::new(String::new());
/// Whether the input method has no use for the key, which is a command then.
static COMMANDED: AtomicBool = AtomicBool::new(false);
/// Where the mouse was last pressed in a view, by its address: there is the text
/// field, most likely.
static PRESSED: Mutex<Option<(usize, (f64, f64))>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write(text: &Text) {
    if let Some(inputs) = controls::inputs() {
        inputs.write(text);
    }
}

/// The text of `written`, an `NSString` or an `NSAttributedString`.
pub(super) fn read(written: Id) -> String {
    let styled = class(c"NSAttributedString");
    let written = if send!(written, c"isKindOfClass:", styled => Id; bool) {
        send!(written, c"string"; Id)
    } else {
        written
    };
    let text = send!(written, c"UTF8String"; *const c_char);
    if text.is_null() {
        return String::new();
    }
    // SAFETY: a C string that lives as long as `written`.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_string_lossy().into_owned()
}

/// How long `text` is, as macOS counts.
fn len(text: &str) -> u64 {
    text.encode_utf16().count() as u64
}

unsafe extern "C" fn insert(_: Id, _: Id, written: Id, _: Range) {
    lock(&BEGUN).clear();
    let text = read(written);
    if !text.is_empty() {
        write(&Text::Done(text));
    }
}

unsafe extern "C" fn begin(_: Id, _: Id, written: Id, _: Range, _: Range) {
    let text = read(written);
    let before = std::mem::replace(&mut *lock(&BEGUN), text.clone());
    if text != before {
        write(&Text::Composing(text));
    }
}

unsafe extern "C" fn finish(_: Id, _: Id) {
    let text = std::mem::take(&mut *lock(&BEGUN));
    if !text.is_empty() {
        write(&Text::Done(text));
    }
}

unsafe extern "C" fn selected(_: Id, _: Id) -> Range {
    Range {
        at: len(&lock(&BEGUN)),
        len: 0,
    }
}

unsafe extern "C" fn begun(_: Id, _: Id) -> Range {
    let len = len(&lock(&BEGUN));
    match len {
        0 => Range {
            at: NOWHERE,
            len: 0,
        },
        len => Range { at: 0, len },
    }
}

unsafe extern "C" fn has_begun(_: Id, _: Id) -> bool {
    !lock(&BEGUN).is_empty()
}

unsafe extern "C" fn no_text(_: Id, _: Id, _: Range, _: *mut Range) -> Id {
    null_mut()
}

unsafe extern "C" fn no_styles(_: Id, _: Id) -> Id {
    send!(class(c"NSArray"), c"array"; Id)
}

/// Where macOS shows its choices: below this, on the Mac's screen.
unsafe extern "C" fn place(view: Id, _: Id, _: Range, _: *mut Range) -> Rect {
    let bounds = send!(view, c"bounds"; Rect);
    let pressed = lock(&PRESSED).filter(|&(of, _)| of == view.addr());
    let (x, y) = pressed.map_or((bounds.width / 2.0, bounds.height / 2.0), |(_, at)| at);
    let line = Rect {
        x,
        y: y - LINE / 2.0,
        width: 1.0,
        height: LINE,
    };
    let line = send!(view, c"convertRect:toView:", line => Rect, null_mut() => Id; Rect);
    let window = send!(view, c"window"; Id);
    send!(window, c"convertRectToScreen:", line => Rect; Rect)
}

unsafe extern "C" fn no_place(_: Id, _: Id, _: Point) -> u64 {
    NOWHERE
}

unsafe extern "C" fn command(_: Id, _: Id, _: Id) {
    COMMANDED.store(true, Ordering::Relaxed);
}

unsafe extern "C" fn yes(_: Id, _: Id) -> bool {
    true
}

/// The class of a view that is written to.
pub(super) fn view_class() -> Id {
    static MADE: OnceLock<usize> = OnceLock::new();
    let made = MADE.get_or_init(|| {
        let parent = class(c"NSView");
        // SAFETY: a new class of a name of budwood's own, made once.
        let made = unsafe { objc_allocateClassPair(parent, c"BudwoodScreen".as_ptr(), 0) };
        let methods: [(&CStr, *const c_void, &CStr); 14] = [
            (
                c"insertText:replacementRange:",
                insert as *const c_void,
                c"v@:@{_NSRange=QQ}",
            ),
            (
                c"setMarkedText:selectedRange:replacementRange:",
                begin as *const c_void,
                c"v@:@{_NSRange=QQ}{_NSRange=QQ}",
            ),
            (c"unmarkText", finish as *const c_void, c"v@:"),
            (
                c"selectedRange",
                selected as *const c_void,
                c"{_NSRange=QQ}@:",
            ),
            (c"markedRange", begun as *const c_void, c"{_NSRange=QQ}@:"),
            (c"hasMarkedText", has_begun as *const c_void, c"B@:"),
            (
                c"attributedSubstringForProposedRange:actualRange:",
                no_text as *const c_void,
                c"@@:{_NSRange=QQ}^{_NSRange=QQ}",
            ),
            (
                c"validAttributesForMarkedText",
                no_styles as *const c_void,
                c"@@:",
            ),
            (
                c"firstRectForCharacterRange:actualRange:",
                place as *const c_void,
                c"{CGRect={CGPoint=dd}{CGSize=dd}}@:{_NSRange=QQ}^{_NSRange=QQ}",
            ),
            (
                c"characterIndexForPoint:",
                no_place as *const c_void,
                c"Q@:{CGPoint=dd}",
            ),
            (c"doCommandBySelector:", command as *const c_void, c"v@::"),
            (c"acceptsFirstResponder", yes as *const c_void, c"B@:"),
            (
                c"draggingEntered:",
                drops::entered as *const c_void,
                c"Q@:@",
            ),
            (
                c"performDragOperation:",
                drops::dropped as *const c_void,
                c"B@:@",
            ),
        ];
        for (name, method, types) in methods {
            // SAFETY: the class is not registered yet, and the method takes and
            // returns what its types say.
            unsafe { class_addMethod(made, selector(name), method, types.as_ptr()) };
        }
        // SAFETY: a C string.
        let client = unsafe { objc_getProtocol(c"NSTextInputClient".as_ptr()) };
        // SAFETY: the class is not registered yet, and has what this asks for.
        unsafe { class_addProtocol(made, client) };
        // SAFETY: made above.
        unsafe { objc_registerClassPair(made) };
        made.expose_provenance()
    });
    std::ptr::with_exposed_provenance_mut(*made)
}

/// Has what is written go to `view`, if its window has the keyboard.
pub(super) fn is_to(view: Id) {
    let window = send!(view, c"window"; Id);
    if send!(window, c"firstResponder"; Id) != view {
        send!(window, c"makeFirstResponder:", view => Id; bool);
    }
}

/// The mouse is pressed at `at` in `view`, maybe in another text field: what is
/// begun is finished as it is.
pub(super) fn press(view: Id, at: Point) {
    end(view);
    *lock(&PRESSED) = Some((view.addr(), (at.x, at.y)));
}

/// Finishes what is begun in `view`, as it is.
pub(super) fn end(view: Id) {
    if lock(&BEGUN).is_empty() {
        return;
    }
    send!(send!(view, c"inputContext"; Id), c"discardMarkedText"; ());
    // SAFETY: it uses neither.
    unsafe { finish(null_mut(), null_mut()) };
}

/// Pastes `text` in the view that has the keyboard, after what is begun there.
pub(super) fn paste(view: Id, text: String) {
    if !lock(&BEGUN).is_empty() {
        end(view);
    }
    write(&Text::Done(text));
}

/// Whether an input method takes `event`, a key that is pressed in `view`.
pub(super) fn takes(view: Id, event: Id) -> bool {
    if !text::is_wanted() {
        // The field has gone, and what was begun in it.
        lock(&BEGUN).clear();
        return false;
    }
    if !layout::is_method() {
        end(view);
        return false;
    }
    is_to(view);
    COMMANDED.store(false, Ordering::Relaxed);
    let context = send!(view, c"inputContext"; Id);
    let taken = send!(context, c"handleEvent:", event => Id; bool);
    taken && !COMMANDED.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::super::{pooled, string};
    use super::*;

    #[test]
    fn a_view_is_what_input_methods_write_to() {
        pooled(|| {
            let class = view_class();
            assert_eq!(class, view_class());
            // SAFETY: a C string.
            let client = unsafe { objc_getProtocol(c"NSTextInputClient".as_ptr()) };
            assert!(!client.is_null());
            assert!(send!(class, c"conformsToProtocol:", client => Id; bool));
            assert_eq!(read(string(c"日本🎉")), "日本🎉");
            let styled = send!(super::class(c"NSAttributedString"), c"alloc"; Id);
            let styled = send!(styled, c"initWithString:", string(c"é") => Id; Id);
            assert_eq!(read(styled), "é");
            send!(styled, c"release"; ());
            // An emoji is two of what macOS counts.
            assert_eq!(len("日本🎉"), 4);
        });
    }
}
