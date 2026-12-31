//! Files that are dropped on Android's screen, or an app's
//! ([`crate::dropped`]).

use std::ffi::{CStr, OsStr, c_char, c_void};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use super::{Id, app, blink, class, objc_msgSend, pooled, sel_registerName, soon, string};

/// `NSPasteboardTypeFileURL`.
const FILE: &CStr = c"public.file-url";
/// `NSDragOperationCopy`: the pointer has a plus.
const COPY: u64 = 1;

/// Has files be dropped on `view`, which is of the class that takes them.
pub(super) fn are_taken(view: Id) {
    let kinds = send!(class(c"NSArray"), c"arrayWithObject:", string(FILE) => Id; Id);
    send!(view, c"registerForDraggedTypes:", kinds => Id; ());
}

/// `draggingEntered:`.
pub(super) extern "C" fn entered(_: Id, _: Id, _drag: Id) -> u64 {
    COPY
}

/// `performDragOperation:`.
pub(super) extern "C" fn dropped(view: Id, _: Id, drag: Id) -> bool {
    take(view, send!(drag, c"draggingPasteboard"; Id))
}

/// The files on `board`.
fn files(board: Id) -> Vec<PathBuf> {
    let kinds = send!(class(c"NSArray"), c"arrayWithObject:", class(c"NSURL") => Id; Id);
    let none = std::ptr::null_mut();
    let links = send!(board, c"readObjectsForClasses:options:", kinds => Id, none => Id; Id);
    let count = send!(links, c"count"; usize);
    let mut files = Vec::new();
    for place in 0..count {
        let link = send!(links, c"objectAtIndex:", place => usize; Id);
        if send!(link, c"isFileURL"; bool) {
            let path = send!(link, c"fileSystemRepresentation"; *const c_char);
            // SAFETY: a file's link has a path, a C string, for as long as it is
            // there.
            let path = unsafe { CStr::from_ptr(path) };
            files.push(PathBuf::from(OsStr::from_bytes(path.to_bytes())));
        }
    }
    files
}

/// Copies the files on `board` to Android. `view` blinks once they are there.
/// Whether there are any.
fn take(view: Id, board: Id) -> bool {
    unsafe extern "C" fn done(view: *mut c_void) {
        let view: Id = view.cast();
        pooled(|| {
            blink(send!(view, c"layer"; Id));
            send!(view, c"release"; ());
        });
    }
    let files = files(board);
    if files.is_empty() {
        return false;
    }
    let view = send!(view, c"retain"; Id).expose_provenance();
    // They may be large.
    std::thread::spawn(move || {
        let whys = app::add_files(&files);
        soon(done, std::ptr::with_exposed_provenance_mut(view));
        if !whys.is_empty() {
            super::alert(&whys.join("\n"));
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_files_are_found() {
        pooled(|| {
            // One that no other program knows.
            let board = send!(class(c"NSPasteboard"), c"pasteboardWithUniqueName"; Id);
            assert!(files(board).is_empty());
            let links = send!(class(c"NSMutableArray"), c"array"; Id);
            for path in [c"/tmp/a b", c"/tmp/\xc3\xa9.png"] {
                let link = send!(class(c"NSURL"), c"fileURLWithPath:", string(path) => Id; Id);
                send!(links, c"addObject:", link => Id; ());
            }
            let page = string(c"https://example.com");
            let page = send!(class(c"NSURL"), c"URLWithString:", page => Id; Id);
            send!(links, c"addObject:", page => Id; ());
            send!(board, c"clearContents"; i64);
            assert!(send!(board, c"writeObjects:", links => Id; bool));
            // macOS may spell a letter in two.
            let found = files(board);
            assert_eq!(found.len(), 2);
            assert_eq!(found[0], PathBuf::from("/tmp/a b"));
            send!(board, c"releaseGlobally"; ());
        });
    }
}
