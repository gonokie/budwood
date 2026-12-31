//! Text that no key types: what macOS's input methods write, as for Chinese and
//! Japanese, and its emoji.
//!
//! An app gives Android's input method a connection to its text field whenever
//! one gets the keyboard. Both calls that do go through the runtime's Binder,
//! which hears them (`lx`'s `binder::host::Ear`), and so has the connection too.
//! Text then goes to the field as an input method's would, with what is not
//! finished yet shown in it, and Android's own input method stays as it is.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use lx::binder::Sender;
use lx::binder::host::{Callbacks, Ear, Heard, Objects};
use lx::binder::parcel::{Parcel, Reader};

use crate::serving;

/// What gives the connection: `startInputOrWindowGainedFocus` and
/// `startInputOrWindowGainedFocusAsync`.
const MANAGER: &str = "com.android.internal.view.IInputMethodManager";
const STARTS: [u32; 2] = [12, 13];
/// `StartInputReason.WINDOW_FOCUS_GAIN_REPORT_ONLY`: a window is used again,
/// and its field is as it was.
const SAME_FIELD: i32 = 2;
/// What has the connection start over: `invalidateInput`.
const SESSION: &str = "com.android.internal.inputmethod.IInputMethodSession";
const STARTS_OVER: [u32; 1] = [11];
/// The connection, and its calls.
const CONNECTION: &str = "com.android.internal.inputmethod.IRemoteInputConnection";
const SET_COMPOSING: u32 = 7;
const COMMIT: u32 = 10;

const PERFORM_CONTEXT_MENU_ACTION: u32 = 16;

/// How long a binder is in a parcel, with its stability.
const BINDER: usize = 24 + 4;

/// What macOS writes into a text field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Text {
    /// This is not finished, and takes the place of what was not before.
    Composing(String),
    /// This is, and takes its place too.
    Done(String),
}

/// What the Edit menu has a text field do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    /// Copies what is selected, and deletes it.
    Cut,
    /// Copies what is selected.
    Copy,
    /// Selects all there is.
    SelectAll,
}

impl Edit {
    pub(crate) const ALL: [Self; 3] = [Self::Cut, Self::Copy, Self::SelectAll];

    /// Android's number for it: `R.id.cut`, `R.id.copy` and `R.id.selectAll`.
    fn id(self) -> i32 {
        match self {
            Self::Cut => 0x0102_0020,
            Self::Copy => 0x0102_0021,
            Self::SelectAll => 0x0102_001f,
        }
    }
}

/// The text field that has Android's keyboard.
#[derive(Debug, Default)]
struct Field {
    state: Mutex<State>,
    callbacks: Mutex<Callbacks>,
}

#[derive(Debug, Default, Clone, Copy)]
struct State {
    /// The runtime's handle to its connection, which it keeps.
    connection: Option<u32>,
    /// Which of its sessions it takes text of.
    session: i32,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The one there is, once Android is to start.
static FIELD: OnceLock<Arc<Field>> = OnceLock::new();
/// Whether a text field has the keyboard, here or in the Android of another
/// budwood.
static WANTED: AtomicBool = AtomicBool::new(false);

/// Has the text field that has the keyboard be known, as `overhear` lets it hear
/// the calls with some codes of an interface.
pub(crate) fn follow(
    overhear: impl FnMut(&'static str, &'static [u32], Arc<dyn Ear>) -> Callbacks,
) {
    FIELD.get_or_init(|| Field::new(overhear));
}

/// Writes `text` into the text field that has the keyboard, if one has.
pub(crate) fn write(text: &Text) {
    if let Some(field) = FIELD.get() {
        field.write(text);
    }
}

/// Has the text field that has the keyboard do `edit`. Whether one has.
pub(crate) fn edit(edit: Edit) -> bool {
    FIELD.get().is_some_and(|field| {
        field.call(|session| {
            let mut call = begin(session);
            call.i32(edit.id());
            (PERFORM_CONTEXT_MENU_ACTION, call)
        })
    })
}

/// Whether a text field has the keyboard.
pub(crate) fn is_wanted() -> bool {
    WANTED.load(Ordering::Relaxed)
}

/// Sets that.
pub(crate) fn want(is: bool) {
    WANTED.store(is, Ordering::Relaxed);
}

impl Field {
    fn new(
        mut overhear: impl FnMut(&'static str, &'static [u32], Arc<dyn Ear>) -> Callbacks,
    ) -> Arc<Self> {
        let field = Arc::new(Self::default());
        overhear(MANAGER, &STARTS, Arc::clone(&field) as Arc<dyn Ear>);
        let callbacks = overhear(SESSION, &STARTS_OVER, Arc::clone(&field) as Arc<dyn Ear>);
        *lock(&field.callbacks) = callbacks;
        field
    }

    /// Writes `text` into it. Whether there is one.
    fn write(&self, text: &Text) -> bool {
        self.call(|session| call(session, text))
    }

    /// Makes the call to it that `makes` gives for its session, with its code.
    /// Whether there is one.
    fn call(&self, makes: impl FnOnce(i32) -> (u32, Parcel)) -> bool {
        // Not with it locked: a call that is heard holds the device's lock.
        let State {
            connection,
            session,
        } = *lock(&self.state);
        let Some(connection) = connection else {
            return false;
        };
        let (code, call) = makes(session);
        let callbacks = lock(&self.callbacks).clone();
        callbacks.send(vec![(connection, code, call)], &[]);
        true
    }
}

/// A call to the connection, in `session`.
fn begin(session: i32) -> Parcel {
    let mut call = Parcel::new();
    // The header is there.
    call.interface_token(CONNECTION).i32(1).i32(session);
    call
}

/// The call that writes `text` in `session`, and its code.
fn call(session: i32, text: &Text) -> (u32, Parcel) {
    let (code, text) = match text {
        Text::Composing(text) => (SET_COMPOSING, text),
        Text::Done(text) => (COMMIT, text),
    };
    let mut call = begin(session);
    // The text is there, and has no style. The cursor goes after it.
    call.i32(1).i32(1).string8(Some(text)).i32(1);
    (code, call)
}

/// The connection in the parcel of one of [`STARTS`] with binders at `objects`,
/// or `None` if there is none. It is followed by another, for accessibility, as
/// the app's client at the start is by its window.
fn started(objects: &Objects) -> Option<u32> {
    let mut binders = objects.binders.clone();
    binders.sort_unstable();
    let pairs = binders.windows(2).skip(1);
    let mut found = pairs.filter(|pair| pair[1].0 - pair[0].0 == BINDER);
    found.next().map(|pair| pair[0].1)
}

/// The connection in the parcel `data` of [`STARTS_OVER`], and its session.
fn started_over(data: &[u8], objects: &Objects) -> Option<(u32, i32)> {
    let &(at, connection) = objects.binders.iter().max()?;
    let mut rest = Reader::new(data);
    rest.skip(at + BINDER)?;
    Some((connection, rest.i32()?))
}

impl Ear for Field {
    fn hear(&self, code: u32, data: &[u8], objects: &Objects, _: Sender) -> Heard {
        let mut state = lock(&self.state);
        if STARTS_OVER.contains(&code) {
            if let Some((connection, session)) = started_over(data, objects)
                && state.connection == Some(connection)
            {
                state.session = session;
            }
            return Heard::default();
        }
        let mut call = Reader::new(data);
        if call.interface_token().and_then(|_| call.i32()) == Some(SAME_FIELD) {
            return Heard::default();
        }
        let connection = started(objects);
        if connection == state.connection {
            return Heard::default();
        }
        let before = std::mem::replace(
            &mut *state,
            State {
                connection,
                session: 0,
            },
        );
        if connection.is_some() != before.connection.is_some() {
            want(connection.is_some());
            serving::writes(connection.is_some());
        }
        Heard {
            keeps: connection.into_iter().collect(),
            done: before.connection.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 10_000,
    };

    /// The parcel of a call that says a text field has the keyboard, for this
    /// reason, with its connection if it has one: and its binders.
    fn starts(reason: i32, connection: Option<u32>) -> (Vec<u8>, Objects) {
        let mut call = Parcel::new();
        let mut binders = Vec::new();
        let mut binder = |call: &mut Parcel, handle: Option<u32>| {
            if let Some(handle) = handle {
                binders.push((call.data().len(), handle));
                call.handle(handle);
            } else {
                call.null_binder();
            }
        };
        call.interface_token(MANAGER).i32(reason);
        // The client, and the window.
        binder(&mut call, Some(1));
        binder(&mut call, Some(2));
        // Flags, and what the field is like.
        call.i32(0).i32(0).i32(0).i32(1).string(Some("a field"));
        binder(&mut call, connection);
        binder(&mut call, connection.map(|handle| handle + 100));
        call.i32(36).i32(0);
        // Who hears of Back.
        binder(&mut call, Some(3));
        let objects = Objects {
            binders,
            ..Objects::default()
        };
        (call.into_data(), objects)
    }

    #[test]
    fn a_field_is_written_to_while_it_has_the_keyboard() {
        let field = Field::default();
        let hear = |reason, connection| {
            let (data, objects) = starts(reason, connection);
            let heard = field.hear(STARTS[0], &data, &objects, SENDER);
            (heard.keeps, heard.done)
        };
        let now = || lock(&field.state).connection;
        assert!(!field.write(&Text::Done("a".into())));
        assert_eq!(hear(1, None), (vec![], vec![]));
        assert_eq!(hear(1, Some(7)), (vec![7], vec![]));
        assert_eq!(now(), Some(7));
        assert!(field.write(&Text::Done("a".into())));
        // It is kept once, and stays as its window is used again.
        assert_eq!(hear(4, Some(7)), (vec![], vec![]));
        assert_eq!(hear(SAME_FIELD, None), (vec![], vec![]));
        assert_eq!(now(), Some(7));
        assert_eq!(hear(1, Some(8)), (vec![8], vec![7]));
        assert_eq!(hear(1, None), (vec![], vec![8]));
        assert_eq!(now(), None);
    }

    #[test]
    fn text_is_for_the_session_the_field_is_in() {
        let field = Field::default();
        let (data, objects) = starts(1, Some(7));
        field.hear(STARTS[1], &data, &objects, SENDER);
        let over = |handle, session| {
            let mut call = Parcel::new();
            call.interface_token(SESSION).i32(1).string(Some("a field"));
            let objects = Objects {
                binders: vec![(call.data().len(), handle)],
                ..Objects::default()
            };
            call.handle(handle).i32(session);
            field.hear(STARTS_OVER[0], call.data(), &objects, SENDER);
            lock(&field.state).session
        };
        assert_eq!(over(7, 3), 3);
        // Of another field, which came late.
        assert_eq!(over(6, 9), 3);
        let (data, objects) = starts(1, Some(8));
        field.hear(STARTS[0], &data, &objects, SENDER);
        assert_eq!(lock(&field.state).session, 0);
    }

    #[test]
    fn text_is_written_as_an_input_method_writes_it() {
        for (text, code) in [
            (Text::Composing("に".into()), SET_COMPOSING),
            (Text::Done("🎉".into()), COMMIT),
        ] {
            let (its, parcel) = call(5, &text);
            assert_eq!(its, code);
            let mut call = Reader::new(parcel.data());
            assert_eq!(call.interface_token().as_deref(), Some(CONNECTION));
            assert_eq!([call.i32(), call.i32()], [Some(1), Some(5)]);
            assert_eq!([call.i32(), call.i32()], [Some(1), Some(1)]);
            let (Text::Composing(text) | Text::Done(text)) = text;
            assert_eq!(call.string8(), Some(Some(text)));
            assert_eq!([call.i32(), call.i32()], [Some(1), None]);
        }
    }
}
