//! What a Mac app and the budwood that runs Android for it say to each other.
//!
//! They are two processes, with a Unix socket between them ([`Message`]). The
//! pictures the app shows are in memory both have ([`crate::port`]). Neither
//! waits for the other: what one says is written by a thread of its own.

use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Sender, channel};

use crate::port::Right;

/// Changes when the messages do: apps made by another budwood may differ.
pub(crate) const PROTOCOL: u32 = 7;
/// The longest message.
const LONGEST: usize = 1 << 16;

/// What can be part of a message.
trait Part: Sized {
    fn put(&self, to: &mut Vec<u8>);
    /// Takes one from the front of `from`, if there is one.
    fn take(from: &mut &[u8]) -> Option<Self>;
}

macro_rules! numbers {
    ($($number:ty),*) => {$(
        impl Part for $number {
            fn put(&self, to: &mut Vec<u8>) {
                to.extend(self.to_le_bytes());
            }

            fn take(from: &mut &[u8]) -> Option<Self> {
                let (number, rest) = from.split_first_chunk()?;
                *from = rest;
                Some(Self::from_le_bytes(*number))
            }
        }
    )*};
}
numbers!(u8, u16, u32, i32);

impl Part for bool {
    fn put(&self, to: &mut Vec<u8>) {
        u8::from(*self).put(to);
    }

    fn take(from: &mut &[u8]) -> Option<Self> {
        Some(u8::take(from)? != 0)
    }
}

impl Part for String {
    fn put(&self, to: &mut Vec<u8>) {
        // One too long makes a message that is, which is not sent.
        u32::try_from(self.len()).unwrap_or(u32::MAX).put(to);
        to.extend(self.as_bytes());
    }

    fn take(from: &mut &[u8]) -> Option<Self> {
        let len = usize::try_from(u32::take(from)?).ok()?;
        let (text, rest) = from.split_at_checked(len)?;
        *from = rest;
        Self::from_utf8(text.to_vec()).ok()
    }
}

impl<T: Part> Part for Option<T> {
    fn put(&self, to: &mut Vec<u8>) {
        self.is_some().put(to);
        if let Some(part) = self {
            part.put(to);
        }
    }

    fn take(from: &mut &[u8]) -> Option<Self> {
        if bool::take(from)? {
            T::take(from).map(Some)
        } else {
            Some(None)
        }
    }
}

impl<T: Part> Part for Vec<T> {
    fn put(&self, to: &mut Vec<u8>) {
        u32::try_from(self.len()).unwrap_or(u32::MAX).put(to);
        for part in self {
            part.put(to);
        }
    }

    fn take(from: &mut &[u8]) -> Option<Self> {
        // Not made that large before they are there.
        let mut parts = Self::new();
        for _ in 0..u32::take(from)? {
            parts.push(T::take(from)?);
        }
        Some(parts)
    }
}

impl<A: Part, B: Part> Part for (A, B) {
    fn put(&self, to: &mut Vec<u8>) {
        self.0.put(to);
        self.1.put(to);
    }

    fn take(from: &mut &[u8]) -> Option<Self> {
        Some((A::take(from)?, B::take(from)?))
    }
}

macro_rules! messages {
    ($($(#[$doc:meta])* $code:literal $name:ident($($part:ident: $kind:ty),*);)*) => {
        /// What one says to the other.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(crate) enum Message {
            $($(#[$doc])* $name { $($part: $kind),* },)*
        }

        impl Message {
            /// The message, after its length.
            fn to_bytes(&self) -> Vec<u8> {
                let mut bytes = vec![0; 4];
                match self {
                    $(Self::$name { $($part),* } => {
                        bytes.push($code);
                        $($part.put(&mut bytes);)*
                    })*
                }
                let len = u32::try_from(bytes.len() - 4).unwrap_or(u32::MAX);
                bytes[..4].copy_from_slice(&len.to_le_bytes());
                bytes
            }

            /// The one that `bytes` are, all of them.
            fn from_bytes(mut bytes: &[u8]) -> Option<Self> {
                let from = &mut bytes;
                let message = match u8::take(from)? {
                    $($code => Self::$name { $($part: Part::take(from)?),* },)*
                    _ => return None,
                };
                bytes.is_empty().then_some(message)
            }
        }
    };
}

messages! {
    // The app's.

    /// The first there is: the protocol it knows, the network it wants, and
    /// the name of the port it takes pictures at.
    1 Hello(protocol: u32, network: String, port: String);
    /// In place of that: Android is to end, if no app uses it.
    2 Leave();
    /// Asks what opens an app.
    3 WhatOpens(asked: u32, package: String);
    /// It has a window, as a display of this size, for an app to be on.
    4 Open(width: i32, height: i32, dpi: u16, hertz: u16);
    /// Starts an activity there.
    5 Start(asked: u32, package: String, class: String);
    /// The window has another size.
    6 Resize(width: i32, height: i32);
    /// Asks whether anything is on the display.
    7 IsUsed(asked: u32);
    /// The window has the keyboard, or Android's first display has.
    8 Focus(here: bool);
    /// These fingers touch.
    9 Fingers(first: Option<(i32, i32)>, second: Option<(i32, i32)>);
    /// They lift, and what they did is taken back.
    10 TakeBack();
    /// A key of the Mac's is pressed or let go.
    11 Key(code: u16, down: bool);
    /// So is a phone's button, by its place in `Button::ALL`.
    12 Button(which: u8, down: bool);
    /// Everything is let go.
    13 Release();
    /// It shows a picture no longer.
    14 Returned(number: u32);
    /// Asks for an app to be installed, whose APKs are at these paths.
    15 Install(asked: u32, apks: Vec<String>);
    /// Asks what an app asks to be let do.
    16 WhatMay(asked: u32, package: String);
    /// Lets an app do what these permissions say, or no longer.
    17 Permit(asked: u32, package: String, names: Vec<String>, gives: bool);
    /// Whether the display turns as the app wants it.
    18 Turns(does: bool);
    /// Asks for an app to be removed, with its data.
    19 Remove(asked: u32, package: String);
    /// What the Mac's keys type, as `Layout::to_numbers` has it.
    34 Types(typed: Vec<u32>);
    /// The mouse is there, over the display or with its second button held.
    35 MouseAt(x: i32, y: i32);
    /// That button is pressed there.
    36 MousePressed(x: i32, y: i32);
    /// It is let go.
    37 MouseReleased();
    /// The mouse has left.
    38 MouseGone();
    /// macOS writes this into the text field, and has not finished.
    39 Composing(text: String);
    /// It has.
    40 Done(text: String);
    /// The Mac's time zone, if it is known, and whether it is dark.
    42 Looks(zone: Option<String>, dark: bool);
    /// A notification was clicked.
    43 Clicked(key: String);
    /// The answer to `SignIn`: the link the page led back to, or nothing if
    /// macOS cannot open it. One who does not sign in gives no answer.
    46 Signed(link: Option<String>);
    /// The Mac is there, as `Position` has it: where, how far off that may be,
    /// how high, and how fast it moves and where to.
    51 Located(
        at: (i32, i32),
        within: u32,
        height: Option<(i32, u32)>,
        speed: Option<u32>,
        course: Option<u32>
    );
    /// A picture of the Mac's camera is in that sheet, and how large it is.
    54 Filmed(number: u32, size: (u32, u32));
    /// The Mac's microphone hears these samples, of 16 bits each.
    57 Sound(samples: Vec<u8>);
    /// That game controller is held so, as `Pad` has it: the buttons, the left
    /// and the right stick, and the triggers.
    58 Pad(which: u8, held: u32, sticks: ((i32, i32), (i32, i32)), pulled: (i32, i32));
    /// It is no longer connected.
    59 NoPad(which: u8);
    /// The user chose this in the Edit menu, by its place in `Edit::ALL`.
    60 Edit(which: u8);
    /// These files were put in Android's `Download`.
    62 Added(names: Vec<String>);

    // Android's.

    /// The answer to `Hello`: whether Android has started, and its display is
    /// on.
    20 Welcome(up: bool, lit: bool);
    /// It can do nothing for the app, and why.
    21 Refused(why: String);
    /// Android has started.
    22 Up();
    /// Its display is on or off.
    23 Lit(on: bool);
    /// The answer to `WhatOpens`: a package and a class.
    24 Opens(asked: u32, known: Option<Option<(String, String)>>);
    /// The answer to `Start`.
    25 Started(asked: u32, has: bool);
    /// The answer to `IsUsed`.
    26 Used(asked: u32, known: Option<bool>);
    /// A picture's memory was sent to the app's port. The first of a new size
    /// is in place of all before.
    27 Lent(number: u32, first: bool);
    /// That picture is to be shown, or the same as before: how the display is
    /// turned, and whether anything is on it.
    28 Shows(number: Option<u32>, turn: i32, filled: bool);
    /// The answer to `Install`: why it was not, if it was not.
    29 Installed(asked: u32, why: Option<String>);
    /// The answer to `WhatMay`: each permission's name, whether the app has it,
    /// and whether that is fixed. Or why it is not known.
    30 May(asked: u32, known: Vec<(String, (bool, bool))>, why: Option<String>);
    /// The answer to `Permit`: why not, if it was not done.
    31 Permitted(asked: u32, why: Option<String>);
    /// Whether something covers the app's first activity.
    32 Covered(is: bool);
    /// Whether a text field has the keyboard.
    41 Writes(is: bool);
    /// The app has a notification, in place of one with the same key. A quiet
    /// one is only listed.
    44 Noticed(key: String, title: String, text: String, quiet: bool);
    /// It has it no longer.
    45 Unnoticed(key: String);
    /// The app's user is to sign in at the page `link`, which leads back to a
    /// link with `scheme`.
    47 SignIn(link: String, scheme: String);
    /// The app's window is to come to the front: it was opened again.
    48 Front();
    /// Whether Android wants to know where the Mac is, for this app.
    50 Locate(wanted: bool);
    /// Whether this app is to film with the Mac's camera. No longer, it has no
    /// sheets either.
    52 Film(wanted: bool);
    /// The memory of a sheet for its pictures was sent to the app's port.
    53 Sheet(number: u32);
    /// What was in that sheet was seen, and the next may be put there.
    55 Seen(number: u32);
    /// Whether this app is to listen with the Mac's microphone.
    56 Listen(wanted: bool);
    /// The app copied this text, which is not to be shown if it is hidden.
    61 Copied(text: String, hidden: bool);
    /// The answer to `Start` if the app is open in another process, with this
    /// ID, which shows it. This one is to end.
    49 Elsewhere(pid: u32);
    /// The answer to `Remove`: why it was not, if it was not.
    33 Removed(asked: u32, why: Option<String>);
}

/// What is to be written.
enum Out {
    Message(Message),
    /// Where pictures go from now on.
    Port(Right),
    /// A picture's memory, for the port, before what is said of it.
    Picture(Right, Message),
}

/// What says things to the other.
#[derive(Debug, Clone)]
pub(crate) struct Link(Sender<Out>);

/// What hears the other.
#[derive(Debug)]
pub(crate) struct Heard(BufReader<UnixStream>);

/// Talks on `stream`.
pub(crate) fn talk(stream: UnixStream) -> io::Result<(Link, Heard)> {
    let mut writes = stream.try_clone()?;
    let (link, out) = channel();
    std::thread::Builder::new()
        .name("budwood-link".into())
        .spawn(move || {
            crate::priority::user_waits();
            let mut port = None;
            for said in out {
                if !say(&mut writes, &mut port, said) {
                    break;
                }
            }
            // The other hears that this is all, and so does who listens here.
            // One that has gone knows.
            let _ = writes.shutdown(Shutdown::Both);
        })?;
    Ok((Link(link), Heard(BufReader::new(stream))))
}

/// Writes what is `said` to `stream`, or sends it to the `port` that was given
/// before. Whether that worked.
fn say(stream: &mut UnixStream, port: &mut Option<Right>, said: Out) -> bool {
    let message = match said {
        Out::Message(message) => message,
        Out::Port(named) => {
            *port = Some(named);
            return true;
        }
        Out::Picture(picture, message) => {
            if !port.as_ref().is_some_and(|port| port.send(picture)) {
                return false;
            }
            message
        }
    };
    let bytes = message.to_bytes();
    bytes.len() - 4 <= LONGEST && stream.write_all(&bytes).is_ok()
}

impl Link {
    /// Says `message`. It does not wait. Nobody hears it if the other has gone,
    /// which who listens is told.
    pub(crate) fn say(&self, message: Message) {
        let _ = self.0.send(Out::Message(message));
    }

    /// Has pictures go to `port`.
    pub(crate) fn lend_to(&self, port: Right) {
        let _ = self.0.send(Out::Port(port));
    }

    /// Sends the memory of a picture there, and says `message` of it.
    pub(crate) fn lend(&self, picture: Right, message: Message) {
        let _ = self.0.send(Out::Picture(picture, message));
    }
}

impl Heard {
    /// The next message, once there is one. None if the other has gone, or
    /// says what is none.
    pub(crate) fn next(&mut self) -> Option<Message> {
        let mut len = [0; 4];
        self.0.read_exact(&mut len).ok()?;
        let len = usize::try_from(u32::from_le_bytes(len)).ok()?;
        if len > LONGEST {
            return None;
        }
        let mut bytes = vec![0; len];
        self.0.read_exact(&mut bytes).ok()?;
        Message::from_bytes(&bytes)
    }
}

impl Drop for Heard {
    fn drop(&mut self) {
        // The one that writes may have nothing to write and not know. If the
        // other has gone this fails, and does not matter.
        let _ = self.0.get_ref().shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_heard_as_said() {
        let (here, there) = UnixStream::pair().unwrap();
        let (says, _hears) = talk(here).unwrap();
        let (_other, mut heard) = talk(there).unwrap();
        let all = [
            Message::Hello {
                protocol: PROTOCOL,
                network: "a é".into(),
                port: String::new(),
            },
            Message::Leave {},
            Message::MousePressed { x: 1, y: -2 },
            Message::MouseReleased {},
            Message::Types {
                typed: vec![0, 1 << 31, 97],
            },
            Message::Fingers {
                first: Some((1, -2)),
                second: None,
            },
            Message::Opens {
                asked: 7,
                known: Some(Some(("a.b".into(), "a.b.C".into()))),
            },
            Message::Opens {
                asked: 8,
                known: Some(None),
            },
            Message::Shows {
                number: Some(9),
                turn: 3,
                filled: true,
            },
        ];
        for message in &all {
            says.say(message.clone());
        }
        for message in all {
            assert_eq!(heard.next(), Some(message));
        }
    }

    #[test]
    fn what_is_no_message_is_not_taken() {
        let whole = Message::Key {
            code: 1,
            down: true,
        }
        .to_bytes();
        let whole = &whole[4..];
        assert!(Message::from_bytes(whole).is_some());
        assert_eq!(Message::from_bytes(&whole[..3]), None, "too short");
        assert_eq!(Message::from_bytes(&[whole, b"x"].concat()), None);
        assert_eq!(Message::from_bytes(&[99]), None, "of no kind");
        // A text longer than the message is.
        assert_eq!(Message::from_bytes(&[21, 9, 0, 0, 0, b'a']), None);
    }

    #[test]
    fn one_that_goes_is_missed() {
        let (here, there) = UnixStream::pair().unwrap();
        let (says, hears) = talk(here).unwrap();
        let (_other, mut heard) = talk(there).unwrap();
        drop(hears);
        assert_eq!(heard.next(), None);
        // Nor is one heard that says too much.
        let (here, there) = UnixStream::pair().unwrap();
        let (_other, mut heard) = talk(there).unwrap();
        says.say(Message::Up {});
        let (says, _hears) = talk(here).unwrap();
        says.say(Message::Refused {
            why: "x".repeat(LONGEST),
        });
        assert_eq!(heard.next(), None);
    }
}
