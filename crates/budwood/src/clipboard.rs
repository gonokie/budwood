//! What Android's apps copy, for the Mac's clipboard.
//!
//! An app gives what it copies to Android's clipboard service, by a call that
//! goes through the runtime's Binder, which hears it (`lx`'s
//! `binder::host::Ear`). Its text goes to the Mac app that is used. The other
//! way there is nothing to hear: what the user pastes is written into the text
//! field ([`crate::text`]), and Android's clipboard never has what the Mac's
//! does, which any app that is used could read.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{Callbacks, Ear, Heard, Objects};
use lx::binder::parcel::{Parcel, Reader};

use crate::serving;

/// Android's service, and its call: `setPrimaryClip`.
const INTERFACE: &str = "android.content.IClipboard";
const SET_PRIMARY_CLIP: [u32; 1] = [1];
/// `ClipDescription.EXTRA_IS_SENSITIVE`, which passwords have, and
/// `Parcel.VAL_BOOLEAN`.
const IS_SENSITIVE: &str = "android.content.extra.IS_SENSITIVE";
const BOOLEAN: i32 = 9;

/// Text that was copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Copied {
    pub(crate) text: String,
    /// Whether it is not to be shown, as a password is not.
    pub(crate) hidden: bool,
}

/// Has what apps copy be known, as `overhear` lets it hear the calls with some
/// codes of an interface.
pub(crate) fn follow(
    overhear: impl FnOnce(&'static str, &'static [u32], Arc<dyn Ear>) -> Callbacks,
) {
    // It calls nobody.
    let _ = overhear(INTERFACE, &SET_PRIMARY_CLIP, Arc::new(Copies));
}

#[derive(Debug)]
struct Copies;

impl Ear for Copies {
    fn hear(&self, _: u32, data: &[u8], _: &Objects, _: Sender) -> Heard {
        if let Some(copied) = read(data) {
            serving::copied(copied);
        }
        Heard::default()
    }
}

/// Reads a `CharSequence`. What follows one that has a style is not found.
fn read_text(r: &mut Reader<'_>) -> Option<Option<String>> {
    let _styled = r.i32()?;
    r.string8()
}

/// Reads a bundle: what is in it, or nothing if there is none.
fn read_bundle<'a>(r: &mut Reader<'a>, data: &'a [u8]) -> Option<Option<&'a [u8]>> {
    let Ok(len) = usize::try_from(r.i32()?) else {
        return Some(None);
    };
    if len > 0 {
        // Its mark.
        r.i32()?;
    }
    let from = r.at();
    r.skip(len)?;
    Some(Some(&data[from..from + len]))
}

/// Whether `extras` say that the text is not to be shown.
fn is_sensitive(extras: &[u8]) -> bool {
    let has = |says: Parcel| {
        let says = says.into_data();
        extras.windows(says.len()).any(|part| part == says)
    };
    let mut name = Parcel::new();
    name.string(Some(IS_SENSITIVE));
    let mut no = Parcel::new();
    no.string(Some(IS_SENSITIVE)).i32(BOOLEAN).i32(0);
    has(name) && !has(no)
}

/// Reads a call of [`SET_PRIMARY_CLIP`]: the text of the first there is. What
/// has none, such as a picture, is not read.
fn read(data: &[u8]) -> Option<Copied> {
    let mut r = Reader::new(data);
    r.interface_token()?;
    // A clip, and its label, whose style would have to be read.
    if r.i32()? == 0 || r.i32()? == 0 {
        return None;
    }
    r.string8()?;
    for _ in 0..r.i32()? {
        r.string()?;
    }
    let extras = read_bundle(&mut r, data)?;
    // When it was copied, whether it has a style, and how far it is known what
    // it is, and what: a bundle, which says after it whether an `Intent` is in
    // it, unless it is empty.
    r.i64()?;
    r.i32()?;
    r.i32()?;
    if read_bundle(&mut r, data)?.is_some_and(|known| !known.is_empty()) {
        r.i32()?;
    }
    // No icon; what there is.
    if r.i32()? != 0 || r.i32()? < 1 {
        return None;
    }
    let text = read_text(&mut r)??;
    (!text.is_empty()).then(|| Copied {
        text,
        hidden: extras.is_some_and(is_sensitive),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::bytes;

    /// A call that copies `text`, with these extras.
    fn copies(label: i32, text: Option<&str>, extras: &[(&str, i32)]) -> Vec<u8> {
        let mut call = Parcel::new();
        call.interface_token(INTERFACE).i32(1);
        call.i32(label).string8(Some("label"));
        call.i32(1).string(Some("text/plain"));
        if extras.is_empty() {
            call.i32(-1);
        } else {
            let mut all = Parcel::new();
            all.i32(i32::try_from(extras.len()).unwrap());
            for (name, value) in extras {
                all.string(Some(name)).i32(BOOLEAN).i32(*value);
            }
            let all = all.into_data();
            call.i32(i32::try_from(all.len()).unwrap()).i32(0x4c44_4e42);
            for word in all.as_chunks::<4>().0 {
                call.i32(i32::from_le_bytes(*word));
            }
        }
        call.i64(5).bool(false).i32(1).i32(0);
        // No icon; one, of a style.
        call.i32(0).i32(1).i32(0).string8(text).i32(33);
        call.into_data()
    }

    /// What an `EditText` of Android's says as its text is copied.
    const REAL: &str = "3c000086ffffffff545359531a00000061006e00640072006f00690064002e0063006f006e00740065006e00\
74002e00490043006c006900700062006f00610072006400000000000100000001000000ffffffff01000000\
0a00000074006500780074002f0070006c00610069006e0000000000ffffffff000000000000000000000000\
01000000000000000000000001000000000000001200000057692d466920f09f918b206772c3bcc39f650000\
00000000ffffffff00000000000000000000000000000000000000002100000063006f006d002e0061006e00\
640072006f00690064002e00730065007400740069006e00670073002e0069006e00740065006c006c006900\
670065006e00630065000000ffffffff0000000000000000";

    #[test]
    fn what_an_app_copies_is_read() {
        let of = |text: &str, hidden| {
            Some(Copied {
                text: text.into(),
                hidden,
            })
        };
        assert_eq!(
            read(&copies(1, Some("héllo 👋"), &[])),
            of("héllo 👋", false)
        );
        assert_eq!(read(&bytes(REAL)), of("Wi-Fi 👋 grüße", false));
        let secret = [("a", 1), (IS_SENSITIVE, 1)];
        assert_eq!(
            read(&copies(1, Some("secret"), &secret)),
            of("secret", true)
        );
        let open = [(IS_SENSITIVE, 0)];
        assert_eq!(read(&copies(1, Some("open"), &open)), of("open", false));
    }

    #[test]
    fn what_has_no_text_is_not_read() {
        for text in [None, Some("")] {
            assert_eq!(read(&copies(1, text, &[])), None);
        }
        // A label with a style.
        assert_eq!(read(&copies(0, Some("a"), &[])), None);
        let whole = copies(1, Some("a"), &[(IS_SENSITIVE, 1)]);
        for len in 0..whole.len() - 8 {
            assert_eq!(read(&whole[..len]), None, "{len} bytes");
        }
    }
}
