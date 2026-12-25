//! Files in a zip file.

use std::ffi::c_void;
use std::ptr::null_mut;

use super::bytes::{slice, u16_at, u32_at};

#[link(name = "compression")]
unsafe extern "C" {
    fn compression_decode_buffer(
        to: *mut u8,
        to_size: usize,
        from: *const u8,
        from_size: usize,
        scratch: *mut c_void,
        algorithm: i32,
    ) -> usize;
}

/// `COMPRESSION_ZLIB`, which is DEFLATE with nothing around it.
const DEFLATE: i32 = 0x205;

/// What the end of a zip file, and the start of each file's entry in its list
/// and at its data, begin with.
const END: [u8; 4] = *b"PK\x05\x06";
const LISTED: u32 = u32::from_le_bytes(*b"PK\x01\x02");
const LOCAL: u32 = u32::from_le_bytes(*b"PK\x03\x04");
const END_SIZE: usize = 22;
/// How long a comment after the end may be.
const COMMENT: usize = 0xffff;

/// A file in a zip file.
#[derive(Debug)]
pub(super) struct Entry<'a> {
    /// How long it is unpacked.
    pub(super) size: usize,
    data: &'a [u8],
    is_packed: bool,
}

impl<'a> Entry<'a> {
    /// The file `name` of `zip`.
    pub(super) fn find(zip: &'a [u8], name: &str) -> Result<Self, String> {
        let after = zip.len().saturating_sub(COMMENT + END_SIZE);
        let end = zip[after..].windows(4).rposition(|four| four == END);
        let end = after + end.ok_or("it is no zip file")?;
        let count = u16_at(zip, end + 10)?;
        let number = |at| u32_at(zip, at).map(|n| n as usize);
        let mut at = number(end + 16)?;
        for _ in 0..count {
            if u32_at(zip, at)? != LISTED {
                return Err("its list is damaged".into());
            }
            let length = |field| u16_at(zip, at + field).map(usize::from);
            let (named, extra, comment) = (length(28)?, length(30)?, length(32)?);
            if slice(zip, at + 46, named)? == name.as_bytes() {
                let is_packed = match length(10)? {
                    0 => false,
                    8 => true,
                    other => return Err(format!("{name} is packed in a new way ({other})")),
                };
                let (packed, size, local) = (number(at + 20)?, number(at + 24)?, number(at + 42)?);
                if u32_at(zip, local)? != LOCAL {
                    return Err(format!("{name} is damaged"));
                }
                let before = usize::from(u16_at(zip, local + 26)?);
                let before = before + usize::from(u16_at(zip, local + 28)?);
                return Ok(Self {
                    size,
                    data: slice(zip, local + 30 + before, packed)?,
                    is_packed,
                });
            }
            at += 46 + named + extra + comment;
        }
        Err(format!("there is no {name}"))
    }

    /// Its contents, if they are not packed.
    pub(super) fn stored(&self) -> Option<&'a [u8]> {
        (!self.is_packed).then_some(self.data)
    }

    /// Unpacks it to `to`, which is as long as it.
    pub(super) fn unpack(&self, to: &mut [u8]) -> Result<(), String> {
        let is_whole = if self.is_packed {
            // SAFETY: both have as many bytes as is said, and it makes its own
            // scratch if there is none.
            let size = unsafe {
                compression_decode_buffer(
                    to.as_mut_ptr(),
                    to.len(),
                    self.data.as_ptr(),
                    self.data.len(),
                    null_mut(),
                    DEFLATE,
                )
            };
            size == self.size && to.len() == self.size
        } else {
            let is_whole = to.len() == self.data.len();
            if is_whole {
                to.copy_from_slice(self.data);
            }
            is_whole
        };
        is_whole.then_some(()).ok_or_else(|| "it is damaged".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zip file with `a`, which is not packed, and `b`, which is.
    fn zip() -> Vec<u8> {
        // "hello hello hello hello" by Python's zlib.
        let packed = [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x01];
        let files: [(&str, u16, &[u8], u32); 2] = [("a", 0, b"stored", 6), ("b", 8, &packed, 23)];
        let (mut zip, mut list) = (Vec::new(), Vec::new());
        for (name, method, data, size) in files {
            let start = u32::try_from(zip.len()).unwrap();
            let packed = u32::try_from(data.len()).unwrap();
            let mut common = vec![0; 22];
            common[4..6].copy_from_slice(&method.to_le_bytes());
            common[14..18].copy_from_slice(&packed.to_le_bytes());
            common[18..22].copy_from_slice(&size.to_le_bytes());
            zip.extend(LOCAL.to_le_bytes());
            zip.extend(&common);
            // Its name is one long, and there are two more bytes.
            zip.extend([1, 0, 2, 0]);
            zip.extend(name.as_bytes());
            zip.extend([9, 9]);
            zip.extend(data);
            list.extend(LISTED.to_le_bytes());
            list.extend([0, 0]);
            list.extend(&common);
            list.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            list.extend(start.to_le_bytes());
            list.extend(name.as_bytes());
        }
        let at = u32::try_from(zip.len()).unwrap();
        zip.extend(list);
        zip.extend(END);
        zip.extend([0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0]);
        zip.extend(at.to_le_bytes());
        zip.extend([0, 0]);
        zip
    }

    #[test]
    fn files_are_found_and_unpacked() {
        let zip = zip();
        let a = Entry::find(&zip, "a").unwrap();
        assert_eq!(a.stored(), Some(&b"stored"[..]));
        let mut to = [0; 6];
        a.unpack(&mut to).unwrap();
        assert_eq!(&to, b"stored");
        let b = Entry::find(&zip, "b").unwrap();
        assert_eq!(b.stored(), None);
        let mut to = [0; 23];
        b.unpack(&mut to).unwrap();
        assert_eq!(&to, b"hello hello hello hello");
        assert_eq!(Entry::find(&zip, "c").unwrap_err(), "there is no c");
    }

    #[test]
    fn a_damaged_one_is_refused() {
        let zip = zip();
        // All but the length of the comment, which there is none of.
        for len in 0..zip.len() - 2 {
            assert!(Entry::find(&zip[..len], "b").is_err(), "{len}");
        }
        let b = Entry::find(&zip, "b").unwrap();
        assert!(b.unpack(&mut [0; 22]).is_err());
    }
}
