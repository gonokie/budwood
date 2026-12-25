//! Reads the ext4 file systems of Android's image, which are made to be read
//! only: no journal, and every file's blocks in extents.

use super::bytes::{array, place, slice, u16_at, u32_at};

const MAGIC: u16 = 0xef53;
/// What a file system may need its reader to know: that directories say what
/// kind each file is, and extents.
const KNOWN: u32 = 0x2 | 0x40;
const ROOT: u32 = 2;
const HAS_EXTENTS: u32 = 0x8_0000;
const EXTENTS: u16 = 0xf30a;
/// The most an extent has. One with more has none of its blocks written yet.
const LONGEST: u16 = 32768;
const ATTRIBUTES: u32 = 0xea02_0000;
/// The attributes named `security.`, and the one that is the label.
const SECURITY: u8 = 6;
const LABEL: &[u8] = b"selinux";

pub(super) const KIND: u16 = 0o170_000;
pub(super) const DIRECTORY: u16 = 0o040_000;
pub(super) const REGULAR: u16 = 0o100_000;
pub(super) const LINK: u16 = 0o120_000;

/// A file system.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ext4<'a> {
    data: &'a [u8],
    block: u64,
    per_group: u32,
    inode_size: usize,
}

/// A file, of any kind.
#[derive(Debug, Clone, Copy)]
pub(super) struct Inode<'a> {
    pub(super) mode: u16,
    pub(super) owner: (u32, u32),
    pub(super) size: u64,
    raw: &'a [u8],
}

/// A part of a file: where it is in the file, and what it has.
pub(super) type Piece<'a> = (u64, &'a [u8]);

impl<'a> Ext4<'a> {
    pub(super) fn new(data: &'a [u8]) -> Result<Self, String> {
        let about = slice(data, 1024, 1024)?;
        if u16_at(about, 56)? != MAGIC {
            return Err("it is not ext4".into());
        }
        let needs = u32_at(about, 96)?;
        if needs & !KNOWN != 0 {
            return Err(format!("it needs what is not known ({needs:#x})"));
        }
        let (shift, per_group) = (u32_at(about, 24)?, u32_at(about, 40)?);
        let inode_size = usize::from(u16_at(about, 88)?);
        if shift > 6 || per_group == 0 || inode_size < 128 {
            return Err("it is damaged".into());
        }
        Ok(Self {
            data,
            block: 1024 << shift,
            per_group,
            inode_size,
        })
    }

    pub(super) fn root(&self) -> Result<Inode<'a>, String> {
        self.inode(ROOT)
    }

    fn block(&self, number: u64) -> Result<&'a [u8], String> {
        slice(self.data, place(number, self.block)?, place(1, self.block)?)
    }

    pub(super) fn inode(&self, number: u32) -> Result<Inode<'a>, String> {
        let number = number.checked_sub(1).ok_or("it is damaged")?;
        // The groups are listed in the block after the one with byte 1024.
        let groups = place(1024 / self.block + 1, self.block)?;
        let group = groups + place((number / self.per_group).into(), 32)?;
        let table = place(u32_at(self.data, group + 8)?.into(), self.block)?;
        let at = (number % self.per_group) as usize * self.inode_size;
        let raw = slice(self.data, table + at, self.inode_size)?;
        let low_high = |low, high| {
            let (low, high) = (u16_at(raw, low)?, u16_at(raw, high)?);
            Ok::<_, String>(u32::from(low) | u32::from(high) << 16)
        };
        Ok(Inode {
            mode: u16_at(raw, 0)?,
            owner: (low_high(2, 120)?, low_high(24, 122)?),
            size: u64::from(u32_at(raw, 4)?) | u64::from(u32_at(raw, 108)?) << 32,
            raw,
        })
    }

    /// What `inode` has. Where there is no piece, it is 0.
    pub(super) fn pieces(&self, inode: &Inode<'a>) -> Result<Vec<Piece<'a>>, String> {
        let mut pieces = Vec::new();
        if inode.size == 0 {
            return Ok(pieces);
        }
        if u32_at(inode.raw, 32)? & HAS_EXTENTS == 0 {
            return Err("a file has no extents".into());
        }
        self.extents(slice(inode.raw, 40, 60)?, None, &mut pieces)?;
        for (at, data) in &mut pieces {
            let left = inode.size.saturating_sub(*at);
            let left = usize::try_from(left).unwrap_or(usize::MAX);
            *data = &data[..data.len().min(left)];
        }
        pieces.retain(|(_, data)| !data.is_empty());
        Ok(pieces)
    }

    /// Adds what the `node` of a tree of extents has to `pieces`. It has to be
    /// `deep` nodes over the last ones, if that is known.
    fn extents(
        &self,
        node: &'a [u8],
        deep: Option<u16>,
        pieces: &mut Vec<Piece<'a>>,
    ) -> Result<(), String> {
        let depth = u16_at(node, 6)?;
        if u16_at(node, 0)? != EXTENTS || depth > 5 || deep.is_some_and(|deep| deep != depth) {
            return Err("a file's extents are damaged".into());
        }
        for n in 1..=usize::from(u16_at(node, 2)?) {
            let entry = slice(node, 12 * n, 12)?;
            if depth > 0 {
                let next = u64::from(u32_at(entry, 4)?) | u64::from(u16_at(entry, 8)?) << 32;
                self.extents(self.block(next)?, Some(depth - 1), pieces)?;
                continue;
            }
            let len = u16_at(entry, 4)?;
            if len > LONGEST {
                continue;
            }
            let start = u64::from(u32_at(entry, 8)?) | u64::from(u16_at(entry, 6)?) << 32;
            let data = slice(
                self.data,
                place(start, self.block)?,
                place(len.into(), self.block)?,
            )?;
            pieces.push((u64::from(u32_at(entry, 0)?) * self.block, data));
        }
        Ok(())
    }

    /// The files in the directory `inode`: the name of each, and its inode.
    pub(super) fn list(&self, inode: &Inode<'a>) -> Result<Vec<(&'a [u8], u32)>, String> {
        let mut files = Vec::new();
        for (_, data) in self.pieces(inode)? {
            let mut at = 0;
            while at < data.len() {
                let (number, len) = (u32_at(data, at)?, usize::from(u16_at(data, at + 4)?));
                let [named, _] = array(data, at + 6)?;
                if len < 8 || len % 4 != 0 {
                    return Err("a directory is damaged".into());
                }
                let name = slice(data, at + 8, named.into())?;
                if number != 0 && name != b"." && name != b".." {
                    if name.is_empty() || name.contains(&b'/') || name.contains(&0) {
                        return Err("a file has no proper name".into());
                    }
                    files.push((name, number));
                }
                at += len;
            }
        }
        Ok(files)
    }

    /// Where the symbolic link `inode` leads.
    pub(super) fn target(&self, inode: &Inode<'a>) -> Result<Vec<u8>, String> {
        // A short one is where the blocks of others are listed.
        if inode.size < 60 && u32_at(inode.raw, 32)? & HAS_EXTENTS == 0 {
            let len = usize::try_from(inode.size).expect("under 60");
            return slice(inode.raw, 40, len).map(<[u8]>::to_vec);
        }
        let pieces = self.pieces(inode)?;
        Ok(pieces.iter().flat_map(|(_, data)| *data).copied().collect())
    }

    /// The label `inode` has for `SELinux`, without the NUL at its end.
    pub(super) fn label(&self, inode: &Inode<'a>) -> Result<Option<&'a [u8]>, String> {
        let raw = inode.raw;
        if raw.len() > 128 {
            let start = 128 + usize::from(u16_at(raw, 128)?);
            if u32_at(raw, start) == Ok(ATTRIBUTES) {
                let list = slice(raw, start + 4, raw.len() - start - 4)?;
                if let Some(label) = find_label(list, list)? {
                    return Ok(Some(label));
                }
            }
        }
        let block = u32_at(raw, 104)?;
        if block == 0 {
            return Ok(None);
        }
        let block = self.block(block.into())?;
        if u32_at(block, 0)? != ATTRIBUTES {
            return Err("a file's attributes are damaged".into());
        }
        find_label(&block[32..], block)
    }
}

/// The label among the attributes in `list`, whose values are in `values`.
fn find_label<'a>(list: &'a [u8], values: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
    let mut at = 0;
    while list.len() >= at + 4 && u32_at(list, at)? != 0 {
        let [named, kind] = array(list, at)?;
        let named = usize::from(named);
        if kind == SECURITY && slice(list, at + 16, named)? == LABEL {
            let value = usize::from(u16_at(list, at + 2)?);
            let len = u32_at(list, at + 8)? as usize;
            let value = slice(values, value, len)?;
            let end = value.iter().position(|byte| *byte == 0);
            return Ok(Some(&value[..end.unwrap_or(len)]));
        }
        at += (16 + named).next_multiple_of(4);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: usize = 1024;

    fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
        data[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Writes the inode `number`, with one extent from the block `first`.
    fn inode(data: &mut [u8], number: usize, mode: u16, size: u8, first: u8) {
        let at = 5 * BLOCK + (number - 1) * 256;
        put(data, at, &mode.to_le_bytes());
        put(data, at + 2, &[1]);
        put(data, at + 24, &[2]);
        // The third and fourth byte of the owner.
        put(data, at + 120, &[1]);
        put(data, at + 4, &[size]);
        put(data, at + 32, &HAS_EXTENTS.to_le_bytes());
        put(data, at + 40, &[0x0a, 0xf3, 1, 0, 4, 0, 0, 0]);
        put(data, at + 40 + 12 + 4, &[1, 0, 0, 0, first]);
        put(data, at + 128, &[32]);
        let attributes = at + 160;
        put(data, attributes, &ATTRIBUTES.to_le_bytes());
        put(data, attributes + 4, &[7, SECURITY, 60, 0, 0, 0, 0, 0, 4]);
        put(data, attributes + 4 + 16, LABEL);
        put(data, attributes + 4 + 60, b"u:r\0");
    }

    /// A file system with a file `f` and a link `l` in its root.
    fn image() -> Vec<u8> {
        let mut data = vec![0; 16 * BLOCK];
        put(&mut data, 1024 + 56, &MAGIC.to_le_bytes());
        put(&mut data, 1024 + 40, &[8]);
        put(&mut data, 1024 + 88, &[0, 1]);
        put(&mut data, 1024 + 96, &KNOWN.to_le_bytes());
        put(&mut data, 2 * BLOCK + 8, &[5]);
        inode(&mut data, 2, DIRECTORY | 0o755, 0, 8);
        put(&mut data, 5 * BLOCK + 256 + 4, &[0, 4]);
        inode(&mut data, 3, REGULAR | 0o4750, 5, 9);
        inode(&mut data, 4, LINK | 0o777, 3, 0);
        let link = 5 * BLOCK + 3 * 256;
        put(&mut data, link + 32, &[0; 4]);
        put(&mut data, link + 40, b"f/x");
        let mut at = 8 * BLOCK;
        for (number, len, name) in [(2, 12, "."), (2, 12, ".."), (3, 12, "f"), (4, 0, "l")] {
            put(&mut data, at, &[number, 0, 0, 0, len, 0]);
            put(&mut data, at + 6, &[u8::try_from(name.len()).unwrap(), 0]);
            put(&mut data, at + 8, name.as_bytes());
            at += usize::from(len);
        }
        // The last one goes to the end.
        put(&mut data, at + 4, &(1024_u16 - 36).to_le_bytes());
        put(&mut data, 9 * BLOCK, b"hello, there");
        data
    }

    #[test]
    fn files_are_read() {
        let data = image();
        let system = Ext4::new(&data).unwrap();
        let root = system.root().unwrap();
        assert_eq!(root.mode, DIRECTORY | 0o755);
        let files = system.list(&root).unwrap();
        assert_eq!(files, [(&b"f"[..], 3), (b"l", 4)]);
        let file = system.inode(3).unwrap();
        assert_eq!((file.mode & 0o7777, file.owner), (0o4750, (0x1_0001, 2)));
        assert_eq!(system.pieces(&file).unwrap(), [(0, &b"hello"[..])]);
        assert_eq!(system.label(&file).unwrap(), Some(&b"u:r"[..]));
        let link = system.inode(4).unwrap();
        assert_eq!(system.target(&link).unwrap(), b"f/x");
    }

    #[test]
    fn a_damaged_one_is_refused() {
        let good = image();
        assert!(Ext4::new(&good[..1500]).is_err());
        let broken = |at: usize, bytes: &[u8]| {
            let mut data = good.clone();
            put(&mut data, at, bytes);
            let system = Ext4::new(&data)?;
            let list = system.list(&system.root()?)?.len();
            Ok::<_, String>(list)
        };
        assert_eq!(broken(0, &[]), Ok(2));
        // Something new, no inodes, a block after the end, a tree in itself, an
        // entry of no length, and a name that leads elsewhere.
        assert!(broken(1024 + 96, &[0x80]).is_err());
        assert!(broken(1024 + 40, &[0]).is_err());
        assert!(broken(5 * BLOCK + 256 + 40 + 12 + 8, &[200]).is_err());
        assert!(broken(5 * BLOCK + 256 + 40 + 6, &[9]).is_err());
        assert!(broken(8 * BLOCK + 4, &[0]).is_err());
        assert!(broken(8 * BLOCK + 24 + 8, b"/").is_err());
    }
}
