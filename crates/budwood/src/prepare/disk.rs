//! The partitions of the emulator's disk. One partition, `super`, has Android's
//! in it, which are listed as liblp of Android writes it.

use super::bytes::{array, place, slice, u32_at, u64_at};

const SECTOR: u64 = 512;
const GPT: &[u8; 8] = b"EFI PART";
/// What the list in `super` begins with, after two copies of its geometry.
const LIST: u32 = 0x414c_5030;
const LIST_AT: usize = 4096 + 2 * 4096;

/// Each partition in `disk` that has something in it, with its name.
pub(super) fn partitions(disk: &[u8]) -> Result<Vec<(String, &[u8])>, String> {
    let inner = find_super(disk)?;
    let list = slice(inner, LIST_AT, inner.len().saturating_sub(LIST_AT))?;
    if u32_at(list, 0)? != LIST {
        return Err("the image has no list of partitions".into());
    }
    let tables = u32_at(list, 8)? as usize;
    // Where a table is, how many entries it has, and how long each is.
    let table = |at: usize| {
        let field = |n: usize| u32_at(list, at + 4 * n).map(|n| n as usize);
        Ok::<_, String>((tables + field(0)?, field(1)?, field(2)?))
    };
    let (partitions, count, size) = table(80)?;
    let (extents, _, extent_size) = table(92)?;
    let mut found = Vec::new();
    for n in 0..count {
        let entry = slice(list, partitions + n * size, 52)?;
        let name: [u8; 36] = array(entry, 0)?;
        let name = String::from_utf8_lossy(&name);
        let name = name.trim_end_matches('\0').to_owned();
        let (first, pieces) = (u32_at(entry, 40)? as usize, u32_at(entry, 44)?);
        match pieces {
            0 => continue,
            1 => {}
            _ => return Err(format!("{name} is in pieces")),
        }
        let extent = extents + first * extent_size;
        if u32_at(list, extent + 8)? != 0 {
            return Err(format!("{name} is not in the image"));
        }
        let start = place(u64_at(list, extent + 12)?, SECTOR)?;
        let len = place(u64_at(list, extent)?, SECTOR)?;
        found.push((name, slice(inner, start, len)?));
    }
    Ok(found)
}

/// The partition `super` of `disk`.
fn find_super(disk: &[u8]) -> Result<&[u8], String> {
    let sector = place(1, SECTOR)?;
    if slice(disk, sector, 8)? != GPT {
        return Err("the image has no partitions".into());
    }
    let entries = place(u64_at(disk, sector + 72)?, SECTOR)?;
    let (count, size) = (u32_at(disk, sector + 80)?, u32_at(disk, sector + 84)?);
    let named: Vec<u8> = "super\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for n in 0..count {
        let at = entries.saturating_add(place(n.into(), size.into())?);
        let entry = slice(disk, at, 128)?;
        if entry[56..].starts_with(&named) {
            let (first, last) = (u64_at(entry, 32)?, u64_at(entry, 40)?);
            let sectors = last.checked_sub(first).ok_or("it is damaged")? + 1;
            return slice(disk, place(first, SECTOR)?, place(sectors, SECTOR)?);
        }
    }
    Err("the image has no partition named super".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(disk: &mut [u8], at: usize, bytes: &[u8]) {
        disk[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A disk with `super` at sector 8, and in it `system` at its sector 40.
    fn disk() -> Vec<u8> {
        let mut disk = vec![0; 64 * 512];
        put(&mut disk, 512, GPT);
        put(&mut disk, 512 + 72, &[2]);
        put(&mut disk, 512 + 80, &[2, 0, 0, 0, 128]);
        let entry = 1024 + 128;
        put(&mut disk, entry + 32, &[8]);
        put(&mut disk, entry + 40, &[63]);
        for (n, c) in "super".bytes().enumerate() {
            disk[entry + 56 + 2 * n] = c;
        }
        let list = 8 * 512 + LIST_AT;
        put(&mut disk, list, &LIST.to_le_bytes());
        put(&mut disk, list + 8, &[128]);
        put(&mut disk, list + 80, &[0, 0, 0, 0, 2, 0, 0, 0, 52]);
        put(&mut disk, list + 92, &[104, 0, 0, 0, 1, 0, 0, 0, 24]);
        put(&mut disk, list + 128, b"empty");
        put(&mut disk, list + 128 + 52, b"system");
        put(&mut disk, list + 128 + 52 + 44, &[1]);
        let extent = list + 128 + 104;
        put(&mut disk, extent, &[2]);
        put(&mut disk, extent + 12, &[40]);
        put(&mut disk, 48 * 512, b"here");
        disk
    }

    #[test]
    fn partitions_are_found() {
        let disk = disk();
        let found = partitions(&disk).unwrap();
        let [(name, data)] = &found[..] else {
            panic!("{}", found.len());
        };
        assert_eq!((name.as_str(), data.len()), ("system", 1024));
        assert!(data.starts_with(b"here"));
    }

    #[test]
    fn what_is_no_disk_is_refused() {
        assert!(partitions(&[]).is_err());
        assert!(partitions(&[0; 4096]).is_err());
        let mut disk = disk();
        // It would end after the disk.
        put(&mut disk, 8 * 512 + LIST_AT + 128 + 104, &[200]);
        assert!(partitions(&disk).is_err());
    }
}
