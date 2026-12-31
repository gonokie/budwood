//! The calls Android's graphics buffer mapper makes: budwood's own, with
//! numbers Linux has not.
//!
//! Programs reach a device's buffers through a library its vendor makes,
//! loaded into each process. budwood's (`budwood::mapper`) makes one of
//! these calls for each of its functions and does nothing else. A call has
//! only the rights of the process that makes it: what the library does, any
//! program could with `mmap`.
//!
//! An imported buffer is one mapping: a page with the `native_handle_t`
//! programs hold, whose descriptor is the process's own, then the buffer's
//! whole file. So a child of `fork` has it too, and nothing has to be kept
//! on the host.

use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::{Description, FdTable, OpenFile};
use crate::gralloc::{
    Buffer, CPU_USAGE, HEADER_LEN, HEADER_SIZE, MAX_ENCODED, STANDARD_METADATA, Slot, decode,
    encode,
};
use crate::layout::PAGE_SIZE;
use crate::mm::{AddressSpace, Placement};
use crate::process::Process;
use crate::shared::{HostMapping, SharedFile as _};
use crate::vma::{Prot, VmaKind};

/// The first call's number: past every one of Linux's.
pub(super) const FIRST: u32 = 0x6277_0000;

/// A function of the mapper's that budwood does, as `AIMapperV5` has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "Android's names")]
pub enum Call {
    ImportBuffer,
    FreeBuffer,
    GetTransportSize,
    Lock,
    Unlock,
    FlushLockedBuffer,
    RereadLockedBuffer,
    GetMetadata,
    GetStandardMetadata,
    SetMetadata,
    SetStandardMetadata,
    GetReservedRegion,
}

/// Every call, in the order of their numbers, with the name traces show.
const CALLS: [(Call, &str); 12] = [
    (Call::ImportBuffer, "budwood_import_buffer"),
    (Call::FreeBuffer, "budwood_free_buffer"),
    (Call::GetTransportSize, "budwood_get_transport_size"),
    (Call::Lock, "budwood_lock_buffer"),
    (Call::Unlock, "budwood_unlock_buffer"),
    (Call::FlushLockedBuffer, "budwood_flush_locked_buffer"),
    (Call::RereadLockedBuffer, "budwood_reread_locked_buffer"),
    (Call::GetMetadata, "budwood_get_metadata"),
    (Call::GetStandardMetadata, "budwood_get_standard_metadata"),
    (Call::SetMetadata, "budwood_set_metadata"),
    (Call::SetStandardMetadata, "budwood_set_standard_metadata"),
    (Call::GetReservedRegion, "budwood_get_reserved_region"),
];

impl Call {
    /// The call numbered `number`, if it is one of these.
    pub(super) fn of(number: u64) -> Option<Self> {
        let index = usize::try_from(number.checked_sub(FIRST.into())?).ok()?;
        CALLS.get(index).map(|&(call, _)| call)
    }

    /// Its number.
    pub fn number(self) -> u32 {
        FIRST + self as u32
    }

    pub(super) fn name(self) -> &'static str {
        CALLS[self as usize].1
    }
}

/// An `AIMapper_Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Error {
    BadBuffer = 2,
    BadValue = 3,
    NoResources = 5,
    Unsupported = 7,
}

/// The ints of budwood's `native_handle_t`s: which kind it is.
pub const HANDLE_INTS: [i32; 1] = [i32::from_le_bytes(*b"BWGB")];
/// `native_handle_t`'s size, which starts it as its version: its three
/// counts, before its descriptors and ints.
const HANDLE_VERSION: i32 = 12;
/// The size of a handle with one descriptor and [`HANDLE_INTS`].
const HANDLE_SIZE: usize = 20;

/// A handle's words, with descriptor `fd`.
fn handle(fd: i32) -> [i32; HANDLE_SIZE / 4] {
    [HANDLE_VERSION, 1, 1, fd, HANDLE_INTS[0]]
}

/// A buffer this process imported.
#[derive(Debug)]
struct Imported {
    buffer: Buffer,
    /// Where its file is mapped, which starts with its header.
    base: u64,
    fd: i32,
}

/// The descriptor in the handle at `at`, if it is one of budwood's.
fn handle_fd(mm: &mut AddressSpace, at: u64) -> Option<i32> {
    let mut bytes = [0; HANDLE_SIZE];
    mm.read_user(at, &mut bytes).ok()?;
    let word = |i: usize| i32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().expect("4"));
    let fd = word(3);
    let ours = std::array::from_fn(word) == handle(fd);
    ours.then_some(fd)
}

/// The buffer whose handle is at `at`, imported or not, with its file.
pub(crate) fn buffer_at(
    mm: &mut AddressSpace,
    fds: &FdTable,
    at: u64,
) -> Option<(Buffer, Arc<OpenFile>)> {
    let fd = usize::try_from(handle_fd(mm, at)?).ok()?;
    let file = Arc::clone(fds.get(fd).ok()?.host()?);
    Some((buffer_in(&file)?, file))
}

impl Process {
    /// Does the mapper call numbered `number`: 0 or an `AIMapper_Error`,
    /// but for the calls that give a size or an error below 0.
    pub(super) fn mapper_call(&mut self, number: u64, args: [u64; 6]) -> u64 {
        let [a0, a1, a2, a3, a4, a5] = args;
        let Some(call) = Call::of(number) else {
            return Error::Unsupported as u64;
        };
        let done = match call {
            Call::ImportBuffer => self.import_buffer(a0, a1),
            Call::FreeBuffer => self.free_buffer(a0),
            Call::GetTransportSize => self.transport_size(a0, a1, a2),
            // The region, in a2 and a3, is no matter: all is mapped.
            Call::Lock => self.lock_buffer(a0, a1, a4, a5),
            // Done at once, so there is no fence.
            Call::Unlock => self
                .imported(a0)
                .and_then(|_| self.give(a1, &(-1i32).to_le_bytes())),
            // Every process, and the GPU, sees the same memory.
            Call::FlushLockedBuffer | Call::RereadLockedBuffer => self.imported(a0).map(|_| ()),
            Call::GetMetadata | Call::GetStandardMetadata => {
                let got = if call == Call::GetMetadata {
                    self.standard(a1)
                        .and_then(|()| self.metadata(a0, a2, a3, a4))
                } else {
                    self.metadata(a0, a1, a2, a3)
                };
                return match got {
                    Ok(size) => size,
                    Err(error) => (-(error as i64)).cast_unsigned(),
                };
            }
            Call::SetMetadata => self
                .standard(a1)
                .and_then(|()| self.set_metadata(a0, a2, a3, a4)),
            Call::SetStandardMetadata => self.set_metadata(a0, a1, a2, a3),
            Call::GetReservedRegion => self.reserved_region(a0, a1, a2),
        };
        done.map_or_else(|error| error as u64, |()| 0)
    }

    /// Writes `bytes` where the caller wants an answer.
    fn give(&mut self, to: u64, bytes: &[u8]) -> Result<(), Error> {
        self.mm.write_user(to, bytes).map_err(|_| Error::BadValue)
    }

    /// The descriptor in the handle at `at`, if it is one of budwood's.
    fn handle_fd(&mut self, at: u64) -> Result<i32, Error> {
        handle_fd(&mut self.mm, at).ok_or(Error::BadBuffer)
    }

    /// The buffer imported as the handle at `at`.
    fn imported(&mut self, at: u64) -> Result<Imported, Error> {
        // Handles from elsewhere are not at the start of a page.
        if !at.is_multiple_of(PAGE_SIZE) {
            return Err(Error::BadBuffer);
        }
        let fd = self.handle_fd(at)?;
        let base = at + PAGE_SIZE;
        let mut header = [0; HEADER_LEN];
        self.mm
            .read_user(base, &mut header)
            .map_err(|_| Error::BadBuffer)?;
        let buffer = Buffer::parse(&header).ok_or(Error::BadBuffer)?;
        Ok(Imported { buffer, base, fd })
    }

    /// `importBuffer`: maps the buffer whose handle is at `raw`, and gives
    /// the handle to use it with at `out`. The raw one stays the caller's.
    fn import_buffer(&mut self, raw: u64, out: u64) -> Result<(), Error> {
        let fd = self.handle_fd(raw)?;
        let fd = usize::try_from(fd).map_err(|_| Error::BadBuffer)?;
        let description = Arc::clone(self.fds.get(fd).map_err(|_| Error::BadBuffer)?);
        let file = Arc::clone(description.host().ok_or(Error::BadBuffer)?);
        let buffer = buffer_in(&file).ok_or(Error::BadBuffer)?;
        let size = buffer.file_size();
        let none = |_| Error::NoResources;
        let at = self
            .mm
            .map_anonymous(
                Placement::Hint(0),
                PAGE_SIZE + size,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .map_err(none)?;
        let placed = Placement::Fixed(at + PAGE_SIZE);
        let done = self
            .mm
            .map_shared(placed, size, Prot::RW, file, 0, true)
            .map_err(none)
            .and_then(|_| self.fds.insert(description, true).map_err(none))
            .and_then(|own| {
                let own = i32::try_from(own).expect("a descriptor");
                let page: Vec<u8> = handle(own).iter().flat_map(|w| w.to_le_bytes()).collect();
                self.give(at, &page)
                    .and_then(|()| self.give(out, &at.to_le_bytes()))
                    .inspect_err(|_| {
                        let _ = self.fds.close(own.unsigned_abs() as usize);
                    })
            });
        if done.is_err() {
            let _ = self.mm.unmap(at, PAGE_SIZE + size);
        }
        done
    }

    /// `freeBuffer`: undoes an import.
    fn free_buffer(&mut self, at: u64) -> Result<(), Error> {
        let imported = self.imported(at)?;
        let size = PAGE_SIZE + imported.buffer.file_size();
        self.mm.unmap(at, size).map_err(|_| Error::BadBuffer)?;
        let fd = usize::try_from(imported.fd).map_err(|_| Error::BadBuffer)?;
        self.fds.close(fd).map_err(|_| Error::BadBuffer)
    }

    /// `getTransportSize`: how many descriptors and ints of the handle
    /// another process needs.
    fn transport_size(&mut self, at: u64, fds: u64, ints: u64) -> Result<(), Error> {
        self.imported(at)?;
        self.give(fds, &1u32.to_le_bytes())?;
        self.give(ints, &handle(0)[2].to_le_bytes())
    }

    /// `lock`: where the CPU finds the pixels.
    fn lock_buffer(&mut self, at: u64, usage: u64, fence: u64, out: u64) -> Result<(), Error> {
        let imported = self.imported(at)?;
        if usage & CPU_USAGE == 0 || usage & !CPU_USAGE != 0 {
            return Err(Error::BadValue);
        }
        // budwood makes no fences, so no descriptor is one.
        let none = fence & 1 << 31 != 0;
        if !none {
            return Err(Error::BadValue);
        }
        self.give(out, &(imported.base + HEADER_SIZE).to_le_bytes())
    }

    /// `getReservedRegion`: where the client's own bytes are, and how many.
    fn reserved_region(&mut self, at: u64, region: u64, size: u64) -> Result<(), Error> {
        let imported = self.imported(at)?;
        let reserved = imported.buffer.descriptor.reserved;
        let start = match reserved {
            0 => 0,
            _ => imported.base + imported.buffer.reserved_offset(),
        };
        self.give(region, &start.to_le_bytes())?;
        self.give(size, &reserved.to_le_bytes())
    }

    /// Whether the metadata type name at `name` is Android's standard one:
    /// budwood has none of its own.
    fn standard(&mut self, name: u64) -> Result<(), Error> {
        let mut bytes = [0; STANDARD_METADATA.len() + 1];
        // A shorter name may end where nothing is mapped.
        let _ = self.mm.read_user_prefix(name, &mut bytes);
        let (standard, nul) = bytes.split_at(STANDARD_METADATA.len());
        (standard == STANDARD_METADATA.as_bytes() && nul == [0])
            .then_some(())
            .ok_or(Error::Unsupported)
    }

    /// `getStandardMetadata`: writes what the buffer says of type `kind`
    /// to the `size` bytes at `to` if it fits, and gives its size.
    fn metadata(&mut self, at: u64, kind: u64, to: u64, size: u64) -> Result<u64, Error> {
        let imported = self.imported(at)?;
        let kind = kind.cast_signed();
        let unset = imported.buffer.metadata(kind).ok_or(Error::Unsupported)?;
        let value = match Slot::of(kind) {
            Some(slot) => self.slot(&imported, slot)?.unwrap_or(unset),
            None => unset,
        };
        let encoded = encode(kind, &value);
        let needed = encoded.len() as u64;
        if needed <= size {
            self.give(to, &encoded)?;
        }
        Ok(needed)
    }

    /// The value in `slot` of the buffer, if a program set one.
    fn slot(&mut self, imported: &Imported, slot: Slot) -> Result<Option<Vec<u8>>, Error> {
        let mut stored = vec![0; 4 + slot.capacity];
        self.mm
            .read_user(imported.base + slot.offset, &mut stored)
            .map_err(|_| Error::BadBuffer)?;
        let (len, value) = stored.split_first_chunk().expect("four bytes and more");
        let len = u32::from_le_bytes(*len) as usize;
        // Any program with the buffer may write there.
        Ok(value
            .get(..len)
            .filter(|value| slot.takes(value))
            .map(<[u8]>::to_vec))
    }

    /// `setStandardMetadata`: has the buffer say the `size` bytes at `from`
    /// of type `kind`, to every process.
    fn set_metadata(&mut self, at: u64, kind: u64, from: u64, size: u64) -> Result<(), Error> {
        let imported = self.imported(at)?;
        let kind = kind.cast_signed();
        let slot = Slot::of(kind).ok_or(Error::Unsupported)?;
        let size = usize::try_from(size)
            .ok()
            .filter(|&size| size <= MAX_ENCODED)
            .ok_or(Error::BadValue)?;
        let mut encoded = vec![0; size];
        self.mm
            .read_user(from, &mut encoded)
            .map_err(|_| Error::BadValue)?;
        let value = decode(kind, &encoded)
            .filter(|value| slot.takes(value))
            .ok_or(Error::BadValue)?;
        let len = u32::try_from(value.len()).expect("a slot's size");
        let stored = [&len.to_le_bytes(), value].concat();
        self.give(imported.base + slot.offset, &stored)
    }
}

/// The buffer `file` holds, if all of it is there to map. A program's own
/// memfd is none, whatever it says: on the host it is a file.
fn buffer_in(file: &OpenFile) -> Option<Buffer> {
    if !file.is_memory_object() {
        return None;
    }
    let mut header = [0; HEADER_LEN];
    if file.pread(&mut header, 0).ok()? != HEADER_LEN {
        return None;
    }
    Buffer::parse(&header).filter(|buffer| file.size() == Ok(buffer.file_size()))
}

/// The graphics buffer `file` holds, if budwood made it, and the host's own
/// mapping of it from its first pixel on.
pub fn pixels(file: &Description) -> Option<(Buffer, HostMapping)> {
    mapped(file, false)
}

/// The same, to write the pixels too.
pub fn pixels_to_write(file: &Description) -> Option<(Buffer, HostMapping)> {
    mapped(file, true)
}

fn mapped(file: &Description, writable: bool) -> Option<(Buffer, HostMapping)> {
    let file = file.host()?;
    let buffer = buffer_in(file)?;
    let size = buffer.reserved_offset() - HEADER_SIZE;
    let host = file.map_host(HEADER_SIZE, size, writable).ok()?;
    Some((buffer, host))
}

/// The file of a new buffer: what `buffer` describes, its pixels 0. Its
/// size cannot change, so no program can take pages from under another, and
/// it is no file on a disk, which the GPU must not be given.
pub fn buffer_file(buffer: &Buffer) -> Result<OpenFile, Errno> {
    let file = OpenFile::memory_object(&buffer.descriptor.name, buffer.file_size())?;
    file.pwrite(&buffer.header(), 0)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::seal;
    use crate::gralloc::{Descriptor, format, metadata};
    use crate::layout::HOST_PAGE_SIZE;
    use crate::syscall::SyscallResult;
    use crate::syscall::testing::process;

    /// A process with memory to pass arguments in.
    struct Guest {
        p: Process,
        scratch: u64,
    }

    const OK: u64 = 0;
    const BAD_BUFFER: u64 = Error::BadBuffer as u64;
    const BAD_VALUE: u64 = Error::BadValue as u64;
    const UNSUPPORTED: u64 = Error::Unsupported as u64;

    fn buffer(reserved: u64) -> Buffer {
        let descriptor = Descriptor {
            name: b"test".to_vec(),
            width: 100,
            height: 50,
            layers: 1,
            format: format::RGBA_8888,
            usage: 0x33,
            reserved,
        };
        Buffer::new(7, descriptor).unwrap()
    }

    #[test]
    fn a_files_pixels_are_the_hosts_to_read_and_write() {
        let made = buffer(10);
        let file = buffer_file(&made).unwrap();
        file.pwrite(b"pixel", HEADER_SIZE).unwrap();
        let file = Description::Host(Arc::new(file));
        let (found, host) = pixels(&file).unwrap();
        assert_eq!(found, made);
        // Its rows, in whole pages, but not what the client reserved.
        assert_eq!(host.len() as u64, 2 * HOST_PAGE_SIZE);
        // SAFETY: the mapping is that long, and nobody writes to it.
        let read = unsafe { std::slice::from_raw_parts(host.base().as_ptr(), 5) };
        assert_eq!(read, b"pixel");
        // And to write, if asked.
        let (_, host) = pixels_to_write(&file).unwrap();
        // SAFETY: the mapping is longer than that, and may be written to.
        unsafe { host.base().write(b'P') };
        let mut now = [0; 5];
        file.host().unwrap().pread(&mut now, HEADER_SIZE).unwrap();
        assert_eq!(&now, b"Pixel");
        // A program's own file is none, even with a buffer's header.
        let forged = OpenFile::memfd(b"x", 0o600, 0).unwrap();
        forged.truncate(made.file_size()).unwrap();
        forged.pwrite(&made.header(), 0).unwrap();
        assert!(pixels(&Description::Host(Arc::new(forged))).is_none());
        let other = OpenFile::memfd(b"x", 0o600, 0).unwrap();
        assert!(pixels(&Description::Host(Arc::new(other))).is_none());
    }

    impl Guest {
        fn new() -> Self {
            let (p, scratch) = process();
            Self { p, scratch }
        }

        fn call(&mut self, call: Call, args: &[u64]) -> u64 {
            let mut all = [0; 6];
            all[..args.len()].copy_from_slice(args);
            match self.p.syscall(call.number().into(), all) {
                Ok(SyscallResult::Return(value)) => value,
                other => panic!("{other:?}"),
            }
        }

        fn read<const N: usize>(&mut self, at: u64) -> [u8; N] {
            let mut bytes = [0; N];
            self.p.mm.read_user(at, &mut bytes).unwrap();
            bytes
        }

        fn long(&mut self, at: u64) -> u64 {
            u64::from_le_bytes(self.read(at))
        }

        fn words(&mut self, at: u64, words: &[i32]) {
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            self.p.mm.write_user(at, &bytes).unwrap();
        }

        /// The handle at `scratch` of `file`, as a program is sent it.
        fn raw(&mut self, file: OpenFile) -> i32 {
            let fd = self.p.fds.insert(Arc::new(file.into()), true).unwrap();
            let fd = i32::try_from(fd).unwrap();
            self.words(self.scratch, &handle(fd));
            fd
        }

        fn import(&mut self, buffer: &Buffer) -> u64 {
            self.raw(buffer_file(buffer).unwrap());
            self.import_again()
        }

        fn import_again(&mut self) -> u64 {
            let out = self.scratch + 64;
            assert_eq!(self.call(Call::ImportBuffer, &[self.scratch, out]), OK);
            self.long(out)
        }

        fn metadata(&mut self, at: u64, kind: i64) -> Vec<u8> {
            let to = self.scratch + 0x4000;
            let args = [at, kind.cast_unsigned(), to, 0x4000];
            let size = usize::try_from(self.call(Call::GetStandardMetadata, &args)).unwrap();
            let mut bytes = vec![0; size];
            self.p.mm.read_user(to, &mut bytes).unwrap();
            decode(kind, &bytes).unwrap().to_vec()
        }

        fn set(&mut self, at: u64, kind: i64, value: &[u8]) -> u64 {
            let from = self.scratch + 0x4000;
            let encoded = encode(kind, value);
            self.p.mm.write_user(from, &encoded).unwrap();
            let args = [at, kind.cast_unsigned(), from, encoded.len() as u64];
            self.call(Call::SetStandardMetadata, &args)
        }
    }

    #[test]
    fn calls_are_numbered_past_linuxs_in_order() {
        for (i, (call, name)) in CALLS.into_iter().enumerate() {
            assert_eq!(call as usize, i);
            assert_eq!(Call::of(call.number().into()), Some(call));
            assert_eq!(crate::syscall::name(call.number().into()), Some(name));
        }
        assert_eq!(Call::ImportBuffer.number(), 0x6277_0000);
        assert_eq!(Call::of(0x6277_000c), None);
        assert_eq!(Call::of(0x6276_ffff), None);
        assert_eq!(Guest::new().p.mapper_call(0, [0; 6]), UNSUPPORTED);
    }

    #[test]
    fn imports_of_a_buffer_share_its_memory() {
        let mut g = Guest::new();
        let one = g.import(&buffer(0));
        let two = g.import_again();
        assert_ne!(one, two);
        let raw: [u8; 16] = g.read(g.scratch);
        let own: [u8; 16] = g.read(one);
        assert_eq!(raw[..12], own[..12]);
        assert_ne!(raw[12..], own[12..], "with a descriptor of its own");
        let mut pixels = [0; 2];
        for (at, pixels) in [one, two].into_iter().zip(&mut pixels) {
            let args = [at, 0x33, 0, 0, u64::from(u32::MAX), g.scratch];
            assert_eq!(g.call(Call::Lock, &args), OK);
            *pixels = g.long(g.scratch);
            assert_eq!(*pixels, at + PAGE_SIZE + HEADER_SIZE);
        }
        let last = buffer(0).reserved_offset() - HEADER_SIZE - 4;
        g.words(pixels[0] + last, &[77]);
        assert_eq!(g.read(pixels[1] + last), 77i32.to_le_bytes());
        for call in [Call::FlushLockedBuffer, Call::RereadLockedBuffer] {
            assert_eq!(g.call(call, &[one]), OK);
        }
        assert_eq!(g.call(Call::Unlock, &[one, g.scratch]), OK);
        assert_eq!(g.read(g.scratch), (-1i32).to_le_bytes(), "no fence");
    }

    #[test]
    fn freeing_a_buffer_leaves_nothing() {
        let mut g = Guest::new();
        let maps = g.p.mm.vmas().count();
        let one = g.import(&buffer(0));
        let two = g.import_again();
        let open = g.p.fds.open_fds().count();
        let end = two + PAGE_SIZE + buffer(0).file_size();
        g.p.mm.read_user(end - 1, &mut [0]).unwrap();
        assert_eq!(g.call(Call::FreeBuffer, &[two]), OK);
        assert_eq!(g.p.fds.open_fds().count(), open - 1);
        for gone in [two, two + PAGE_SIZE, end - 1] {
            assert_eq!(g.p.mm.read_user(gone, &mut [0]), Err(Errno::EFAULT));
        }
        assert_eq!(g.call(Call::FreeBuffer, &[two]), BAD_BUFFER);
        assert_eq!(g.metadata(one, metadata::STRIDE), 100i32.to_le_bytes());
        assert_eq!(g.call(Call::FreeBuffer, &[one]), OK);
        assert_eq!(g.p.mm.vmas().count(), maps);
    }

    #[test]
    fn only_a_buffers_handle_can_be_imported() {
        let mut g = Guest::new();
        let out = g.scratch + 64;
        let import = [g.scratch, out];
        let fd = g.raw(buffer_file(&buffer(0)).unwrap());
        for (word, wrong) in [(0, 0), (1, 2), (2, 2), (3, -1), (3, 1000), (4, 0)] {
            let mut words = handle(fd);
            words[word] = wrong;
            g.words(g.scratch, &words);
            assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER, "{word}");
        }
        assert_eq!(g.call(Call::ImportBuffer, &[8, out]), BAD_BUFFER);
        // Files that are not buffers, or no longer whole.
        let short = OpenFile::memfd(b"short", 0o600, 0).unwrap();
        g.raw(short);
        assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER);
        let header = buffer(0).header();
        let cut = OpenFile::memfd(b"cut", 0o600, 0).unwrap();
        cut.pwrite(&header, 0).unwrap();
        g.raw(cut);
        assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER);
        let sealed = OpenFile::memfd(b"sealed", 0o600, 0).unwrap();
        sealed.truncate(buffer(0).file_size()).unwrap();
        sealed.pwrite(&header, 0).unwrap();
        sealed.add_seals(seal::FUTURE_WRITE).unwrap();
        g.raw(sealed);
        assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER);
        g.raw(OpenFile::from_contents(b"/file", &header).unwrap());
        assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER);
        // Nor a file on disk, which others could cut short.
        let dir = crate::fs::testing::TempDir::new();
        let resolved = crate::fs::Resolved {
            guest: b"/disk".to_vec(),
            host: dir.path().join("disk"),
            kept: None,
        };
        let flags = crate::fs::OpenFlags::RDWR | crate::fs::OpenFlags::CREAT;
        let disk = OpenFile::open(&resolved, crate::fs::OpenFlags(flags), 0o600).unwrap();
        disk.truncate(buffer(0).file_size()).unwrap();
        disk.pwrite(&header, 0).unwrap();
        g.raw(disk);
        assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER);
        let (_, end) = crate::fs::pipe();
        let fd = g.p.fds.insert(Arc::new(Description::pipe(end, 0)), true);
        let fd = i32::try_from(fd.unwrap()).unwrap();
        g.words(g.scratch, &handle(fd));
        assert_eq!(g.call(Call::ImportBuffer, &import), BAD_BUFFER);
    }

    #[test]
    fn an_import_that_fails_takes_nothing() {
        let mut g = Guest::new();
        g.raw(buffer_file(&buffer(0)).unwrap());
        let open = g.p.fds.open_fds().count();
        let maps = g.p.mm.vmas().count();
        assert_eq!(g.call(Call::ImportBuffer, &[g.scratch, 8]), BAD_VALUE);
        assert_eq!(g.p.fds.open_fds().count(), open);
        assert_eq!(g.p.mm.vmas().count(), maps);
    }

    #[test]
    fn a_buffers_size_is_sealed() {
        let file = buffer_file(&buffer(0)).unwrap();
        assert_eq!(file.size(), Ok(buffer(0).file_size()));
        assert_eq!(file.truncate(0), Err(Errno::EPERM));
        assert_eq!(file.truncate(1 << 20), Err(Errno::EPERM));
        assert_eq!(file.add_seals(seal::WRITE), Err(Errno::EPERM));
    }

    #[test]
    fn calls_need_an_imported_buffer() {
        let mut g = Guest::new();
        let imported = g.import(&buffer(0));
        let out = g.scratch + 64;
        let lock = [0x3, 0, 0, u64::from(u32::MAX), out];
        for at in [g.scratch, imported + 4, imported + PAGE_SIZE, 0] {
            let mut args = [at, 0, 0, 0, 0, 0];
            args[1..].copy_from_slice(&lock);
            assert_eq!(g.call(Call::Lock, &args), BAD_BUFFER);
            assert_eq!(g.call(Call::Unlock, &[at, out]), BAD_BUFFER);
            assert_eq!(g.call(Call::FlushLockedBuffer, &[at]), BAD_BUFFER);
            assert_eq!(g.call(Call::GetTransportSize, &[at, out, out]), BAD_BUFFER);
            assert_eq!(g.call(Call::GetReservedRegion, &[at, out, out]), BAD_BUFFER);
            assert_eq!(g.set(at, metadata::DATASPACE, &[0; 4]), BAD_BUFFER);
            let got = g.call(Call::GetStandardMetadata, &[at, 3, out, 0]);
            assert_eq!(got.cast_signed(), -2);
        }
        // Whose header a program has since spoilt.
        g.words(imported + PAGE_SIZE, &[0]);
        assert_eq!(g.call(Call::FlushLockedBuffer, &[imported]), BAD_BUFFER);
    }

    #[test]
    fn a_lock_is_for_the_cpu_and_waits_for_no_fence() {
        let mut g = Guest::new();
        let at = g.import(&buffer(0));
        let out = g.scratch;
        let none = u64::from(u32::MAX);
        for (usage, fence, result) in [
            (0x3, none, OK),
            (0x30, none, OK),
            (0, none, BAD_VALUE),
            (0x103, none, BAD_VALUE),
            (0x3, 0, BAD_VALUE),
        ] {
            assert_eq!(g.call(Call::Lock, &[at, usage, 0, 0, fence, out]), result);
        }
    }

    #[test]
    fn a_handle_travels_as_it_came() {
        let mut g = Guest::new();
        let at = g.import(&buffer(0));
        let (fds, ints) = (g.scratch, g.scratch + 4);
        assert_eq!(g.call(Call::GetTransportSize, &[at, fds, ints]), OK);
        assert_eq!(g.long(fds), 1 | 1 << 32);
    }

    #[test]
    fn the_client_has_bytes_of_its_own() {
        let mut g = Guest::new();
        let (start, size) = (g.scratch, g.scratch + 8);
        let none = g.import(&buffer(0));
        assert_eq!(g.call(Call::GetReservedRegion, &[none, start, size]), OK);
        assert_eq!((g.long(start), g.long(size)), (0, 0));
        let some = g.import(&buffer(20000));
        assert_eq!(g.call(Call::GetReservedRegion, &[some, start, size]), OK);
        let region = g.long(start);
        assert_eq!(region, some + PAGE_SIZE + buffer(1).reserved_offset());
        assert_eq!(g.long(size), 20000);
        g.words(region + 20000 - 4, &[5]);
    }

    #[test]
    fn metadata_set_in_one_import_is_read_in_another() {
        let mut g = Guest::new();
        let one = g.import(&buffer(0));
        let two = g.import_again();
        assert_eq!(g.metadata(two, metadata::WIDTH), 100i64.to_le_bytes());
        assert_eq!(g.metadata(two, metadata::DATASPACE), [0; 4]);
        assert_eq!(g.set(one, metadata::DATASPACE, &[1, 2, 3, 4]), OK);
        assert_eq!(g.metadata(two, metadata::DATASPACE), [1, 2, 3, 4]);
        assert_eq!(g.set(one, metadata::DATASPACE, &[1]), BAD_VALUE);
        assert_eq!(g.metadata(two, metadata::BLEND_MODE), [0; 4]);
        // Optional ones go back to being unset.
        assert_eq!(g.metadata(two, metadata::CTA861_3), []);
        assert_eq!(g.set(one, metadata::CTA861_3, &[9; 8]), OK);
        assert_eq!(g.metadata(two, metadata::CTA861_3), [9; 8]);
        assert_eq!(g.set(one, metadata::CTA861_3, &[]), OK);
        assert_eq!(g.metadata(two, metadata::CTA861_3), []);
        let hdr = [&4096u64.to_le_bytes()[..], &[8; 4096]].concat();
        assert_eq!(g.set(one, metadata::SMPTE2094_10, &hdr), OK);
        assert_eq!(g.metadata(two, metadata::SMPTE2094_10), hdr);
        assert_eq!(g.set(one, metadata::WIDTH, &[0; 8]), UNSUPPORTED);
        // A length no value has, as another program could write.
        let slot = Slot::of(metadata::DATASPACE).unwrap();
        for len in [5, 3, 0] {
            g.words(one + PAGE_SIZE + slot.offset, &[len]);
            assert_eq!(g.metadata(two, metadata::DATASPACE), [0; 4]);
        }
    }

    #[test]
    fn metadata_is_written_only_where_it_fits() {
        let mut g = Guest::new();
        let at = g.import(&buffer(0));
        let to = g.scratch;
        let kind = metadata::WIDTH.cast_unsigned();
        let size = encode(metadata::WIDTH, &[0; 8]).len() as u64;
        g.words(to, &[-1]);
        let mut get = |to, len| {
            let size = g.call(Call::GetStandardMetadata, &[at, kind, to, len]);
            (size, g.read::<4>(g.scratch))
        };
        assert_eq!(get(0, 0), (size, [255; 4]));
        assert_eq!(get(to, size - 1), (size, [255; 4]));
        assert_eq!(get(to, size), (size, [53, 0, 0, 0]));
        assert_eq!(get(8, size).0.cast_signed(), -3);
        let got = g.call(Call::GetStandardMetadata, &[at, 99, to, 0]);
        assert_eq!(got.cast_signed(), -7);
        let long = MAX_ENCODED as u64 + 1;
        let set = [at, metadata::DATASPACE.cast_unsigned(), to, long];
        assert_eq!(g.call(Call::SetStandardMetadata, &set), BAD_VALUE);
        let set = [at, metadata::DATASPACE.cast_unsigned(), 8, 4];
        assert_eq!(g.call(Call::SetStandardMetadata, &set), BAD_VALUE);
    }

    #[test]
    fn named_metadata_is_androids_standard_kind() {
        let mut g = Guest::new();
        let at = g.import(&buffer(0));
        // At the very end of what is mapped.
        let end =
            g.p.mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap()
                + PAGE_SIZE;
        let name = [STANDARD_METADATA.as_bytes(), b"\0"].concat();
        let standard = end - name.len() as u64;
        g.p.mm.write_user(standard, &name).unwrap();
        let kind = metadata::DATASPACE.cast_unsigned();
        let from = g.scratch;
        let encoded = encode(metadata::DATASPACE, &[6; 4]);
        g.p.mm.write_user(from, &encoded).unwrap();
        let size = encoded.len() as u64;
        let set = [standard, kind, from, size];
        let args = |name: u64| [at, name, set[1], set[2], set[3]];
        assert_eq!(g.call(Call::SetMetadata, &args(standard)), OK);
        assert_eq!(g.metadata(at, metadata::DATASPACE), [6; 4]);
        assert_eq!(g.call(Call::GetMetadata, &args(standard)), size);
        // Another name, or a longer one.
        for (other, last) in [(standard + 1, 0), (standard, b'x')] {
            g.p.mm.write_user(end - 1, &[last]).unwrap();
            assert_eq!(g.call(Call::SetMetadata, &args(other)), UNSUPPORTED);
            let got = g.call(Call::GetMetadata, &args(other));
            assert_eq!(got.cast_signed(), -7);
        }
    }
}
