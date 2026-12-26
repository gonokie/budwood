//! `/dev/dma_heap/system`, which Android's decoders and encoders get the
//! buffers from that they share with programs, and what programs ask of such
//! a buffer.
//!
//! On Linux these are for devices to read and write without the CPU. No
//! device of the Mac's does here, so a buffer is a memfd whose size cannot
//! change: it is mapped, and passed to others, in the same way.

use std::sync::Arc;

use super::SysResult;
use crate::errno::Errno;
use crate::fs::{OpenFile, OpenFlags, access, seal};
use crate::layout::PAGE_SIZE;
use crate::process::Process;

/// Where the heap is. Its other kinds, such as uncached memory, are not there:
/// programs do with this one.
pub(crate) const DMA_HEAP: &[u8] = b"/dev/dma_heap/system";

/// `DMA_HEAP_IOCTL_ALLOC`: `_IOWR('H', 0, struct dma_heap_allocation_data)`.
const ALLOC: u64 = 0xc018_4800;

/// The ioctl type of a buffer's requests, `DMA_BUF_BASE`.
const DMA_BUF_BASE: u64 = b'b' as u64;
/// `DMA_BUF_IOCTL_SYNC`: `_IOW(DMA_BUF_BASE, 0, struct dma_buf_sync)`.
const SYNC: u64 = 0x4008_6200;
/// `DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END`: all it may be asked for.
const SYNC_FLAGS: u64 = 0b111;
/// `DMA_BUF_SYNC_RW`.
const SYNC_RW: u64 = 0b011;

/// Whether ioctl `request` is one of a buffer's.
pub(super) fn is_buffer_request(request: u64) -> bool {
    (request >> 8) & 0xff == DMA_BUF_BASE
}

impl Process {
    /// `ioctl(fd, request, arg)` on the heap: allocates a buffer, all zeros,
    /// and writes its descriptor.
    pub(super) fn dma_heap_ioctl(&mut self, request: u64, arg: u64) -> SysResult {
        if request != ALLOC {
            return Err(Errno::ENOTTY.into());
        }
        // The length, the descriptor and its flags, and the heap's flags.
        let mut data = [0; 24];
        self.mm.read_user(arg, &mut data)?;
        let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"));
        let long = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().expect("8 bytes"));
        let (len, fd, flags, heap_flags) = (long(0), word(8), word(12), long(16));
        if fd != 0 || heap_flags != 0 || flags & !(OpenFlags::CLOEXEC | OpenFlags::ACCMODE) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let len = len.checked_next_multiple_of(PAGE_SIZE).unwrap_or(0);
        if len == 0 {
            return Err(Errno::EINVAL.into());
        }
        // As on Linux, where one is at most half of all memory.
        let [total, ..] = crate::procfs::ram_in_kb(self.mm.ram(), None);
        if len > total * 1024 / 2 {
            return Err(Errno::ENOMEM.into());
        }
        let file = OpenFile::memfd(b"dmabuf", 0o600, 0)?;
        file.truncate(len)?;
        file.add_seals(seal::SHRINK | seal::GROW | seal::SEAL)?;
        access::own_unnamed(self.root().ids(), self.credentials(), file.host_fd())?;
        let cloexec = OpenFlags(flags).has(OpenFlags::CLOEXEC);
        let fd = self.fds.insert(Arc::new(file.into()), cloexec)?;
        let told = u32::try_from(fd).expect("few descriptors").to_le_bytes();
        if let Err(errno) = self.mm.write_user(arg + 8, &told) {
            self.fds.close(fd)?;
            return Err(errno.into());
        }
        Ok(0)
    }

    /// `ioctl(fd, request, arg)` on a buffer. Before and after the CPU uses
    /// one, programs say so, which nothing has to be done for: no device has
    /// a view of its own.
    pub(super) fn dma_buf_ioctl(&mut self, request: u64, arg: u64) -> SysResult {
        if request != SYNC {
            return Err(Errno::ENOTTY.into());
        }
        let mut flags = [0; 8];
        self.mm.read_user(arg, &mut flags)?;
        let flags = u64::from_le_bytes(flags);
        if flags & !SYNC_FLAGS != 0 || flags & SYNC_RW == 0 {
            return Err(Errno::EINVAL.into());
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};
    use crate::syscall::{SyscallError, SyscallResult};

    const CWD: u64 = (-100i64).cast_unsigned();

    fn heap(p: &mut Process, scratch: u64) -> u64 {
        let path = [DMA_HEAP, b"\0"].concat();
        p.mm.write_user(scratch, &path).unwrap();
        match p.syscall(nr::OPENAT, [CWD, scratch, 0, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
            other => panic!("not opened: {other:?}"),
        }
    }

    fn ask(
        p: &mut Process,
        heap: u64,
        at: u64,
        (len, fd, flags, heap_flags): (u64, u32, u32, u64),
    ) -> Result<SyscallResult, SyscallError> {
        let data = [
            &len.to_le_bytes()[..],
            &fd.to_le_bytes(),
            &flags.to_le_bytes(),
            &heap_flags.to_le_bytes(),
        ];
        p.mm.write_user(at, &data.concat()).unwrap();
        p.syscall(nr::IOCTL, [heap, ALLOC, at, 0, 0, 0])
    }

    #[test]
    fn buffers_are_allocated_mapped_and_synced() {
        const F_GETFD: u64 = 1;
        const FLAGS: u32 = OpenFlags::CLOEXEC | OpenFlags::RDWR;
        let (mut p, scratch) = process();
        let heap = heap(&mut p, scratch);
        let at = scratch + 64;
        assert_eq!(ask(&mut p, heap, at, (5000, 0, FLAGS, 0)), ret(0));
        let mut fd = [0; 4];
        p.mm.read_user(at + 8, &mut fd).unwrap();
        let fd = u64::from(u32::from_le_bytes(fd));
        assert_eq!(fd, heap + 1);
        assert_eq!(p.syscall(nr::FCNTL, [fd, F_GETFD, 0, 0, 0, 0]), ret(1));
        // Whole pages, of a size that stays.
        assert_eq!(p.syscall(nr::LSEEK, [fd, 0, 2, 0, 0, 0]), ret(8192));
        let other = p.syscall(nr::FTRUNCATE, [fd, 4096, 0, 0, 0, 0]);
        assert_eq!(other, err(Errno::EPERM));
        // Shared, to read and to write.
        let Ok(SyscallResult::Return(map)) = p.syscall(nr::MMAP, [0, 8192, 3, 1, fd, 0]) else {
            panic!("mmap");
        };
        p.mm.write_user(map + 8000, b"sound").unwrap();
        // Told of before and after.
        for (flags, result) in [
            (0b011u64, ret(0)),
            (0b111, ret(0)),
            (0b100, err(Errno::EINVAL)),
            (0b1001, err(Errno::EINVAL)),
        ] {
            p.mm.write_user(at, &flags.to_le_bytes()).unwrap();
            assert_eq!(p.syscall(nr::IOCTL, [fd, SYNC, at, 0, 0, 0]), result);
        }
        let unknown = p.syscall(nr::IOCTL, [fd, SYNC + 1, at, 0, 0, 0]);
        assert_eq!(unknown, err(Errno::ENOTTY));
    }

    #[test]
    fn what_no_heap_gives_is_refused() {
        let (mut p, scratch) = process();
        let heap = heap(&mut p, scratch);
        let at = scratch + 64;
        let [total, ..] = crate::procfs::ram_in_kb(p.mm.ram(), None);
        let memory = total * 1024;
        for (asked, errno) in [
            ((0, 0, 0, 0), Errno::EINVAL),
            ((u64::MAX, 0, 0, 0), Errno::EINVAL),
            ((4096, 1, 0, 0), Errno::EINVAL),
            ((4096, 0, OpenFlags::NONBLOCK, 0), Errno::EINVAL),
            ((4096, 0, 0, 1), Errno::EINVAL),
            ((memory, 0, 0, 0), Errno::ENOMEM),
        ] {
            assert_eq!(ask(&mut p, heap, at, asked), err(errno), "{asked:?}");
        }
        let args = [heap, ALLOC, 0x10, 0, 0, 0];
        assert_eq!(p.syscall(nr::IOCTL, args), err(Errno::EFAULT));
        let args = [heap, ALLOC + 1, at, 0, 0, 0];
        assert_eq!(p.syscall(nr::IOCTL, args), err(Errno::ENOTTY));
        // It is there to be asked, and holds nothing.
        let file = Arc::clone(p.fds.get(usize::try_from(heap).unwrap()).unwrap());
        assert_eq!(file.path(), DMA_HEAP);
        assert_eq!(file.read(&mut [0; 4]), Err(Errno::EINVAL));
        // Anyone may open it, as Android's `ueventd` has it.
        let path = [DMA_HEAP, b"\0"].concat();
        p.mm.write_user(scratch, &path).unwrap();
        for (mode, result) in [(0, ret(0)), (4, ret(0)), (2, err(Errno::EACCES))] {
            assert_eq!(
                p.syscall(nr::FACCESSAT, [CWD, scratch, mode, 0, 0, 0]),
                result
            );
        }
    }
}
