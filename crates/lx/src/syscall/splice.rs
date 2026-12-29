//! `splice`: moves bytes between a pipe and another file. A program that
//! keeps a file system hears its questions so, as Android's media service
//! does.

use std::sync::Arc;

use super::SyscallResult;
use super::io::{MAX_RW_COUNT, SyscallOutcome};
use crate::errno::Errno;
use crate::fs::{Description, Object, OpenFile, OpenFlags, PipeEnd};
use crate::layout::to_usize;
use crate::process::Process;
use crate::wait::events;

/// `SPLICE_F_NONBLOCK`: the pipes are not waited for.
const NONBLOCK: u64 = 2;
/// Every flag. The others (move, more, gift) change nothing here.
const FLAGS: u64 = 0xf;

fn pipe_of(file: &Description) -> Option<&PipeEnd> {
    match file.object_ref() {
        Some(Object::Pipe(end)) => Some(end),
        _ => None,
    }
}

impl Process {
    /// `splice(in, in_offset, out, out_offset, len, flags)`.
    pub(super) fn sys_splice(&mut self, args: [u64; 6]) -> SyscallOutcome {
        let [from, from_at, to, to_at, len, flags] = args;
        if len == 0 {
            return Ok(SyscallResult::Return(0));
        }
        if flags & 0xffff_ffff & !FLAGS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let (from, to) = (self.description(from)?, self.description(to)?);
        if !from.is_readable() || !to.is_writable() {
            return Err(Errno::EBADF.into());
        }
        let len = to_usize(len.min(MAX_RW_COUNT));
        let (source, target) = (pipe_of(&from), pipe_of(&to));
        if source.is_some() && from_at != 0 || target.is_some() && to_at != 0 {
            return Err(Errno::ESPIPE.into());
        }
        let same = matches!((source, target), (Some(a), Some(b)) if a.same_pipe(b));
        if same || (source.is_none() && target.is_none()) {
            return Err(Errno::EINVAL.into());
        }
        // The first that has to be waited for, and for what.
        let (moved, waits_for, event) = match (source, target) {
            (_, Some(target)) => match target.room() {
                Err(Errno::EPIPE) => return self.no_reader(),
                Err(errno) => return Err(errno.into()),
                Ok(0) => (Err(Errno::EAGAIN), &to, events::OUT),
                Ok(room) => {
                    let mut data = vec![0; len.min(room)];
                    let read = self.read_spliced(&from, from_at, &mut data);
                    if let Ok(read) = read {
                        target.put(&data[..read]);
                    }
                    (read, &from, events::IN)
                }
            },
            (Some(source), None) => {
                // Room for a byte at least: some may come before the read, and
                // nothing read would be the pipe's end.
                let mut data = vec![0; len.min(source.available().max(1))];
                match source.read(&mut data) {
                    Ok(0) => return Ok(SyscallResult::Return(0)),
                    Err(errno) => (Err(errno), &from, events::IN),
                    Ok(read) => {
                        let written = self.write_spliced(&to, to_at, &data[..read]);
                        let done = *written.as_ref().unwrap_or(&0);
                        source.put_back(&data[done..read]);
                        (written, &to, events::OUT)
                    }
                }
            }
            (None, None) => unreachable!("refused above"),
        };
        match moved {
            Ok(count) => Ok(SyscallResult::Return(count as u64)),
            Err(Errno::EPIPE) => self.no_reader(),
            Err(Errno::EAGAIN) => {
                let never = flags & NONBLOCK != 0 && pipe_of(waits_for).is_some();
                if never || waits_for.is_nonblocking() {
                    return Err(Errno::EAGAIN.into());
                }
                let waits_for = Arc::clone(waits_for);
                Ok(self.try_again_after(&waits_for, event, move |p| p.sys_splice(args)))
            }
            Err(errno) => Err(errno.into()),
        }
    }

    /// Reads from `file` where the offset at `at` says, which then moves, or
    /// from where the file is.
    fn read_spliced(
        &mut self,
        file: &Description,
        at: u64,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        if at == 0 && file.host().is_none() {
            return file.read(out);
        }
        let host = positioned(file)?;
        let start = self.offset_arg(at, host)?;
        let read = host.pread(out, start)?;
        self.move_offset(at, host, start + read as u64)?;
        Ok(read)
    }

    /// Writes to `file` likewise.
    fn write_spliced(&mut self, file: &Description, at: u64, data: &[u8]) -> Result<usize, Errno> {
        if at == 0 && file.host().is_none() {
            return file.write(data, false);
        }
        let host = positioned(file)?;
        if file.status_flags() & OpenFlags::APPEND != 0 {
            return Err(Errno::EINVAL);
        }
        let start = self.offset_arg(at, host)?;
        let written = host.pwrite(data, start)?;
        self.move_offset(at, host, start + written as u64)?;
        Ok(written)
    }

    /// Has the offset at `at`, or `file`'s own if that is null, be `to`.
    fn move_offset(&mut self, at: u64, file: &OpenFile, to: u64) -> Result<(), Errno> {
        if at == 0 {
            return file.seek(to.cast_signed(), 0).map(drop);
        }
        self.mm.write_user(at, &to.to_le_bytes())
    }

    /// `EPIPE`, with its signal.
    fn no_reader(&mut self) -> SyscallOutcome {
        match self.raise_sigpipe()? {
            raised @ SyscallResult::Killed(_) => Ok(raised),
            _ => Err(Errno::EPIPE.into()),
        }
    }
}

/// The regular file that `file` is, for no other of the host's can be
/// spliced.
fn positioned(file: &Description) -> Result<&OpenFile, Errno> {
    match file.host() {
        Some(host) if host.is_regular() => Ok(host),
        _ => Err(Errno::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::fs::testing::TempDir;
    use crate::signal::Signal;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process_in, ret, run_blocking};
    use crate::wait::WaitEnd;

    struct Guest {
        p: Process,
        scratch: u64,
        dir: TempDir,
        pipe: (u64, u64),
    }

    impl Guest {
        /// A process with a pipe.
        fn new() -> Self {
            let dir = TempDir::new();
            let (mut p, scratch) = process_in(dir.path());
            let pipe = make_pipe(&mut p, scratch);
            Self {
                p,
                scratch,
                dir,
                pipe,
            }
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join("f")
        }

        /// A file that holds `contents`, open with `flags`.
        fn file(&mut self, contents: &[u8], flags: u64) -> u64 {
            std::fs::write(self.path(), contents).unwrap();
            self.p.mm.write_user(self.scratch, b"/f\0").unwrap();
            let args = [0, self.scratch, flags, 0, 0, 0]; // an absolute path
            let Ok(SyscallResult::Return(fd)) = self.p.syscall(nr::OPENAT, args) else {
                panic!("openat");
            };
            fd
        }

        fn splice(&mut self, args: [u64; 6]) -> Result<SyscallResult, SyscallError> {
            self.p.syscall(nr::SPLICE, args)
        }

        fn write(&mut self, fd: u64, data: &[u8]) {
            self.p.mm.write_user(self.scratch, data).unwrap();
            let args = [fd, self.scratch, data.len() as u64, 0, 0, 0];
            assert_eq!(self.p.syscall(nr::WRITE, args), ret(data.len() as u64));
        }

        /// What the pipe holds.
        fn drain(&mut self) -> Vec<u8> {
            let end = self.p.description(self.pipe.0).unwrap();
            let mut out = vec![0; pipe_of(&end).unwrap().available()];
            if !out.is_empty() {
                end.read(&mut out).unwrap();
            }
            out
        }

        /// The offset a call is given, at the address this gives.
        fn offset(&mut self, value: u64) -> u64 {
            let at = self.scratch + 512;
            self.p.mm.write_user(at, &value.to_le_bytes()).unwrap();
            at
        }

        fn offset_now(&mut self) -> u64 {
            let mut raw = [0; 8];
            self.p.mm.read_user(self.scratch + 512, &mut raw).unwrap();
            u64::from_le_bytes(raw)
        }
    }

    fn make_pipe(p: &mut Process, scratch: u64) -> (u64, u64) {
        assert_eq!(p.syscall(nr::PIPE2, [scratch, 0, 0, 0, 0, 0]), ret(0));
        let mut raw = [0; 8];
        p.mm.read_user(scratch, &mut raw).unwrap();
        (raw[0].into(), raw[4].into())
    }

    #[test]
    fn files_go_into_pipes() {
        let mut g = Guest::new();
        let (file, into) = (g.file(b"abcdefgh", 2), g.pipe.1);
        assert_eq!(g.splice([file, 0, into, 0, 3, 0]), ret(3));
        assert_eq!(g.splice([file, 0, into, 0, 2, 0]), ret(2));
        assert_eq!(g.drain(), b"abcde");
        // An offset given moves instead of the file's.
        let at = g.offset(1);
        assert_eq!(g.splice([file, at, into, 0, 2, 0]), ret(2));
        assert_eq!(g.offset_now(), 3);
        assert_eq!(g.splice([file, 0, into, 0, u64::MAX, 15]), ret(3));
        assert_eq!(g.drain(), b"bcfgh");
        assert_eq!(g.splice([file, 0, into, 0, 9, 0]), ret(0), "its end");
    }

    #[test]
    fn pipes_go_into_files() {
        let mut g = Guest::new();
        let (file, (from, into)) = (g.file(b"........", 2), g.pipe);
        g.write(into, b"abcdef");
        assert_eq!(g.splice([from, 0, file, 0, 2, 0]), ret(2));
        assert_eq!(g.splice([from, 0, file, 0, 1, 0]), ret(1));
        let at = g.offset(5);
        assert_eq!(g.splice([from, 0, file, at, 9, 0]), ret(3));
        assert_eq!(g.offset_now(), 8);
        assert_eq!(std::fs::read(g.path()).unwrap(), b"abc..def");
    }

    #[test]
    fn what_cannot_be_written_stays_in_the_pipe() {
        let mut g = Guest::new();
        let (file, (from, into)) = (g.file(b"", 0o2002), g.pipe);
        g.write(into, b"abc");
        assert_eq!(g.splice([from, 0, file, 0, 2, 0]), err(Errno::EINVAL));
        assert_eq!(g.drain(), b"abc", "a file opened to append to");
        // Another pipe takes what it has room for.
        let (other, other_into) = make_pipe(&mut g.p, g.scratch);
        let end = g.p.description(other_into).unwrap();
        pipe_of(&end).unwrap().set_capacity(4096).unwrap();
        g.write(other_into, &[0; 4094]);
        g.write(into, b"abc");
        assert_eq!(g.splice([from, 0, other_into, 0, 3, 0]), ret(2));
        assert_eq!(g.drain(), b"c");
        g.write(into, b"d");
        let full = g.splice([from, 0, other_into, 0, 1, 2]);
        assert_eq!(full, err(Errno::EAGAIN));
        // And a socket or the like that is full, none of it.
        let args = [0, 0, 0, 0, 0, 0];
        let Ok(SyscallResult::Return(count)) = g.p.syscall(nr::EVENTFD2, args) else {
            panic!("eventfd2");
        };
        assert_eq!(g.splice([from, 0, count, 0, 1, 0]), err(Errno::EINVAL));
        assert_eq!(g.drain(), b"d");
        assert_eq!(
            pipe_of(&g.p.description(other).unwrap())
                .unwrap()
                .available(),
            4096
        );
    }

    #[test]
    fn what_has_no_positions_takes_no_offset() {
        let mut g = Guest::new();
        let (from, into) = g.pipe;
        let args = [7, OpenFlags::NONBLOCK.into(), 0, 0, 0, 0];
        let Ok(SyscallResult::Return(count)) = g.p.syscall(nr::EVENTFD2, args) else {
            panic!("eventfd2");
        };
        let at = g.offset(0);
        assert_eq!(g.splice([count, at, into, 0, 8, 0]), err(Errno::EINVAL));
        assert_eq!(g.splice([count, 0, into, 0, 8, 0]), ret(8));
        assert_eq!(g.splice([from, 0, count, at, 8, 0]), err(Errno::EINVAL));
        assert_eq!(g.splice([from, 0, count, 0, 8, 0]), ret(8));
        assert_eq!(g.splice([count, 0, into, 0, 8, 0]), ret(8));
        assert_eq!(g.drain(), 7u64.to_le_bytes());
        assert_eq!(g.splice([count, 0, into, 0, 8, 0]), err(Errno::EAGAIN));
        // A named pipe is one like any other.
        let fifo = std::ffi::CString::new(g.path().to_str().unwrap()).unwrap();
        // SAFETY: the path is a C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        g.p.mm.write_user(g.scratch, b"/f\0").unwrap();
        let args = [0, g.scratch, 0o4002, 0, 0, 0];
        let Ok(SyscallResult::Return(fifo)) = g.p.syscall(nr::OPENAT, args) else {
            panic!("openat");
        };
        assert_eq!(g.splice([into, 0, fifo, 0, 8, 0]), err(Errno::EBADF));
        g.write(fifo, b"named");
        assert_eq!(g.splice([fifo, 0, into, 0, 8, 0]), ret(5));
        assert_eq!(g.drain(), b"named");
    }

    #[test]
    fn it_waits_for_bytes_and_for_room() {
        let mut g = Guest::new();
        let (from, into) = g.pipe;
        let (other, other_into) = make_pipe(&mut g.p, g.scratch);
        let args = [from, 0, other_into, 0, 9, 0];
        let Ok(SyscallResult::Block(block)) = g.splice(args) else {
            panic!("nothing to move");
        };
        g.write(into, b"late");
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            g.p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(4)
        );
        // Full: it waits for the other end.
        let end = g.p.description(other_into).unwrap();
        pipe_of(&end).unwrap().set_capacity(4096).unwrap();
        g.write(other_into, &[0; 4092]);
        g.write(into, b"more");
        let Ok(SyscallResult::Block(block)) = g.splice(args) else {
            panic!("no room");
        };
        let args = [other, g.scratch, 4096, 0, 0, 0];
        assert_eq!(run_blocking(&mut g.p, nr::READ, args), ret(4096));
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            g.p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(4)
        );
        // Not if told not to, by either.
        assert_eq!(g.splice([from, 0, other_into, 0, 9, 2]), err(Errno::EAGAIN));
        g.p.description(from)
            .unwrap()
            .set_status_flags(OpenFlags::NONBLOCK)
            .unwrap();
        assert_eq!(g.splice([from, 0, other_into, 0, 9, 0]), err(Errno::EAGAIN));
    }

    #[test]
    fn the_ends_of_pipes_are_seen() {
        let mut g = Guest::new();
        let (from, into) = g.pipe;
        let file = g.file(b"abc", 2);
        assert_eq!(g.p.syscall(nr::CLOSE, [into, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.splice([from, 0, file, 0, 9, 0]), ret(0));
        let (from, into) = make_pipe(&mut g.p, g.scratch);
        assert_eq!(g.p.syscall(nr::CLOSE, [from, 0, 0, 0, 0, 0]), ret(0));
        let killed = g.splice([file, 0, into, 0, 9, 0]);
        assert_eq!(killed, Ok(SyscallResult::Killed(Signal::SIGPIPE)));
        // Ignored, the signal leaves the error.
        let action = g.scratch + 1024;
        g.p.mm.write_user(action, &1u64.to_le_bytes()).unwrap();
        let args = [13, action, 0, 8, 0, 0];
        assert_eq!(g.p.syscall(nr::RT_SIGACTION, args), ret(0));
        assert_eq!(g.splice([file, 0, into, 0, 9, 0]), err(Errno::EPIPE));
    }

    #[test]
    fn bad_calls_are_refused() {
        let mut g = Guest::new();
        let (from, into) = g.pipe;
        let file = g.file(b"abc", 2);
        let at = g.offset(0);
        for (args, errno) in [
            ([file, 0, into, 0, 1, 16], Errno::EINVAL),
            ([99, 0, into, 0, 1, 0], Errno::EBADF),
            ([from, 0, 99, 0, 1, 0], Errno::EBADF),
            ([into, 0, file, 0, 1, 0], Errno::EBADF),
            ([file, 0, from, 0, 1, 0], Errno::EBADF),
            ([from, at, file, 0, 1, 0], Errno::ESPIPE),
            ([file, 0, into, at, 1, 0], Errno::ESPIPE),
            ([from, 0, into, 0, 1, 0], Errno::EINVAL),
            ([file, 0, file, 0, 1, 0], Errno::EINVAL),
            ([file, 0x10, into, 0, 1, 0], Errno::EFAULT),
        ] {
            assert_eq!(g.splice(args), err(errno), "{args:?}");
        }
        assert_eq!(g.splice([99, 0, 99, 0, 0, 99]), ret(0), "nothing to do");
    }
}
