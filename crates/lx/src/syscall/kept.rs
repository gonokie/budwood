//! Files that another program says who may use (see [`crate::fuse`]).
//!
//! A call that needs its word asks ([`Process::ask_keeper`]) and ends there,
//! having done nothing. The caller then sleeps until the answer comes, and
//! the call is made again with it. The program does itself what changes
//! names; the runtime opens the files.

use std::collections::HashSet;
use std::sync::Arc;

use super::thread::{Block, Resume};
use super::{SysError, SyscallError, SyscallResult};
use crate::errno::Errno;
use crate::fs::{OpenFile, OpenFlags, Resolved};
use crate::fuse::{Answer, Caller, Kept, Question, Want};
use crate::process::Process;
use crate::wait::Waiter;

/// What a process's call asks another program, and was told.
#[derive(Debug, Default)]
pub(crate) struct Asking {
    /// What the call could not go on without.
    pub(crate) asked: Option<(Kept, Want)>,
    /// What it asked so far, with the answers.
    answers: Vec<(Kept, Want, Answer)>,
}

/// A call to make again: the caller's stack pointer, the call's number and
/// its arguments.
type Call = (u64, u64, [u64; 6]);

impl Process {
    /// What the program that keeps `kept` says to `want`. The first time,
    /// it has yet to be asked: the call must end with this error, and is
    /// made again with the answer, and those before it.
    pub(super) fn ask_keeper(&mut self, kept: &Kept, want: Want) -> Result<Answer, Errno> {
        let mut answers = self.keeper.answers.iter();
        if let Some((_, _, answer)) = answers.find(|(of, to, _)| of == kept && *to == want) {
            return Ok(answer.clone());
        }
        self.keeper.asked = Some((kept.clone(), want));
        Err(Errno::EAGAIN)
    }

    /// Asks what `call` needs to know, if it does, and makes it again once
    /// it is known.
    pub(super) fn go_on_with_keeper(
        &mut self,
        call: Call,
    ) -> Option<Result<SyscallResult, SyscallError>> {
        let Some((kept, want)) = self.keeper.asked.take() else {
            self.keeper.answers.clear();
            return None;
        };
        let ids = self.ids();
        let creds = self.credentials();
        let caller = Caller {
            uid: creds.uid.fs,
            gid: creds.gid.fs,
            pid: ids.pid,
        };
        let question = kept.keeper.ask(caller, kept.names.clone(), want.clone());
        Some(self.await_keeper(question, kept, want, call))
    }

    fn await_keeper(
        &mut self,
        question: Arc<Question>,
        kept: Kept,
        want: Want,
        call: Call,
    ) -> Result<SyscallResult, SyscallError> {
        match question.take() {
            Some(Ok(answer)) => {
                self.keeper.answers.push((kept, want, answer));
                let (sp, number, args) = call;
                self.syscall_at(sp, number, args)
            }
            Some(Err(errno)) => {
                self.keeper.answers.clear();
                Ok(SyscallResult::Return(errno.as_syscall_return()))
            }
            None => {
                let waiter = Arc::new(Waiter::new());
                question.wait(&waiter);
                self.block_on(&waiter);
                // As on Linux, a signal does not end the wait: what was
                // asked for may be done already.
                let resume: Resume = Box::new(move |p, _| {
                    p.await_keeper(question, kept, want, call)
                        .map_err(|e| match e {
                            SyscallError::Unsupported(what) => SysError::Unsupported(what),
                            SyscallError::Unimplemented => unreachable!("made before"),
                        })
                });
                Ok(SyscallResult::Block(Block::for_retry(waiter, None, resume)))
            }
        }
    }

    /// Opens `resolved`, which is `kept`, as `flags` and `mode` say, if the
    /// program that keeps it lets this process.
    pub(super) fn open_kept(
        &mut self,
        kept: &Kept,
        resolved: &Resolved,
        flags: OpenFlags,
        mode: u32,
    ) -> Result<OpenFile, Errno> {
        if flags.has(OpenFlags::PATH) {
            self.ask_keeper(kept, Want::Find)?;
            return OpenFile::open(resolved, flags, 0);
        }
        let want = Want::Open {
            flags: flags.0,
            mode,
        };
        let Answer::Open(opened) = self.ask_keeper(kept, want)? else {
            return Err(Errno::EIO);
        };
        let whole = opened.direct().is_some() || opened.is_directory();
        if !whole && flags.access() == OpenFlags::RDONLY {
            // It is not to see all that is there, such as where a photo was
            // taken: the program reads out the rest.
            let Answer::Contents(contents) = self.ask_keeper(kept, Want::Read(opened))? else {
                return Err(Errno::EIO);
            };
            return OpenFile::read_out(&resolved.guest, &contents);
        }
        // The program made or emptied it already.
        let done = OpenFlags::CREAT + OpenFlags::EXCL + OpenFlags::TRUNC;
        let mut file = OpenFile::open(resolved, OpenFlags(flags.0 & !done), 0)?;
        file.keep(opened);
        Ok(file)
    }

    /// The names the reader of the directory `file` is to see, if a program
    /// says and has to: not all that are there.
    pub(super) fn names_shown(
        &mut self,
        file: &OpenFile,
    ) -> Result<Option<Arc<HashSet<Vec<u8>>>>, Errno> {
        let Some(opened) = file.unlisted() else {
            return Ok(None);
        };
        let kept = opened.kept().ok_or(Errno::ENOTCONN)?;
        match self.ask_keeper(&kept, Want::List(Arc::clone(opened)))? {
            Answer::Names(names) => Ok(Some(names)),
            _ => Err(Errno::EIO),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::creds::Credentials;
    use crate::fs::Root;
    use crate::fs::testing::TempDir;
    use crate::fuse::tests::{APP, file, folder, listed, open_answer, part, read, serve, start};
    use crate::fuse::{Device, FileSystem, ROOT, opcode};
    use crate::kernel::Kernel;
    use crate::process::Identity;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, process_of};
    use crate::wait::WaitEnd;

    const AT_FDCWD: u64 = (-100i64).cast_unsigned();
    const AT_REMOVEDIR: u64 = 0x200;

    /// An app that sees `/shared` as a service, which has started, keeps it,
    /// and `/own` as it is: the same directory.
    struct App {
        p: Process,
        scratch: u64,
        device: Device,
        dir: TempDir,
    }

    impl App {
        fn new() -> Self {
            let dir = TempDir::new();
            for made in ["shared", "own", "media/0"] {
                std::fs::create_dir_all(dir.path().join(made)).unwrap();
            }
            std::fs::write(dir.path().join("media/0/a.jpg"), b"picture").unwrap();
            let ids = Identity {
                pid: APP.pid,
                ..IDS
            };
            let (mut p, scratch) = process_of(&Kernel::new(), ids, dir.path());
            p.set_credentials(Credentials::new(APP.uid, APP.gid));
            let system = Arc::new(FileSystem::default());
            let root: &Root = p.root();
            let media = dir.path().join("media");
            root.mount(b"/own", media.clone(), None);
            root.mount_kept(b"/shared", media, 1023, Arc::clone(&system));
            let (_, device) = system.mount();
            start(&device);
            Self {
                p,
                scratch,
                device,
                dir,
            }
        }

        /// The address of `path` in the app's memory, the `n`th there.
        fn path(&mut self, n: u64, path: &str) -> u64 {
            let at = self.scratch + n * 256;
            let path = [path.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(at, &path).unwrap();
            at
        }

        /// Makes a call, which `answers` answer each time it sleeps.
        fn call(
            &mut self,
            number: u64,
            args: [u64; 6],
            mut answers: impl FnMut(&Device),
        ) -> Result<u64, Errno> {
            let mut result = self.p.syscall(number, args);
            while let Ok(SyscallResult::Block(block)) = &result {
                assert_eq!(block.waiter().ended(), None);
                // A signal does not end the wait.
                let again = self.p.finish_block(block, WaitEnd::Interrupted);
                answers(&self.device);
                let SyscallResult::Block(block) = again else {
                    panic!("{again:?}");
                };
                assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
                result = Ok(self.p.finish_block(&block, WaitEnd::Woken));
            }
            match result {
                Ok(SyscallResult::Return(value)) => match Errno::from_syscall_return(value) {
                    Some(errno) => Err(errno),
                    None => Ok(value),
                },
                other => panic!("{other:?}"),
            }
        }

        /// Has the service told of its folder `0` already.
        fn known(&mut self) {
            let at = self.path(0, "/shared/0");
            let found = self.call(nr::FACCESSAT, [AT_FDCWD, at, 0, 0, 0, 0], |device| {
                serve(device, opcode::LOOKUP, ROOT, b"0\0", Ok(&folder(2)));
            });
            assert_eq!(found, Ok(0));
        }

        fn open(
            &mut self,
            path: &str,
            flags: u32,
            answers: impl FnMut(&Device),
        ) -> Result<u64, Errno> {
            let at = self.path(0, path);
            let args = [AT_FDCWD, at, flags.into(), 0o600, 0, 0];
            self.call(nr::OPENAT, args, answers)
        }

        fn passes(device: &Device) -> Vec<u8> {
            let any = Arc::new(crate::fs::Description::fuse(
                FileSystem::default().mount().1,
            ));
            open_answer(9, device.pass(any))
        }
    }

    #[test]
    fn a_file_is_opened_once_the_service_agrees() {
        let mut app = App::new();
        app.known();
        let look = |device: &Device| {
            serve(device, opcode::LOOKUP, 2, b"a.jpg\0", Ok(&file(3)));
        };
        let refused = app.open("/shared/0/a.jpg", 0, |device| {
            look(device);
            serve(device, opcode::OPEN, 3, &[0; 8], Err(13));
        });
        assert_eq!(refused, Err(Errno::EACCES));
        let fd = app.open("/shared/0/a.jpg", 0, |device| {
            let answer = App::passes(device);
            serve(device, opcode::OPEN, 3, &[0; 8], Ok(&answer));
        });
        let fd = fd.unwrap();
        let at = app.scratch + 1024;
        let read_picture = app.call(nr::READ, [fd, at, 100, 0, 0, 0], |_| unreachable!());
        assert_eq!(read_picture, Ok(7));
        assert!(read(&app.device).is_none(), "read from the Mac");
        app.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0], |_| {}).unwrap();
        assert_eq!(read(&app.device).unwrap().opcode, opcode::RELEASE);
        // What it is not to see all of, the service reads out.
        let mut opened = false;
        let partly = app.open("/shared/0/a.jpg", 0, |device| {
            if std::mem::replace(&mut opened, true) {
                serve(device, opcode::READ, 3, &part(0, 131_072), Ok(b"pic\0ure"));
            } else {
                serve(device, opcode::OPEN, 3, &[0; 8], Ok(&open_answer(77, 0)));
            }
        });
        assert_eq!(read(&app.device).unwrap().opcode, opcode::RELEASE);
        let read_out = app.call(nr::READ, [partly.unwrap(), at, 100, 0, 0, 0], |_| {});
        assert_eq!(read_out, Ok(7));
        let mut picture = [0; 7];
        app.p.mm.read_user(at, &mut picture).unwrap();
        assert_eq!(&picture, b"pic\0ure");
        let written = app.open("/shared/0/a.jpg", OpenFlags::RDWR, |device| {
            let body = [2, 0, 0, 0, 0, 0, 0, 0];
            serve(device, opcode::OPEN, 3, &body, Ok(&open_answer(9, 0)));
        });
        assert!(written.is_ok());
        // Nobody is asked to open it as a path alone, nor elsewhere.
        assert!(app.open("/shared/0/a.jpg", OpenFlags::PATH, |_| {}).is_ok());
        assert!(app.open("/own/0/a.jpg", 0, |_| unreachable!()).is_ok());
    }

    #[test]
    fn a_directory_shows_what_the_service_lists() {
        let mut app = App::new();
        app.known();
        std::fs::write(app.dir.path().join("media/0/hidden"), b"").unwrap();
        let fd = app.open("/shared/0", OpenFlags::DIRECTORY, |device| {
            let body = [&OpenFlags::DIRECTORY.to_le_bytes()[..], &[0; 4]].concat();
            serve(device, opcode::OPENDIR, 2, &body, Ok(&open_answer(77, 0)));
        });
        let (fd, at) = (fd.unwrap(), app.scratch + 1024);
        let flags = u64::from(OpenFlags::DIRECTORY);
        let ask = |offset: u64| {
            [77, offset, 32_768, 0, flags]
                .map(u64::to_le_bytes)
                .concat()
        };
        let list = [fd, at, 1024, 0, 0, 0];
        for _ in 0..2 {
            let length = app.call(nr::GETDENTS64, list, |device| {
                let there = [listed(&file(3), 1, "a.jpg"), listed(&file(4), 2, "gone")];
                serve(device, opcode::READDIRPLUS, 2, &ask(0), Ok(&there.concat()));
                serve(device, opcode::READDIRPLUS, 2, &ask(2), Ok(&[]));
            });
            let mut records = vec![0; usize::try_from(length.unwrap()).unwrap()];
            app.p.mm.read_user(at, &mut records).unwrap();
            let has = |name: &[u8]| records.windows(name.len()).any(|w| w == name);
            assert!(has(b"a.jpg\0") && has(b"..\0"));
            assert!(!has(b"hidden\0") && !has(b"gone\0"));
            // The end, of which nobody is asked.
            assert_eq!(app.call(nr::GETDENTS64, list, |_| unreachable!()), Ok(0));
            // From the start, it is asked again.
            assert_eq!(app.call(nr::LSEEK, [fd, 0, 0, 0, 0, 0], |_| {}), Ok(0));
        }
    }

    #[test]
    fn the_service_makes_and_empties_files() {
        let mut app = App::new();
        app.known();
        let picture = app.dir.path().join("media/0/a.jpg");
        let new = app.dir.path().join("media/0/new");
        let flags = OpenFlags::CREAT + OpenFlags::EXCL + OpenFlags::TRUNC + OpenFlags::WRONLY;
        let made = app.open("/shared/0/new", flags, |device| {
            serve(device, opcode::LOOKUP, 2, b"new\0", Err(2));
            std::fs::write(&new, b"by the service").unwrap();
            let mut body = flags.to_le_bytes().to_vec();
            body.extend_from_slice(&0o600u32.to_le_bytes());
            body.extend_from_slice(b"\0\0\0\0\0\0\0\0new\0");
            let answer = [file(4), App::passes(device)].concat();
            serve(device, opcode::CREATE, 2, &body, Ok(&answer));
        });
        assert!(made.is_ok(), "{made:?}");
        let left = std::fs::read(app.dir.path().join("media/0/new")).unwrap();
        assert_eq!(left, b"by the service", "not made or emptied twice");
        assert_eq!(std::fs::read(picture).unwrap(), b"picture");
    }

    #[test]
    fn looking_at_a_file_is_asked_too() {
        let mut app = App::new();
        app.known();
        let at = app.path(0, "/shared/0/a.jpg");
        let buffer = app.scratch + 1024;
        let missing = app.call(nr::NEWFSTATAT, [AT_FDCWD, at, buffer, 0, 0, 0], |device| {
            serve(device, opcode::LOOKUP, 2, b"a.jpg\0", Err(2));
        });
        assert_eq!(missing, Err(Errno::ENOENT), "the service hides it");
        let there = app.call(nr::NEWFSTATAT, [AT_FDCWD, at, buffer, 0, 0, 0], |device| {
            serve(device, opcode::LOOKUP, 2, b"a.jpg\0", Ok(&file(3)));
        });
        assert_eq!(there, Ok(0));
        for (answer, result) in [(Ok(&[][..]), Ok(0)), (Err(13), Err(Errno::EACCES))] {
            let may = app.call(nr::FACCESSAT, [AT_FDCWD, at, 4, 0, 0, 0], |device| {
                let body = [4, 0, 0, 0, 0, 0, 0, 0];
                serve(device, opcode::ACCESS, 3, &body, answer);
            });
            assert_eq!(may, result);
        }
    }

    #[test]
    fn the_service_changes_names() {
        let mut app = App::new();
        app.known();
        let at = app.path(0, "/shared/0/a.jpg");
        let to = app.path(1, "/shared/0/b.jpg");
        let own = app.path(2, "/own/0/b.jpg");
        let made = app.call(nr::MKDIRAT, [AT_FDCWD, to, 0o777, 0, 0, 0], |device| {
            let body = [&0o755u32.to_le_bytes()[..], b"\0\0\0\0b.jpg\0"].concat();
            serve(device, opcode::MKDIR, 2, &body, Err(1));
        });
        assert_eq!(made, Err(Errno::EPERM));
        let there = app.call(
            nr::MKDIRAT,
            [AT_FDCWD, at, 0o777, 0, 0, 0],
            |_| unreachable!(),
        );
        assert_eq!(there, Err(Errno::EEXIST));
        assert!(read(&app.device).is_none());
        for (flags, opcode) in [(0, opcode::UNLINK), (AT_REMOVEDIR, opcode::RMDIR)] {
            let gone = app.call(nr::UNLINKAT, [AT_FDCWD, at, flags, 0, 0, 0], |device| {
                serve(device, opcode, 2, b"a.jpg\0", Ok(&[]));
            });
            assert_eq!(gone, Ok(0));
        }
        let rename = [AT_FDCWD, at, AT_FDCWD, to, 0, 0];
        let moved = app.call(nr::RENAMEAT2, rename, |device| {
            let mut body = 2u64.to_le_bytes().to_vec();
            body.extend_from_slice(&[0; 8]);
            body.extend_from_slice(b"a.jpg\0b.jpg\0");
            serve(device, opcode::RENAME2, 2, &body, Ok(&[]));
        });
        assert_eq!(moved, Ok(0));
        let picture = app.dir.path().join("media/0/a.jpg");
        assert!(picture.exists(), "the service does these itself");
        for (from, to) in [(at, own), (own, at)] {
            let args = [AT_FDCWD, from, AT_FDCWD, to, 0, 0];
            let apart = app.call(nr::RENAMEAT2, args, |_| unreachable!());
            assert_eq!(apart, Err(Errno::EXDEV));
        }
        // Nor between two that services keep.
        let other = Arc::new(FileSystem::default());
        let media = app.dir.path().join("media");
        app.p
            .root()
            .mount_kept(b"/other", media, 1023, Arc::clone(&other));
        let (_, device) = other.mount();
        start(&device);
        let elsewhere = app.path(3, "/other/b.jpg");
        let args = [AT_FDCWD, at, AT_FDCWD, elsewhere, 0, 0];
        let apart = app.call(nr::RENAMEAT2, args, |_| unreachable!());
        assert_eq!(apart, Err(Errno::EXDEV));
        let away = app.path(3, "/own/0/c.jpg");
        let from = app.path(0, "/own/0/a.jpg");
        let args = [AT_FDCWD, from, AT_FDCWD, away, 0, 0];
        assert_eq!(app.call(nr::RENAMEAT2, args, |_| unreachable!()), Ok(0));
    }

    #[test]
    fn an_answer_is_to_what_was_asked() {
        let mut app = App::new();
        let system = FileSystem::default();
        let connections = [system.mount(), FileSystem::default().mount()];
        let kept = |at: usize, path: &str| Kept {
            keeper: Arc::clone(&connections[at].0),
            names: crate::fuse::tests::names(path),
        };
        for (of, want, right) in [
            (kept(0, "a"), Want::Find, true),
            (kept(0, "a"), Want::Access(4), false),
            (kept(0, "b"), Want::Find, false),
            (kept(1, "a"), Want::Find, false),
        ] {
            app.p.keeper.answers = vec![(kept(0, "a"), Want::Find, Answer::Done)];
            let answer = app.p.ask_keeper(&of, want.clone());
            assert_eq!(answer.is_ok(), right, "{of:?} {want:?}");
            assert_eq!(app.p.keeper.asked.take().is_none(), right);
        }
    }

    #[test]
    fn a_bound_directory_is_kept_where_it_is() {
        let mut app = App::new();
        app.known();
        let root = app.p.root().clone();
        let source = root.resolve(b"/", b"/shared/0", crate::fs::Follow::Yes);
        let source = source.unwrap();
        std::fs::create_dir(app.dir.path().join("sdcard")).unwrap();
        root.bind(&source, b"/sdcard", false);
        let found = root.resolve(b"/", b"/sdcard/a.jpg", crate::fs::Follow::Yes);
        let names = found.unwrap().kept.expect("kept").names;
        assert_eq!(names, crate::fuse::tests::names("0/a.jpg"));
    }
}
