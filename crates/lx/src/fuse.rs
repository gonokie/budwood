//! FUSE, for a file system that a guest program keeps.
//!
//! Android's media service keeps apps' view of shared storage in this way:
//! it reads the kernel's questions from `/dev/fuse` (may this app open that
//! file?) and writes its answers. The runtime asks them here. A program that
//! uses such a file asks the [`Connection`], which looks up the way to the
//! file one name at a time, as Linux does, and then does what was wanted.
//!
//! The runtime reads and writes the files themselves, as Android's own
//! kernel does ("passthrough"): the service only says who may. It reads out
//! only what the app may not see all of: which names a directory has, and
//! what is in a photo but where it was taken.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::errno::Errno;
use crate::fs::{Description, OpenFlags, unlinked_temp_file};
use crate::wait::{WaitQueue, Waiter, events};

/// The protocol's version. The service leaves out what is newer.
const MAJOR: u32 = 7;
const MINOR: u32 = 31;
/// What the runtime does (`FUSE_*`): asks for a file to be emptied as it is
/// opened, hears what the names in a directory are with them, and opens
/// files itself, as Android's kernels do.
const ATOMIC_O_TRUNC: u32 = 0x8;
const DO_READDIRPLUS: u32 = 0x2000;
const PASSTHROUGH: u32 = 0x8000_0000;

/// `FUSE_ROOT_ID`: the file system's root.
pub(crate) const ROOT: u64 = 1;
/// The sizes of a question's header and an answer's.
const IN_HEADER: usize = 40;
const OUT_HEADER: usize = 16;
/// The size of a `struct fuse_entry_out`, and of a `struct fuse_open_out`.
const ENTRY: usize = 128;
const OPEN: usize = 16;
/// The size of a `struct fuse_dirent` without its name.
const DIRENT: usize = 24;
/// How much is asked for at a time of a file, and of a directory.
const FILE_PART: u32 = 131_072;
const DIRECTORY_PART: u32 = 32_768;
/// The least that a read must have room for: every question fits.
const MIN_READ: usize = 8192;
/// Readiness to be read (`POLLIN` and `POLLRDNORM`), and to be written.
const READABLE: u32 = 0x041;
const WRITABLE: u32 = 0x104;
/// The longest name.
const NAME_MAX: usize = 255;
/// How many names are remembered before all are forgotten.
const MAX_NAMES: usize = 4096;
/// `S_IFMT` and `S_IFDIR`.
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;

/// `FUSE_DEV_IOC_PASSTHROUGH_OPEN_V2`: gives a number to a file that the
/// next answer opens.
pub const PASSTHROUGH_OPEN: u64 = 0x4004_e57e;

/// The questions (`FUSE_*`).
pub(crate) mod opcode {
    pub(crate) const LOOKUP: u32 = 1;
    pub(crate) const FORGET: u32 = 2;
    pub(crate) const MKDIR: u32 = 9;
    pub(crate) const UNLINK: u32 = 10;
    pub(crate) const RMDIR: u32 = 11;
    pub(crate) const OPEN: u32 = 14;
    pub(crate) const READ: u32 = 15;
    pub(crate) const RELEASE: u32 = 18;
    pub(crate) const INIT: u32 = 26;
    pub(crate) const OPENDIR: u32 = 27;
    pub(crate) const RELEASEDIR: u32 = 29;
    pub(crate) const ACCESS: u32 = 34;
    pub(crate) const CREATE: u32 = 35;
    pub(crate) const READDIRPLUS: u32 = 44;
    pub(crate) const RENAME2: u32 = 45;
}

/// What the service says of its own accord (`FUSE_NOTIFY_*`).
mod notice {
    pub(crate) const INVAL_INODE: i32 = 2;
    pub(crate) const INVAL_ENTRY: i32 = 3;
}

/// Who asks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caller {
    /// Its user.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its process.
    pub pid: u32,
}

/// A path in the file system: the names on the way from its root.
pub type Names = Vec<Vec<u8>>;

/// What someone wants with a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Want {
    /// To know that it is there.
    Find,
    /// To know whether these uses of it are allowed (`R_OK` and so on).
    Access(u32),
    /// To open it, as `flags` say, or to make it, with `mode`.
    Open {
        /// How (`O_*`).
        flags: u32,
        /// The permissions of what it makes.
        mode: u32,
    },
    /// To have what is in this open file read out. It is asked of the root.
    Read(Arc<Opened>),
    /// To have the names in this open directory. It is asked of the root.
    List(Arc<Opened>),
    /// To make a directory of it, with this mode.
    MakeDir(u32),
    /// To remove it, a file.
    Unlink,
    /// To remove it, a directory.
    RemoveDir,
    /// To move it.
    Rename {
        /// Where to.
        to: Names,
        /// How (`RENAME_*`).
        flags: u32,
    },
}

/// What came of a question.
#[derive(Debug, Clone)]
pub enum Answer {
    /// It is done, or there.
    Done,
    /// It is open.
    Open(Arc<Opened>),
    /// What is in the file, in one without a name.
    Contents(Arc<File>),
    /// The names in the directory.
    Names(Arc<HashSet<Vec<u8>>>),
}

/// A file or directory that is open in the service, until this is dropped.
#[derive(Debug)]
pub struct Opened {
    connection: Weak<Connection>,
    node: u64,
    handle: u64,
    flags: u32,
    directory: bool,
    direct: Option<Arc<Description>>,
}

impl Opened {
    /// The service's own open file, if the opener may use the file itself.
    /// Otherwise it may see only what the service reads out.
    pub fn direct(&self) -> Option<&Arc<Description>> {
        self.direct.as_ref()
    }

    /// Whether it is a directory.
    pub fn is_directory(&self) -> bool {
        self.directory
    }

    /// Where to ask for what is in it: `None` if nobody answers any more.
    pub fn kept(&self) -> Option<Kept> {
        let keeper = self.connection.upgrade()?;
        let names = Names::new();
        Some(Kept { keeper, names })
    }
}

impl PartialEq for Opened {
    /// Each opening is its own.
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Opened {}

impl Drop for Opened {
    fn drop(&mut self) {
        let Some(connection) = self.connection.upgrade() else {
            return;
        };
        connection.update(|state| {
            let opcode = if self.directory {
                opcode::RELEASEDIR
            } else {
                opcode::RELEASE
            };
            let mut body = self.handle.to_le_bytes().to_vec();
            body.extend_from_slice(&self.flags.to_le_bytes());
            // No flags, and no owner of locks.
            body.extend_from_slice(&[0; 12]);
            state.send(opcode, self.node, Caller::default(), &body, Asked::Nothing);
            state.let_go(self.node);
        });
    }
}

/// A question that someone waits to have answered.
#[derive(Debug, Default)]
pub struct Question {
    state: Mutex<(Option<Result<Answer, Errno>>, WaitQueue)>,
}

impl Question {
    /// Wakes `waiter` once it is answered.
    pub fn wait(&self, waiter: &Arc<Waiter>) {
        let mut state = lock(&self.state);
        if state.0.is_some() {
            waiter.wake();
        } else {
            state.1.add(waiter, events::IN);
        }
    }

    /// Takes the answer, if there is one.
    pub fn take(&self) -> Option<Result<Answer, Errno>> {
        lock(&self.state).0.take()
    }

    fn answer(&self, answer: Result<Answer, Errno>) {
        let mut state = lock(&self.state);
        state.0 = Some(answer);
        state.1.notify(events::IN);
    }
}

/// A question on its way: how far the lookups have come.
#[derive(Debug)]
struct Walk {
    question: Arc<Question>,
    caller: Caller,
    want: Want,
    path: Names,
    /// How many names of `path` are looked up.
    done: usize,
    /// What they lead to, held, and whether that is a directory.
    node: u64,
    directory: bool,
    /// For a move, the directory it is from, held, and the name in it.
    from: Option<(u64, Vec<u8>)>,
    /// How far something is read out, as the service counts, and what was.
    offset: u64,
    contents: Option<File>,
    names: HashSet<Vec<u8>>,
}

/// What an answer is to.
#[derive(Debug)]
enum Asked {
    /// How the service would like to talk.
    Init,
    /// Something nobody waits for.
    Nothing,
    /// The next name.
    Lookup(Walk),
    /// The last step.
    Last(Walk),
}

/// Something in the file system the service has told of.
#[derive(Debug, Default)]
struct Node {
    /// How many times it did, for it to count down.
    lookups: u64,
    /// How many names, questions and open files hold it here.
    held: u64,
}

/// A name that is remembered.
#[derive(Debug)]
struct Name {
    node: u64,
    directory: bool,
    /// When to ask again, if ever.
    until: Option<Instant>,
}

type Ready = Box<dyn FnOnce() + Send>;

/// How far a connection has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Starting,
    Ready,
    Closed,
}

struct State {
    stage: Stage,
    on_ready: Option<Ready>,
    /// The questions nobody has read yet.
    waiting: VecDeque<Vec<u8>>,
    readers: WaitQueue,
    /// The questions without an answer, by their number.
    asked: HashMap<u64, Asked>,
    /// Those from before it was ready.
    early: Vec<Walk>,
    /// The last question's number.
    last: u64,
    nodes: HashMap<u64, Node>,
    names: HashMap<(u64, Vec<u8>), Name>,
    /// The files for coming answers to open, by their number.
    files: HashMap<u32, Arc<Description>>,
    last_file: u32,
    /// Answers to give once the lock is released: dropping one takes it, as
    /// dropping what was asked for may.
    ended: Vec<(Walk, Result<Answer, Errno>)>,
}

/// A FUSE file system's connection to the program that keeps it.
pub struct Connection {
    state: Mutex<State>,
    /// Itself, for what is open to come back to.
    this: Weak<Self>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("stage", &lock(&self.state).stage)
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it whole.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long it is until `time`: nothing, once it has come.
fn left_until(time: Instant) -> Duration {
    time.saturating_duration_since(Instant::now())
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("eight bytes"))
}

/// `name` as a question gives it: ended by a NUL.
fn terminated(name: &[u8]) -> Vec<u8> {
    [name, b"\0"].concat()
}

impl Connection {
    /// A new file system, and the open `/dev/fuse` for the program that
    /// will keep it. The connection ends when that is closed.
    pub fn new() -> (Arc<Self>, Device) {
        let connection = Arc::new_cyclic(|this| Self {
            state: Mutex::new(State {
                stage: Stage::Starting,
                on_ready: None,
                waiting: VecDeque::new(),
                readers: WaitQueue::default(),
                asked: HashMap::new(),
                early: Vec::new(),
                last: 0,
                nodes: HashMap::new(),
                names: HashMap::new(),
                files: HashMap::new(),
                last_file: 0,
                ended: Vec::new(),
            }),
            this: Weak::clone(this),
        });
        connection.update(|state| {
            let mut body = Vec::new();
            for value in [
                MAJOR,
                MINOR,
                0,
                ATOMIC_O_TRUNC + DO_READDIRPLUS + PASSTHROUGH,
            ] {
                body.extend_from_slice(&value.to_le_bytes());
            }
            state.send(opcode::INIT, 0, Caller::default(), &body, Asked::Init);
        });
        let device = Device(Arc::clone(&connection));
        (connection, device)
    }

    /// Runs `ready` once the service answers, on the thread that brings its
    /// first answer.
    pub fn on_ready(&self, ready: impl FnOnce() + Send + 'static) {
        lock(&self.state).on_ready = Some(Box::new(ready));
    }

    /// Whether the service answers: not before it has started, nor after it
    /// ended.
    pub fn is_ready(&self) -> bool {
        lock(&self.state).stage == Stage::Ready
    }

    /// Asks for `want` of `path`, for `caller`.
    pub fn ask(&self, caller: Caller, path: Names, want: Want) -> Arc<Question> {
        let question = Arc::new(Question::default());
        let walk = Walk {
            question: Arc::clone(&question),
            caller,
            want,
            path,
            done: 0,
            node: ROOT,
            directory: true,
            from: None,
            offset: 0,
            contents: None,
            names: HashSet::new(),
        };
        self.update(|state| {
            let refused = walk.refused();
            match (refused, state.stage) {
                (Some(errno), _) => state.end(walk, Err(errno)),
                (None, Stage::Starting) => state.early.push(walk),
                (None, _) => state.advance(walk),
            }
        });
        question
    }

    /// Ends it, as unmounting the file system does: whoever waits is told
    /// that it is gone.
    pub fn close(&self) {
        self.update(|state| {
            state.stage = Stage::Closed;
            state.on_ready = None;
            state.waiting.clear();
            state.names.clear();
            state.nodes.clear();
            state.files.clear();
            let asked = std::mem::take(&mut state.asked);
            let early = std::mem::take(&mut state.early);
            let walks = asked.into_values().filter_map(|asked| match asked {
                Asked::Lookup(walk) | Asked::Last(walk) => Some(walk),
                Asked::Init | Asked::Nothing => None,
            });
            for walk in walks.chain(early) {
                state.end(walk, Err(Errno::ENOTCONN));
            }
            state.readers.notify(events::watched(events::IN));
        });
    }

    /// Changes the state with `change`, then gives the answers that came of
    /// it.
    fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let mut state = lock(&self.state);
        let result = change(&mut state);
        let ended = std::mem::take(&mut state.ended);
        drop(state);
        for (walk, answer) in ended {
            walk.question.answer(answer);
        }
        result
    }

    /// Takes an answer, or something the service says of its own accord.
    fn hear(&self, data: &[u8]) -> Result<(), Errno> {
        if data.len() < OUT_HEADER || u32_at(data, 0) as usize != data.len() {
            return Err(Errno::EINVAL);
        }
        let error = u32_at(data, 4).cast_signed();
        let (number, body) = (u64_at(data, 8), &data[OUT_HEADER..]);
        let ready = self.update(|state| {
            if number == 0 {
                return state.notice(error, body).map(|()| None);
            }
            // An error comes alone.
            let failed = match error {
                0 => None,
                -4095..=-1 if body.is_empty() => {
                    Errno::from_syscall_return(i64::from(error).cast_unsigned())
                }
                _ => return Err(Errno::EINVAL),
            };
            let asked = state.asked.remove(&number).ok_or(Errno::ENOENT)?;
            match asked {
                Asked::Nothing => {}
                Asked::Init if failed.is_none() && body.len() >= 8 && u32_at(body, 0) == MAJOR => {
                    state.stage = Stage::Ready;
                    for walk in std::mem::take(&mut state.early) {
                        state.advance(walk);
                    }
                    return Ok(state.on_ready.take());
                }
                // It speaks some other version, so no file can be used.
                Asked::Init => return Err(Errno::EINVAL),
                Asked::Lookup(walk) => state.looked_up(walk, failed, body),
                Asked::Last(walk) => state.did_last(walk, failed, body, &self.this),
            }
            Ok(None)
        })?;
        if let Some(ready) = ready {
            ready();
        }
        Ok(())
    }
}

impl Opened {
    /// Asks for `size` bytes of it from `offset` (`struct fuse_read_in`).
    fn part(&self, offset: u64, size: u32) -> Vec<u8> {
        let mut body = Vec::with_capacity(40);
        for value in [self.handle, offset, size.into(), 0, self.flags.into()] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body
    }
}

impl Walk {
    /// Takes the part `body` of what is in a file, and gives all of it once
    /// there is no more: a part is short only at the end.
    fn read_part(&mut self, body: &[u8]) -> Result<Option<Answer>, Errno> {
        if body.len() > FILE_PART as usize {
            return Err(Errno::EIO);
        }
        let contents = match self.contents.take() {
            Some(contents) => contents,
            None => unlinked_temp_file()?.into(),
        };
        contents
            .write_all_at(body, self.offset)
            .map_err(|e| Errno::from_io(&e))?;
        self.offset += body.len() as u64;
        if body.len() < FILE_PART as usize {
            return Ok(Some(Answer::Contents(Arc::new(contents))));
        }
        self.contents = Some(contents);
        Ok(None)
    }

    /// Why it cannot be asked, if it cannot.
    fn refused(&self) -> Option<Errno> {
        let to: &[Vec<u8>] = match &self.want {
            Want::Rename { to, .. } => to,
            _ => &[],
        };
        let mut names = self.path.iter().chain(to);
        if names.any(|name| name.len() > NAME_MAX) {
            return Some(Errno::ENAMETOOLONG);
        }
        // The root is nobody's to change.
        let changes = self.leaves_last_name();
        let moves = matches!(self.want, Want::Rename { .. });
        (changes && (self.path.is_empty() || moves && to.is_empty())).then_some(Errno::EBUSY)
    }

    /// Whether the last name is for the last step to use, and not to be
    /// looked up.
    fn leaves_last_name(&self) -> bool {
        matches!(
            self.want,
            Want::MakeDir(_) | Want::Unlink | Want::RemoveDir | Want::Rename { .. }
        )
    }
}

impl State {
    /// Sends a question about `node`, whose answer is to `asked`.
    fn send(&mut self, opcode: u32, node: u64, caller: Caller, body: &[u8], asked: Asked) {
        if self.stage == Stage::Closed {
            return;
        }
        // Linux's are even: odd ones are its interruptions.
        self.last += 2;
        let length = u32::try_from(IN_HEADER + body.len()).expect("short");
        let mut request = Vec::with_capacity(IN_HEADER + body.len());
        request.extend_from_slice(&length.to_le_bytes());
        request.extend_from_slice(&opcode.to_le_bytes());
        request.extend_from_slice(&self.last.to_le_bytes());
        request.extend_from_slice(&node.to_le_bytes());
        for id in [caller.uid, caller.gid, caller.pid, 0] {
            request.extend_from_slice(&id.to_le_bytes());
        }
        request.extend_from_slice(body);
        // Nothing answers this one.
        if opcode != opcode::FORGET {
            self.asked.insert(self.last, asked);
        }
        self.waiting.push_back(request);
        self.readers.notify(events::IN);
    }

    fn hold(&mut self, node: u64) {
        if node != ROOT {
            self.nodes.entry(node).or_default().held += 1;
        }
    }

    /// Undoes one [`State::hold`]. What nothing holds, the service may
    /// forget.
    fn let_go(&mut self, node: u64) {
        let Some(known) = self.nodes.get_mut(&node) else {
            return;
        };
        known.held -= 1;
        if known.held == 0 {
            let lookups = known.lookups.to_le_bytes();
            self.nodes.remove(&node);
            let caller = Caller::default();
            self.send(opcode::FORGET, node, caller, &lookups, Asked::Nothing);
        }
    }

    fn forget_name(&mut self, parent: u64, name: &[u8]) {
        if let Some(known) = self.names.remove(&(parent, name.to_vec())) {
            self.let_go(known.node);
        }
    }

    /// Notes what an answer's `struct fuse_entry_out` says `name` in
    /// `parent` is, and holds it: what it is, and whether that is a
    /// directory.
    fn learn(&mut self, parent: u64, name: &[u8], entry: &[u8]) -> Result<(u64, bool), Errno> {
        if entry.len() < ENTRY {
            return Err(Errno::EIO);
        }
        let node = u64_at(entry, 0);
        if node == 0 {
            // How an answer says for how long there is none.
            return Err(Errno::ENOENT);
        }
        let directory = u32_at(entry, 100) & S_IFMT == S_IFDIR;
        self.hold(node);
        self.nodes.entry(node).or_default().lookups += 1;
        self.forget_name(parent, name);
        let valid = Duration::new(u64_at(entry, 16), u32_at(entry, 32).min(999_999_999));
        if !valid.is_zero() {
            if self.names.len() >= MAX_NAMES {
                for (_, known) in std::mem::take(&mut self.names) {
                    self.let_go(known.node);
                }
            }
            self.hold(node);
            let known = Name {
                node,
                directory,
                // Too far off to tell is never.
                until: Instant::now().checked_add(valid),
            };
            self.names.insert((parent, name.to_vec()), known);
        }
        Ok((node, directory))
    }

    /// Ends `walk` with `answer`.
    fn end(&mut self, walk: Walk, answer: Result<Answer, Errno>) {
        self.let_go(walk.node);
        if let Some((node, _)) = walk.from {
            self.let_go(node);
        }
        self.ended.push((walk, answer));
    }

    /// Takes `walk` on: past the names that are known, to the next question.
    fn advance(&mut self, mut walk: Walk) {
        if self.stage == Stage::Closed {
            return self.end(walk, Err(Errno::ENOTCONN));
        }
        loop {
            let left = walk.path.len() - walk.done;
            if left > 0 && !walk.directory {
                return self.end(walk, Err(Errno::ENOTDIR));
            }
            if left == 0 || left == 1 && walk.leaves_last_name() {
                return self.last_step(walk);
            }
            let key = (walk.node, walk.path[walk.done].clone());
            let known = self.names.get(&key);
            let fresh =
                known.filter(|name| name.until.is_none_or(|until| !left_until(until).is_zero()));
            let Some((node, directory)) = fresh.map(|name| (name.node, name.directory)) else {
                let name = terminated(&key.1);
                let (node, caller) = (walk.node, walk.caller);
                return self.send(opcode::LOOKUP, node, caller, &name, Asked::Lookup(walk));
            };
            self.step(&mut walk, node, directory);
        }
    }

    /// Takes `walk` one name on, to `node`.
    fn step(&mut self, walk: &mut Walk, node: u64, directory: bool) {
        self.hold(node);
        self.let_go(walk.node);
        (walk.node, walk.directory) = (node, directory);
        walk.done += 1;
    }

    /// Goes on after the answer to a lookup.
    fn looked_up(&mut self, mut walk: Walk, failed: Option<Errno>, body: &[u8]) {
        let name = walk.path[walk.done].clone();
        let found = match failed {
            Some(errno) => Err(errno),
            None => self.learn(walk.node, &name, body),
        };
        let last = walk.done + 1 == walk.path.len();
        match (found, &walk.want) {
            (Ok((node, directory)), _) => {
                self.step(&mut walk, node, directory);
                // Held twice: by the answer, and by the walk.
                self.let_go(node);
                self.advance(walk);
            }
            (Err(Errno::ENOENT), &Want::Open { flags, mode })
                if last && OpenFlags(flags).has(OpenFlags::CREAT) =>
            {
                self.forget_name(walk.node, &name);
                let mut body = Vec::new();
                // The mode is as the caller's umask leaves it.
                for value in [flags, mode, 0, 0] {
                    body.extend_from_slice(&value.to_le_bytes());
                }
                body.extend_from_slice(&terminated(&name));
                let (node, caller) = (walk.node, walk.caller);
                self.send(opcode::CREATE, node, caller, &body, Asked::Last(walk));
            }
            (Err(errno), _) => {
                self.forget_name(walk.node, &name);
                self.end(walk, Err(errno));
            }
        }
    }

    /// Asks for what `walk` wants, where it has come to.
    fn last_step(&mut self, mut walk: Walk) {
        let (node, caller) = (walk.node, walk.caller);
        let name = walk.path.last().map(|name| terminated(name));
        let name = name.unwrap_or_default();
        let (opcode, body) = match &walk.want {
            Want::Find => return self.end(walk, Ok(Answer::Done)),
            Want::Read(opened) => {
                let (node, body) = (opened.node, opened.part(walk.offset, FILE_PART));
                return self.send(opcode::READ, node, caller, &body, Asked::Last(walk));
            }
            Want::List(opened) => {
                let (node, body) = (opened.node, opened.part(walk.offset, DIRECTORY_PART));
                return self.send(opcode::READDIRPLUS, node, caller, &body, Asked::Last(walk));
            }
            Want::Access(uses) => (opcode::ACCESS, [uses.to_le_bytes(), [0; 4]].concat()),
            &Want::Open { flags, .. } => {
                if [OpenFlags::CREAT, OpenFlags::EXCL]
                    .iter()
                    .all(|&f| OpenFlags(flags).has(f))
                {
                    return self.end(walk, Err(Errno::EEXIST));
                }
                let flags = flags & !OpenFlags::CREAT & !OpenFlags::EXCL;
                let opcode = if walk.directory {
                    opcode::OPENDIR
                } else {
                    opcode::OPEN
                };
                (opcode, [flags.to_le_bytes(), [0; 4]].concat())
            }
            Want::MakeDir(mode) => (
                opcode::MKDIR,
                [&mode.to_le_bytes(), &[0; 4], &*name].concat(),
            ),
            Want::Unlink => (opcode::UNLINK, name),
            Want::RemoveDir => (opcode::RMDIR, name),
            Want::Rename { to, flags } => {
                if let Some((from, old)) = &walk.from {
                    let mut body = node.to_le_bytes().to_vec();
                    body.extend_from_slice(&u64::from(*flags).to_le_bytes());
                    body.extend_from_slice(&terminated(old));
                    body.extend_from_slice(&name);
                    let from = *from;
                    let asked = Asked::Last(walk);
                    return self.send(opcode::RENAME2, from, caller, &body, asked);
                }
                // Then the way to where it goes.
                let path = std::mem::replace(&mut walk.path, to.clone());
                let old = path.into_iter().next_back().expect("not the root");
                walk.from = Some((node, old));
                (walk.node, walk.directory, walk.done) = (ROOT, true, 0);
                return self.advance(walk);
            }
        };
        self.send(opcode, node, caller, &body, Asked::Last(walk));
    }

    /// Ends `walk` with the answer to its last step.
    fn did_last(
        &mut self,
        mut walk: Walk,
        failed: Option<Errno>,
        body: &[u8],
        this: &Weak<Connection>,
    ) {
        let part = match (failed, &walk.want) {
            (Some(errno), _) => Err(errno),
            (None, Want::Read(_)) => walk.read_part(body),
            (None, Want::List(opened)) => {
                let node = opened.node;
                self.list_part(node, &mut walk, body)
            }
            (None, _) => self.done(&walk, body, this).map(Some),
        };
        match part.transpose() {
            Some(answer) => self.end(walk, answer),
            None => self.last_step(walk),
        }
    }

    /// Takes the part `body` of what is in the directory `node`, which
    /// `walk` is to list, and gives the names once there are no more.
    fn list_part(
        &mut self,
        node: u64,
        walk: &mut Walk,
        body: &[u8],
    ) -> Result<Option<Answer>, Errno> {
        if body.is_empty() {
            let names = std::mem::take(&mut walk.names);
            return Ok(Some(Answer::Names(Arc::new(names))));
        }
        let mut left = body;
        while !left.is_empty() {
            let entry = left.get(ENTRY..ENTRY + DIRENT).ok_or(Errno::EIO)?;
            let (offset, length) = (u64_at(entry, 8), u32_at(entry, 16) as usize);
            let end = ENTRY + DIRENT + length;
            let name = left.get(ENTRY + DIRENT..end).ok_or(Errno::EIO)?;
            // The service does not count that it told of these.
            if ![&b"."[..], b".."].contains(&name) {
                // What the name is comes with it, unless that is not known.
                if let Ok((node, _)) = self.learn(node, name, left) {
                    self.let_go(node);
                }
                walk.names.insert(name.to_vec());
            }
            walk.offset = offset;
            left = left.get(end.next_multiple_of(8)..).unwrap_or_default();
        }
        Ok(None)
    }

    /// What `walk` has, now that its last step is done.
    fn done(&mut self, walk: &Walk, body: &[u8], this: &Weak<Connection>) -> Result<Answer, Errno> {
        let name = walk.path.last().map_or(&[][..], Vec::as_slice);
        match walk.want {
            Want::Find | Want::Access(_) | Want::Read(_) | Want::List(_) => {}
            Want::Open { flags, .. } => {
                // A new file: the answer says first what it is.
                let made = walk.done < walk.path.len();
                let (node, directory, open) = if made {
                    let (node, _) = self.learn(walk.node, name, body)?;
                    (node, false, &body[ENTRY..])
                } else {
                    self.hold(walk.node);
                    (walk.node, walk.directory, body)
                };
                if open.len() < OPEN {
                    self.let_go(node);
                    return Err(Errno::EIO);
                }
                return Ok(Answer::Open(Arc::new(Opened {
                    connection: Weak::clone(this),
                    node,
                    handle: u64_at(open, 0),
                    flags,
                    directory,
                    direct: self.files.remove(&u32_at(open, 12)),
                })));
            }
            Want::MakeDir(_) => {
                let (node, _) = self.learn(walk.node, name, body)?;
                self.let_go(node);
            }
            Want::Unlink | Want::RemoveDir => self.forget_name(walk.node, name),
            Want::Rename { .. } => {
                if let Some((from, old)) = &walk.from {
                    self.forget_name(*from, old);
                }
                self.forget_name(walk.node, name);
            }
        }
        Ok(Answer::Done)
    }

    /// Hears what the service says of its own accord: that something it told
    /// is no longer so.
    fn notice(&mut self, code: i32, body: &[u8]) -> Result<(), Errno> {
        match code {
            // Nothing in a file is remembered.
            notice::INVAL_INODE => Ok(()),
            notice::INVAL_ENTRY if body.len() >= 16 => {
                let length = u32_at(body, 8) as usize;
                let name = body[16..].get(..length).ok_or(Errno::EINVAL)?;
                self.forget_name(u64_at(body, 0), name);
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }
}

/// A file system that programs see, whether or not one keeps it now.
#[derive(Debug, Default)]
pub struct FileSystem(Mutex<Option<Arc<Connection>>>);

impl FileSystem {
    /// Starts it anew: its connection, and the open `/dev/fuse` for the
    /// program that is to keep it.
    pub fn mount(&self) -> (Arc<Connection>, Device) {
        self.unmount();
        let (connection, device) = Connection::new();
        *lock(&self.0) = Some(Arc::clone(&connection));
        (connection, device)
    }

    /// Ends it.
    pub fn unmount(&self) {
        let connection = lock(&self.0).take();
        if let Some(connection) = connection {
            connection.close();
        }
    }

    /// Its connection, if a program answers there.
    pub fn keeper(&self) -> Option<Arc<Connection>> {
        let connection = lock(&self.0).clone();
        connection.filter(|connection| connection.is_ready())
    }
}

/// A file that another program says who may use.
#[derive(Debug, Clone)]
pub struct Kept {
    /// Where to ask.
    pub keeper: Arc<Connection>,
    /// Its path there.
    pub names: Names,
}

impl PartialEq for Kept {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.keeper, &other.keeper) && self.names == other.names
    }
}

impl Eq for Kept {}

/// The open `/dev/fuse` of the program that keeps a file system.
#[derive(Debug)]
pub struct Device(Arc<Connection>);

impl Drop for Device {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Device {
    /// Reads the next question into `buf`: `EAGAIN` if there is none,
    /// `ENODEV` once the file system is unmounted.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() < MIN_READ {
            return Err(Errno::EINVAL);
        }
        let mut state = lock(&self.0.state);
        if state.stage == Stage::Closed {
            return Err(Errno::ENODEV);
        }
        let question = state.waiting.pop_front().ok_or(Errno::EAGAIN)?;
        buf[..question.len()].copy_from_slice(&question);
        Ok(question.len())
    }

    /// Takes the answer `data`, which must be whole.
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        self.0.hear(data)?;
        Ok(data.len())
    }

    /// [`PASSTHROUGH_OPEN`]: `file` is what an answer to come opens. The
    /// number that answer has for it.
    pub fn pass(&self, file: Arc<Description>) -> u32 {
        self.0.update(|state| {
            // None is 0.
            state.last_file = state.last_file.wrapping_add(1).max(1);
            state.files.insert(state.last_file, file);
            state.last_file
        })
    }

    /// Its readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        let state = lock(&self.0.state);
        if state.stage == Stage::Closed {
            return events::ERR;
        }
        if state.waiting.is_empty() {
            WRITABLE
        } else {
            WRITABLE + READABLE
        }
    }

    /// Wakes `waiter` when one of `wanted` happens, at once if one has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.watch(waiter, wanted);
        if self.poll() & events::watched(wanted) != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when one of `wanted` happens from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut state = lock(&self.0.state);
        state.readers.add(waiter, events::watched(wanted));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    pub(crate) const APP: Caller = Caller {
        uid: 10_057,
        gid: 10_057,
        pid: 321,
    };

    /// A question, as the service reads it.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Read {
        pub(crate) opcode: u32,
        number: u64,
        node: u64,
        caller: Caller,
        body: Vec<u8>,
    }

    pub(crate) fn read(device: &Device) -> Option<Read> {
        let mut buf = [0; MIN_READ];
        let length = match device.read(&mut buf) {
            Err(Errno::EAGAIN) => return None,
            read => read.unwrap(),
        };
        let data = &buf[..length];
        assert_eq!(u32_at(data, 0) as usize, length);
        Some(Read {
            opcode: u32_at(data, 4),
            number: u64_at(data, 8),
            node: u64_at(data, 16),
            caller: Caller {
                uid: u32_at(data, 24),
                gid: u32_at(data, 28),
                pid: u32_at(data, 32),
            },
            body: data[IN_HEADER..].to_vec(),
        })
    }

    fn message(number: u64, error: i32, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(OUT_HEADER + body.len()).unwrap();
        let mut data = length.to_le_bytes().to_vec();
        data.extend_from_slice(&error.to_le_bytes());
        data.extend_from_slice(&number.to_le_bytes());
        data.extend_from_slice(body);
        data
    }

    /// Reads the next question, which must be `opcode` about `node` with
    /// `body`, for the app, and answers it.
    pub(crate) fn serve(
        device: &Device,
        opcode: u32,
        node: u64,
        body: &[u8],
        answer: Result<&[u8], i32>,
    ) {
        let read = read(device).expect("a question");
        assert_eq!((read.opcode, read.node), (opcode, node));
        assert_eq!(read.body, body);
        assert_eq!(read.caller, APP);
        let answer = match answer {
            Ok(body) => message(read.number, 0, body),
            Err(error) => message(read.number, -error, &[]),
        };
        assert_eq!(device.write(&answer), Ok(answer.len()));
    }

    fn entry(node: u64, seconds: u64, mode: u32) -> Vec<u8> {
        let mut entry = vec![0; ENTRY];
        entry[..8].copy_from_slice(&node.to_le_bytes());
        entry[16..24].copy_from_slice(&seconds.to_le_bytes());
        entry[100..104].copy_from_slice(&mode.to_le_bytes());
        entry
    }

    /// A directory and a file, known for as long as they can be.
    pub(crate) fn folder(node: u64) -> Vec<u8> {
        entry(node, u64::MAX, S_IFDIR | 0o771)
    }

    pub(crate) fn file(node: u64) -> Vec<u8> {
        entry(node, u64::MAX, 0o100_660)
    }

    pub(crate) fn open_answer(handle: u64, number: u32) -> Vec<u8> {
        let mut answer = handle.to_le_bytes().to_vec();
        answer.extend_from_slice(&[0; 4]);
        answer.extend_from_slice(&number.to_le_bytes());
        answer
    }

    pub(crate) fn names(path: &str) -> Names {
        let names = path.split('/').filter(|name| !name.is_empty());
        names.map(|name| name.as_bytes().to_vec()).collect()
    }

    pub(crate) fn start(device: &Device) {
        let init = read(device).unwrap();
        assert_eq!((init.opcode, init.node), (opcode::INIT, 0));
        // Its version, no reading ahead, and what it does.
        let says = [7u32, 31, 0, 1 << 31 | 1 << 13 | 1 << 3].map(u32::to_le_bytes);
        assert_eq!(init.body, says.concat());
        let mut body = [0; 64];
        body[..4].copy_from_slice(&MAJOR.to_le_bytes());
        device.write(&message(init.number, 0, &body)).unwrap();
    }

    /// A connection whose service has started.
    fn started() -> (Arc<Connection>, Device) {
        let (connection, device) = Connection::new();
        start(&device);
        (connection, device)
    }

    fn failed(question: &Question) -> Errno {
        question.take().expect("answered").unwrap_err()
    }

    fn done(question: &Question) {
        let answer = question.take().expect("answered");
        assert!(matches!(answer, Ok(Answer::Done)), "{answer:?}");
    }

    fn opened(question: &Question) -> Arc<Opened> {
        match question.take().expect("answered") {
            Ok(Answer::Open(opened)) => opened,
            other => panic!("{other:?}"),
        }
    }

    const RDONLY: Want = Want::Open { flags: 0, mode: 0 };

    #[test]
    fn a_path_is_looked_up_name_by_name_and_opened() {
        let (connection, device) = started();
        let question = connection.ask(APP, names("0/a.jpg"), RDONLY);
        serve(&device, opcode::LOOKUP, ROOT, b"0\0", Ok(&folder(5)));
        serve(&device, opcode::LOOKUP, 5, b"a.jpg\0", Ok(&file(6)));
        assert!(question.take().is_none(), "not open yet");
        let photo = Arc::new(Description::special(
            crate::fs::Object::Fuse(Connection::new().1),
            0,
        ));
        let number = device.pass(Arc::clone(&photo));
        let answer = open_answer(77, number);
        serve(&device, opcode::OPEN, 6, &[0; 8], Ok(&answer));
        let open = opened(&question);
        assert!(Arc::ptr_eq(open.direct().unwrap(), &photo));
        assert_eq!(read(&device), None);
        // The service hears when it is closed.
        drop(open);
        let release = read(&device).unwrap();
        assert_eq!((release.opcode, release.node), (opcode::RELEASE, 6));
        assert_eq!(release.body[..8], 77u64.to_le_bytes());
        assert_eq!(release.body.len(), 24);
        device.write(&message(release.number, 0, &[])).unwrap();
        // The names are known now. This time only the service may read it.
        let question = connection.ask(APP, names("0/a.jpg"), RDONLY);
        serve(
            &device,
            opcode::OPEN,
            6,
            &[0; 8],
            Ok(&open_answer(78, number)),
        );
        assert!(opened(&question).direct().is_none(), "used once");
    }

    #[test]
    fn a_directory_is_opened_as_one() {
        let (connection, device) = started();
        let question = connection.ask(APP, names("0"), RDONLY);
        serve(&device, opcode::LOOKUP, ROOT, b"0\0", Ok(&folder(5)));
        serve(&device, opcode::OPENDIR, 5, &[0; 8], Ok(&open_answer(1, 0)));
        let first = opened(&question);
        let question = connection.ask(APP, names("0"), RDONLY);
        serve(&device, opcode::OPENDIR, 5, &[0; 8], Ok(&open_answer(1, 0)));
        // Each opening is its own.
        assert!(Opened::eq(&first, &first) && first != opened(&question));
        assert_eq!(read(&device).unwrap().opcode, opcode::RELEASEDIR);
        drop(first);
        assert_eq!(read(&device).unwrap().opcode, opcode::RELEASEDIR);
        let _root = connection.ask(APP, names(""), RDONLY);
        let root = read(&device).unwrap();
        assert_eq!((root.opcode, root.node), (opcode::OPENDIR, ROOT));
    }

    /// A `struct fuse_read_in` for file 77.
    pub(crate) fn part(offset: u64, size: u64) -> Vec<u8> {
        [77, offset, size, 0, 0].map(u64::to_le_bytes).concat()
    }

    /// A `struct fuse_direntplus`: `entry` with its place and its name.
    pub(crate) fn listed(entry: &[u8], offset: u64, name: &str) -> Vec<u8> {
        let mut listed = entry.to_vec();
        listed.extend_from_slice(&[0; 8]);
        listed.extend_from_slice(&offset.to_le_bytes());
        listed.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        listed.extend_from_slice(&[0; 4]);
        listed.extend_from_slice(name.as_bytes());
        listed.resize(listed.len().next_multiple_of(8), 0);
        listed
    }

    /// `path`, open in the service as 77.
    fn open_as_77(
        connection: &Connection,
        device: &Device,
        path: &str,
        (opcode, answer): (u32, &[u8]),
    ) -> Arc<Opened> {
        let question = connection.ask(APP, names(path), RDONLY);
        let name = [path.as_bytes(), b"\0"].concat();
        serve(device, opcode::LOOKUP, ROOT, &name, Ok(answer));
        serve(device, opcode, 5, &[0; 8], Ok(&open_answer(77, 0)));
        opened(&question)
    }

    #[test]
    fn a_file_is_read_out_to_its_end() {
        let (connection, device) = started();
        let open = open_as_77(&connection, &device, "a.jpg", (opcode::OPEN, &file(5)));
        assert!(!open.is_directory());
        let want = Want::Read(Arc::clone(&open));
        let question = connection.ask(APP, names(""), want.clone());
        let first = vec![7; 131_072];
        serve(&device, opcode::READ, 5, &part(0, 131_072), Ok(&first));
        assert!(question.take().is_none(), "there may be more");
        serve(
            &device,
            opcode::READ,
            5,
            &part(131_072, 131_072),
            Ok(b"end"),
        );
        let Some(Ok(Answer::Contents(contents))) = question.take() else {
            panic!("read out");
        };
        let mut all = vec![0; 131_076];
        assert_eq!(contents.read_at(&mut all, 0).unwrap(), 131_075);
        assert_eq!(all[..131_072], first);
        assert_eq!(all[131_072..], *b"end\0");
        // More than was asked for, and an error.
        let question = connection.ask(APP, names(""), want.clone());
        serve(
            &device,
            opcode::READ,
            5,
            &part(0, 131_072),
            Ok(&[0; 131_073]),
        );
        assert_eq!(failed(&question), Errno::EIO);
        let question = connection.ask(APP, names(""), want.clone());
        // Closed only once nobody asks for it either.
        drop((open, want));
        serve(&device, opcode::READ, 5, &part(0, 131_072), Err(5));
        assert_eq!(failed(&question), Errno::EIO);
        assert_eq!(read(&device).unwrap().opcode, opcode::RELEASE);
        assert!(read(&device).is_none());
    }

    #[test]
    fn a_directory_is_listed_with_what_the_names_are() {
        let (connection, device) = started();
        let open = open_as_77(&connection, &device, "0", (opcode::OPENDIR, &folder(5)));
        assert!(open.is_directory());
        assert!(Arc::ptr_eq(&open.kept().unwrap().keeper, &connection));
        let list = || connection.ask(APP, names(""), Want::List(Arc::clone(&open)));
        let serve_part = |offset: u64, answer: &[u8]| {
            serve(
                &device,
                opcode::READDIRPLUS,
                5,
                &part(offset, 32_768),
                Ok(answer),
            );
        };
        let question = list();
        let first = [
            listed(&folder(5), 1, "."),
            listed(&folder(1), 2, ".."),
            listed(&file(6), 3, "a.jpg"),
        ];
        serve_part(0, &first.concat());
        assert!(question.take().is_none(), "there may be more");
        serve_part(3, &listed(&entry(0, 0, 0), 9, "unknown"));
        serve_part(9, b"");
        let Some(Ok(Answer::Names(found))) = question.take() else {
            panic!("listed");
        };
        assert_eq!(
            *found,
            HashSet::from(["a.jpg", "unknown"].map(|n| n.as_bytes().to_vec()))
        );
        // What was listed need not be looked up, but the other does.
        done(&connection.ask(APP, names("0/a.jpg"), Want::Find));
        let _question = connection.ask(APP, names("0/unknown"), Want::Find);
        serve(&device, opcode::LOOKUP, 5, b"unknown\0", Err(2));
        // Entries cut short.
        let whole = listed(&file(6), 3, "a.jpg");
        for length in [1, 151, 156] {
            let question = list();
            serve_part(0, &whole[..length]);
            assert_eq!(failed(&question), Errno::EIO, "{length}");
        }
        let question = list();
        serve_part(0, &whole[..157]);
        assert!(question.take().is_none(), "only its padding is missing");
        // Nobody keeps it any more.
        drop(device);
        assert_eq!(failed(&question), Errno::ENOTCONN);
        drop(connection);
        assert!(open.kept().is_none());
    }

    #[test]
    fn what_is_missing_is_made_if_asked() {
        let (connection, device) = started();
        let make = Want::Open {
            flags: OpenFlags::CREAT | OpenFlags::WRONLY,
            mode: 0o600,
        };
        let question = connection.ask(APP, names("new"), make.clone());
        serve(&device, opcode::LOOKUP, ROOT, b"new\0", Err(2));
        let mut body = (OpenFlags::CREAT | OpenFlags::WRONLY)
            .to_le_bytes()
            .to_vec();
        body.extend_from_slice(&0o600u32.to_le_bytes());
        body.extend_from_slice(b"\0\0\0\0\0\0\0\0new\0");
        let answer = [file(9), open_answer(3, 0)].concat();
        serve(&device, opcode::CREATE, ROOT, &body, Ok(&answer));
        let open = opened(&question);
        // It is there now, so it is opened as any other, but not anew.
        let again = connection.ask(APP, names("new"), make);
        let body = [&OpenFlags::WRONLY.to_le_bytes()[..], &[0; 4]].concat();
        serve(&device, opcode::OPEN, 9, &body, Err(13));
        assert_eq!(failed(&again), Errno::EACCES);
        let flags = OpenFlags::CREAT | OpenFlags::EXCL;
        let anew = connection.ask(APP, names("new"), Want::Open { flags, mode: 0 });
        assert_eq!(failed(&anew), Errno::EEXIST);
        drop(open);
        // Only the last name is made, and only if asked.
        for (path, want) in [
            ("no/new", Want::Open { flags, mode: 0 }),
            ("no", RDONLY),
            ("no", Want::Find),
        ] {
            while read(&device).is_some() {}
            let question = connection.ask(APP, names(path), want);
            serve(&device, opcode::LOOKUP, ROOT, b"no\0", Err(2));
            assert_eq!(failed(&question), Errno::ENOENT);
            assert_eq!(read(&device), None);
        }
    }

    #[test]
    fn who_may_use_a_file_is_asked_each_time() {
        let (connection, device) = started();
        for (answer, first) in [(Ok(&[][..]), true), (Err(13), false)] {
            let question = connection.ask(APP, names("a"), Want::Access(6));
            if first {
                serve(&device, opcode::LOOKUP, ROOT, b"a\0", Ok(&file(2)));
            }
            let body = [6, 0, 0, 0, 0, 0, 0, 0];
            serve(&device, opcode::ACCESS, 2, &body, answer);
            if first {
                done(&question);
            } else {
                assert_eq!(failed(&question), Errno::EACCES);
            }
        }
        let _root = connection.ask(APP, names(""), Want::Access(1));
        assert_eq!(read(&device).unwrap().opcode, opcode::ACCESS);
    }

    #[test]
    fn a_file_system_is_kept_by_one_program_at_a_time() {
        let system = FileSystem::default();
        assert!(system.keeper().is_none());
        let (first, device) = system.mount();
        assert!(system.keeper().is_none(), "not started");
        start(&device);
        assert!(Arc::ptr_eq(&system.keeper().unwrap(), &first));
        let (_second, next) = system.mount();
        assert_eq!(device.poll(), events::ERR, "closed");
        assert!(system.keeper().is_none());
        start(&next);
        assert!(system.keeper().is_some());
        system.unmount();
        assert!(system.keeper().is_none());
        assert_eq!(next.poll(), events::ERR);
        system.unmount();
    }

    #[test]
    fn names_change_as_asked() {
        let (connection, device) = started();
        let made = connection.ask(APP, names("d"), Want::MakeDir(0o700));
        let body = [&0o700u32.to_le_bytes()[..], b"\0\0\0\0d\0"].concat();
        serve(&device, opcode::MKDIR, ROOT, &body, Ok(&folder(4)));
        done(&made);
        done(&connection.ask(APP, names("d"), Want::Find));
        // A move: the way to where it is from, then to where it goes.
        let to = names("d/b");
        let moved = connection.ask(APP, names("a"), Want::Rename { to, flags: 1 });
        let mut body = 4u64.to_le_bytes().to_vec();
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(b"a\0b\0");
        serve(&device, opcode::RENAME2, ROOT, &body, Ok(&[]));
        done(&moved);
        // What is removed is looked up again.
        let found = connection.ask(APP, names("d/b"), Want::Find);
        serve(&device, opcode::LOOKUP, 4, b"b\0", Ok(&file(8)));
        done(&found);
        let removed = connection.ask(APP, names("d/b"), Want::Unlink);
        serve(&device, opcode::UNLINK, 4, b"b\0", Ok(&[]));
        done(&removed);
        assert_eq!(read(&device).unwrap().opcode, opcode::FORGET);
        let gone = connection.ask(APP, names("d/b"), Want::Find);
        serve(&device, opcode::LOOKUP, 4, b"b\0", Err(2));
        assert_eq!(failed(&gone), Errno::ENOENT);
        let removed = connection.ask(APP, names("d"), Want::RemoveDir);
        serve(&device, opcode::RMDIR, ROOT, b"d\0", Err(39));
        assert_eq!(failed(&removed), Errno::ENOTEMPTY);
        done(&connection.ask(APP, names("d"), Want::Find));
    }

    #[test]
    fn a_move_forgets_both_names() {
        let (connection, device) = started();
        for (name, node) in [("a", 2), ("b", 3)] {
            let _found = connection.ask(APP, names(name), Want::Find);
            let sent = terminated(name.as_bytes());
            serve(&device, opcode::LOOKUP, ROOT, &sent, Ok(&file(node)));
        }
        let to = names("b");
        let _moved = connection.ask(APP, names("a"), Want::Rename { to, flags: 0 });
        let body = [&ROOT.to_le_bytes()[..], &[0; 8], b"a\0b\0"].concat();
        serve(&device, opcode::RENAME2, ROOT, &body, Ok(&[]));
        for node in [2, 3] {
            let forget = read(&device).unwrap();
            assert_eq!((forget.opcode, forget.node), (opcode::FORGET, node));
            assert_eq!(forget.body, 1u64.to_le_bytes());
        }
        for name in ["a", "b"] {
            let _asked = connection.ask(APP, names(name), Want::Find);
            assert_eq!(read(&device).unwrap().opcode, opcode::LOOKUP);
        }
    }

    #[test]
    fn some_questions_need_no_asking() {
        let (connection, device) = started();
        let long = vec![vec![b'a'; NAME_MAX + 1]];
        let to_long = Want::Rename {
            to: long.clone(),
            flags: 0,
        };
        for (path, want, errno) in [
            (long, Want::Find, Errno::ENAMETOOLONG),
            (names("a"), to_long, Errno::ENAMETOOLONG),
            (names(""), Want::Unlink, Errno::EBUSY),
            (
                names("a"),
                Want::Rename {
                    to: vec![],
                    flags: 0,
                },
                Errno::EBUSY,
            ),
        ] {
            assert_eq!(failed(&connection.ask(APP, path, want)), errno);
        }
        done(&connection.ask(APP, names(""), Want::Find));
        assert_eq!(read(&device), None);
        // The longest name that can be.
        let _asked = connection.ask(APP, vec![vec![b'a'; NAME_MAX]], Want::Find);
        assert!(read(&device).is_some());
        // Nothing is in a file.
        let under = connection.ask(APP, names("f/x"), Want::Unlink);
        serve(&device, opcode::LOOKUP, ROOT, b"f\0", Ok(&file(2)));
        assert_eq!(failed(&under), Errno::ENOTDIR);
    }

    #[test]
    fn names_are_known_for_as_long_as_the_service_says() {
        let (connection, device) = started();
        let find = || connection.ask(APP, names("a"), Want::Find);
        let asked = |seconds| {
            serve(
                &device,
                opcode::LOOKUP,
                ROOT,
                b"a\0",
                Ok(&entry(2, seconds, 0)),
            );
        };
        let _found = find();
        asked(0);
        assert_eq!(read(&device).unwrap().opcode, opcode::FORGET);
        let _found = find();
        asked(1000);
        done(&find());
        // Until its time comes.
        lock(&connection.state)
            .names
            .values_mut()
            .next()
            .unwrap()
            .until = Some(Instant::now());
        let _found = find();
        asked(1000);
        // Told of twice, it is to be forgotten twice.
        let mut gone = ROOT.to_le_bytes().to_vec();
        gone.extend_from_slice(&1u32.to_le_bytes());
        gone.extend_from_slice(b"\0\0\0\0a\0");
        device
            .write(&message(0, notice::INVAL_ENTRY, &gone))
            .unwrap();
        let forget = read(&device).unwrap();
        assert_eq!((forget.opcode, forget.node), (opcode::FORGET, 2));
        assert_eq!(forget.body, 2u64.to_le_bytes());
        let _found = find();
        asked(1000);
        // Nothing answers one, and there may be only so many names.
        assert!(lock(&connection.state).asked.is_empty());
        for n in 0..MAX_NAMES as u64 {
            let name = n.to_string();
            let _found = connection.ask(APP, names(&name), Want::Find);
            let sent = terminated(name.as_bytes());
            let answer = file(100 + n);
            let question = loop {
                let question = read(&device).unwrap();
                if question.opcode != opcode::FORGET {
                    break question;
                }
            };
            assert_eq!(question.body, sent);
            device.write(&message(question.number, 0, &answer)).unwrap();
        }
        assert_eq!(lock(&connection.state).names.len(), 1);
        assert_eq!(lock(&connection.state).nodes.len(), 1);
    }

    #[test]
    fn only_whole_answers_to_questions_are_taken() {
        let (connection, device) = started();
        let question = connection.ask(APP, names("a"), Want::Find);
        let number = read(&device).unwrap().number;
        let good = message(number, 0, &file(2));
        for (bad, errno) in [
            (vec![], Errno::EINVAL),
            (good[..good.len() - 1].to_vec(), Errno::EINVAL),
            (message(number, 5, &[]), Errno::EINVAL),
            (message(number, -5000, &[]), Errno::EINVAL),
            (message(number, -2, &[0]), Errno::EINVAL),
            (message(number + 2, 0, &[]), Errno::ENOENT),
            (message(0, 99, &[]), Errno::EINVAL),
            (message(0, notice::INVAL_ENTRY, &[0; 15]), Errno::EINVAL),
            (message(0, notice::INVAL_ENTRY, &[1; 16]), Errno::EINVAL),
        ] {
            assert_eq!(device.write(&bad), Err(errno), "{bad:?}");
        }
        device
            .write(&message(0, notice::INVAL_INODE, &[0; 24]))
            .unwrap();
        device
            .write(&message(0, notice::INVAL_ENTRY, &[0; 16]))
            .unwrap();
        assert!(question.take().is_none());
        device.write(&good).unwrap();
        done(&question);
        // An answer that is too short to say what it should.
        for (want, answers) in [
            (Want::Find, vec![vec![0; ENTRY - 1]]),
            (RDONLY, vec![file(3), vec![0; OPEN - 1]]),
        ] {
            let question = connection.ask(APP, names("b"), want);
            for answer in answers {
                let number = read(&device).unwrap().number;
                device.write(&message(number, 0, &answer)).unwrap();
            }
            assert_eq!(failed(&question), Errno::EIO);
        }
        // How it says that there is none, for a while.
        let none = connection.ask(APP, names("c"), Want::Find);
        serve(&device, opcode::LOOKUP, ROOT, b"c\0", Ok(&entry(0, 9, 0)));
        assert_eq!(failed(&none), Errno::ENOENT);
        let mut small = [0; MIN_READ - 1];
        assert_eq!(device.read(&mut small), Err(Errno::EINVAL));
    }

    #[test]
    fn questions_wait_for_the_service_to_start() {
        let (connection, device) = Connection::new();
        let ready = Arc::new(Mutex::new(0));
        let count = Arc::clone(&ready);
        connection.on_ready(move || *lock(&count) += 1);
        let question = connection.ask(APP, names("a"), Want::Find);
        assert!(!connection.is_ready());
        assert_eq!(*lock(&ready), 0);
        start(&device);
        assert!(connection.is_ready());
        assert_eq!(*lock(&ready), 1);
        serve(&device, opcode::LOOKUP, ROOT, b"a\0", Ok(&file(2)));
        done(&question);
        // One that speaks another version never does.
        for (body, error) in [
            (vec![8, 0, 0, 0, 0, 0, 0, 0], 0),
            (vec![], -5),
            (vec![7], 0),
        ] {
            let (connection, device) = Connection::new();
            let number = read(&device).unwrap().number;
            let answer = message(number, error, &body);
            assert_eq!(device.write(&answer), Err(Errno::EINVAL));
            assert!(!connection.is_ready());
        }
    }

    #[test]
    fn nobody_waits_for_a_service_that_is_gone() {
        let (connection, device) = started();
        let find = |name: &str| connection.ask(APP, names(name), Want::Find);
        let open = connection.ask(APP, names("o"), RDONLY);
        serve(&device, opcode::LOOKUP, ROOT, b"o\0", Ok(&file(2)));
        serve(&device, opcode::OPEN, 2, &[0; 8], Ok(&open_answer(1, 0)));
        let open = opened(&open);
        let question = find("a");
        let waiter = Arc::new(Waiter::new());
        question.wait(&waiter);
        assert_eq!(waiter.ended(), None);
        drop(device);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        assert_eq!(failed(&question), Errno::ENOTCONN);
        assert_eq!(failed(&find("a")), Errno::ENOTCONN);
        assert!(!connection.is_ready());
        drop(open);
        assert!(lock(&connection.state).waiting.is_empty());

        let (connection, device) = Connection::new();
        let early = connection.ask(APP, names("a"), Want::Find);
        connection.close();
        assert_eq!(failed(&early), Errno::ENOTCONN);
        assert_eq!(device.read(&mut [0; MIN_READ]), Err(Errno::ENODEV));
        assert_eq!(device.poll(), events::ERR);
        assert!(format!("{connection:?}").contains("Closed"));
    }

    #[test]
    fn questions_and_answers_wake_who_waits_for_them() {
        let (connection, device) = started();
        let write = events::OUT | events::WRNORM;
        assert_eq!(device.poll(), write);
        let waiter = || Arc::new(Waiter::new());
        let (reader, writer, watcher) = (waiter(), waiter(), waiter());
        device.wait(&reader, events::IN);
        device.wait(&writer, events::OUT);
        assert_eq!(reader.ended(), None);
        assert_eq!(writer.ended(), Some(WaitEnd::Woken));
        let question = connection.ask(APP, names("a"), Want::Find);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));
        assert_eq!(device.poll(), write | events::IN | events::RDNORM);
        device.watch(&watcher, events::IN);
        assert_eq!(watcher.ended(), None, "only what is new");
        let closed = waiter();
        serve(&device, opcode::LOOKUP, ROOT, b"a\0", Ok(&file(2)));
        let late = waiter();
        question.wait(&late);
        assert_eq!(late.ended(), Some(WaitEnd::Woken), "answered already");
        device.wait(&closed, 0);
        connection.close();
        assert_eq!(closed.ended(), Some(WaitEnd::Woken));
    }
}
