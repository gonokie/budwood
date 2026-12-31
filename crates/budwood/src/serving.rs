//! Android for several Mac apps at once.
//!
//! An app shown alone (`--app`) runs no Android of its own. It joins the
//! budwood that runs the one of its root, or starts that first. That one has
//! no window: each app says what is done to its own (`link.rs`), and is
//! lent the pictures to show there. It ends once no app has used it for a
//! while.
//!
//! It listens on a socket in the user's own temporary directory, whose name is
//! the root's.

use std::ffi::CStr;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::apps::{Launcher, Manage};
use crate::bundle::Setup;
use crate::camera;
use crate::clipboard::Copied;
use crate::compositor::{Display, HEADLESS};
use crate::gamepad::Pad;
use crate::gnss::{self, Position};
use crate::input::{self, Button, Input, Inputs};
use crate::layout::Layout;
use crate::link::{Link, Message, PROTOCOL, talk};
use crate::mac::Looks;
use crate::microphone;
use crate::mouse::Mouse;
use crate::notices;
use crate::permissions::Permission;
use crate::port::Right;
use crate::scene::{Frame, Screen};
use crate::text::{Edit, Text};
use crate::turn::Turn;
use crate::web;
use crate::window::film::Sheet;
use crate::window::{self, Lender};

/// How long Android runs on with no app: another opens at once meanwhile.
const IDLE: Duration = Duration::from_secs(30);
/// How long one that ends has, and one that starts waits for it.
const ENDS: Duration = Duration::from_secs(2);
/// How long those who join are told why Android ended.
const TELLS: Duration = Duration::from_secs(1);
/// How often Android's tasks are looked at after they change, and how long
/// apart. One that ends is still among them for a while, and Android does not
/// say when it is not.
const LOOKS: u32 = 10;
const APART: Duration = Duration::from_millis(200);
/// The longest side a display may have, and its fastest rate.
const LONGEST: i32 = 1 << 14;
const FASTEST: u16 = 240;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Has no other budwood show the Android at `root` until what this gives is
/// closed.
pub fn claim(root: &Path) -> Result<Option<File>, String> {
    // The root itself is locked by all who use it. One that is no Android
    // root is refused later.
    let Ok(file) = File::open(root.join("init.environ.rc")) else {
        return Ok(None);
    };
    // SAFETY: flock has no memory-safety preconditions.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    // A file system may have no locks.
    if !locked && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
        return Err(format!(
            "another app is open that uses the Android at {}. Quit it first",
            root.display()
        ));
    }
    Ok(Some(file))
}

/// Does [`claim`], waiting a while for one that ends. If it `asks`, an Android
/// there that no app uses does.
pub fn claim_soon(root: &Path, asks: bool) -> Result<Option<File>, String> {
    let claimed = claim(root);
    if claimed.is_ok() {
        return claimed;
    }
    if asks
        && let Some(stream) = socket(root).and_then(|path| UnixStream::connect(path).ok())
        && let Ok((link, mut heard)) = talk(stream)
    {
        link.say(Message::Leave {});
        // Until it has gone, or says that it stays.
        heard.next();
    }
    let start = Instant::now();
    loop {
        let claimed = claim(root);
        if claimed.is_ok() || start.elapsed() > ENDS {
            return claimed;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Where the budwood that runs the Android at `root` listens.
pub(crate) fn socket(root: &Path) -> Option<PathBuf> {
    let mut path = [0_u8; 1024];
    // SAFETY: `path` has room for as many bytes as are said.
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            path.as_mut_ptr().cast(),
            path.len(),
        )
    };
    if len == 0 || len > path.len() {
        return None;
    }
    let directory = CStr::from_bytes_until_nul(&path).ok()?;
    let directory = Path::new(std::ffi::OsStr::from_bytes(directory.to_bytes()));
    Some(directory.join(format!("budwood-{}.sock", name(root)?)))
}

/// A name for `root`, the same whichever path leads there.
pub(crate) fn name(root: &Path) -> Option<String> {
    let root = root.metadata().ok()?;
    Some(format!("{:x}-{:x}", root.dev(), root.ino()))
}

/// The network options, as those who join compare them.
pub(crate) fn network(setup: &Setup) -> String {
    let options = setup.network.iter().map(|option| option.to_string_lossy());
    options.collect::<Vec<_>>().join(" ")
}

/// An app that joined.
#[derive(Debug)]
struct Client {
    link: Link,
    /// Its display's ID, and what shows that, once it has a window.
    shown: OnceLock<(i64, Arc<Lender>)>,
    /// Whether it knows that something covers its app.
    covered: AtomicBool,
    /// Whether a finger is on its window.
    touched: AtomicBool,
    /// The package of its app, once that has started.
    package: OnceLock<String>,
    signs: Signs,
    /// Its process.
    pid: u32,
}

/// How the user of an app that joined signs in on the Mac.
#[derive(Debug, Clone)]
struct Signs {
    link: Link,
    /// The page where they do now, and the scheme of the link it leads back to.
    at: Arc<Mutex<Option<(String, String)>>>,
}

/// The one of the app that was pressed last.
static PRESSED: Mutex<Option<Signs>> = Mutex::new(None);

#[derive(Debug, Default)]
struct State {
    clients: Vec<Arc<Client>>,
    /// Whether Android has started, and its display is on.
    up: bool,
    lit: bool,
    /// Whether a text field has the keyboard.
    writes: bool,
    /// The app that was used last.
    used: Option<Arc<Client>>,
    /// Whether Android wants to know where the Mac is, and the app that asks
    /// macOS.
    wants_place: bool,
    finds: Option<Arc<Client>>,
    /// Whether Android wants pictures of the Mac's camera, and who films.
    wants_film: bool,
    films: Option<Films>,
    /// Whether Android wants to hear what the Mac does, and who listens.
    wants_sound: bool,
    listens: Option<Arc<Client>>,
    /// Whether it ends, and why if it could not go on.
    leaves: bool,
    failed: Option<String>,
}

/// Android, as the apps that joined know it.
#[derive(Debug)]
struct Serving {
    network: String,
    state: Mutex<State>,
    changed: Condvar,
    /// What has apps on displays, once Android runs.
    apps: OnceLock<Box<dyn Manage>>,
    /// Held while an app is given a display.
    opening: Mutex<()>,
    /// How often the displays' tasks are still to be looked at.
    looks: AtomicU32,
}

/// The one of this process, if it runs Android for others.
static SERVING: OnceLock<Arc<Serving>> = OnceLock::new();

/// Runs Android for apps to join, from here on: with `setup`, on a Mac whose
/// screen shows `hertz` frames a second. Gives what the first display, which
/// nobody sees, is shown on and touched with. `claimed` is held until the end.
pub fn start(
    setup: &Setup,
    hertz: u16,
    claimed: Option<File>,
) -> Result<(Arc<dyn Screen>, Arc<Inputs>), String> {
    // The Terminal it was started from may close. A session of its own would
    // do too, but Zygote may not lead one.
    // SAFETY: the signal is only ignored.
    unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    begin_log(std::io::stdout().as_fd());
    let path = socket(&setup.root).ok_or("macOS has no temporary directory for its user")?;
    // One that ended by force left its own. No other is there: this has the
    // claim.
    let _ = std::fs::remove_file(&path);
    let failed = |e| format!("cannot listen at {}: {e}", path.display());
    let listener = UnixListener::bind(&path).map_err(failed)?;
    let serving = Arc::new(Serving::new(network(setup)));
    let _ = SERVING.set(Arc::clone(&serving));
    let side = |side: i32| u16::try_from(side).expect("a small display");
    let inputs = Arc::new(Inputs::new(side(HEADLESS.width), side(HEADLESS.height)));
    input::prepare(&inputs);
    // So that Android need not find its keyboard twice.
    if let Some(layout) = Layout::now() {
        inputs.types(layout);
    }
    let hears = Arc::clone(&serving);
    let rests = move || {
        serving.rest();
        // None who joins from here on finds it; the claim goes with this.
        let _ = std::fs::remove_file(&path);
        drop(claimed);
        std::process::exit(0);
    };
    let spawn = |name: &str, work: Box<dyn FnOnce() + Send>| {
        let thread = std::thread::Builder::new().name(name.to_owned());
        thread
            .spawn(work)
            .map_err(|e| format!("cannot start a thread: {e}"))
    };
    spawn("budwood-rests", Box::new(rests))?;
    spawn("budwood-joins", Box::new(move || hears.listen(&listener)))?;
    crate::priority::user_waits();
    let screen = Unseen {
        hertz: hertz.clamp(1, FASTEST),
    };
    Ok((Arc::new(screen), inputs))
}

/// Empties the file that `output` goes to, if it is one, of what the last one
/// that ran this Android wrote. Nobody else writes there for long: this has the
/// claim.
fn begin_log(output: BorrowedFd<'_>) {
    if let Ok(output) = output.try_clone_to_owned() {
        // A Terminal or a pipe has nothing to empty.
        let _ = File::from(output).set_len(0);
    }
}

/// Whether this process runs Android for others.
pub fn is_on() -> bool {
    SERVING.get().is_some()
}

/// Has the apps be on `apps`'s displays.
pub fn serve(apps: impl Manage + 'static) {
    if let Some(serving) = SERVING.get() {
        // There is one compositor, which says so once.
        let _ = serving.apps.set(Box::new(apps));
    }
}

/// Android's tasks are not as they were. This does not wait.
pub(crate) fn tasks_changed() {
    if let Some(serving) = SERVING.get()
        && serving.looks.swap(LOOKS, Ordering::Relaxed) == 0
    {
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(APART);
                serving.look_for_covers();
                // This was the last, unless they changed again.
                if serving.looks.fetch_sub(1, Ordering::Relaxed) == 1 {
                    break;
                }
            }
        });
    }
}

/// Android has started.
pub fn android_is_up() {
    if let Some(serving) = SERVING.get() {
        serving.tell(|state| state.up = true, &Message::Up {});
    }
}

/// Tells the apps `why` Android cannot go on. The first reason counts.
pub fn fail(why: &str) {
    if let Some(serving) = SERVING.get() {
        serving.fail(why);
    }
}

/// Android has ended: those who joined hear of it before this process ends.
pub fn end() {
    fail("Android has ended");
    std::thread::sleep(TELLS);
}

/// Tells the apps' windows whether a text field has the keyboard.
pub(crate) fn writes(is: bool) {
    if let Some(serving) = SERVING.get() {
        serving.tell(|state| state.writes = is, &Message::Writes { is });
    }
}

/// Tells the Mac app of `package`'s app, if it is open, of a notification.
pub(crate) fn notice(package: &str, message: &Message) {
    if let Some(serving) = SERVING.get() {
        serving.notice(package, message);
    }
}

/// Has the Mac's clipboard get what an app `copied`: by the app that is used, if
/// this runs Android for others.
pub(crate) fn copied(copied: Copied) {
    let Some(serving) = SERVING.get() else {
        window::put(copied);
        return;
    };
    serving.copied(copied);
}

/// Has the app that is used film with the Mac's camera, or no longer. Its
/// pictures go to `camera.rs`.
pub(crate) fn film(wanted: bool) {
    if let Some(serving) = SERVING.get() {
        serving.film(wanted);
    } else if wanted {
        camera::cannot_film();
    }
}

/// Has the app that is used listen with the Mac's microphone, or no longer. What
/// it hears goes to `microphone.rs`.
pub(crate) fn record(wanted: bool) {
    if let Some(serving) = SERVING.get() {
        serving.record(wanted);
    } else if wanted {
        microphone::cannot_listen();
    }
}

/// Has the app that is used ask macOS where the Mac is, or no longer. It says so
/// by its messages.
pub(crate) fn locate(wanted: bool) {
    if let Some(serving) = SERVING.get() {
        serving.locate(wanted);
    } else if wanted {
        gnss::cannot_ask();
    }
}

/// Has the user of the app that was pressed last sign in at the page `link` on
/// the Mac, which leads back to a link with `scheme`. Whether one may.
pub(crate) fn sign_in(link: &str, scheme: &str) -> bool {
    let Some(signs) = lock(&PRESSED).clone() else {
        return false;
    };
    *lock(&signs.at) = Some((link.to_owned(), scheme.to_owned()));
    signs.link.say(Message::SignIn {
        link: link.into(),
        scheme: scheme.into(),
    });
    true
}

/// The first display's screen: nobody sees it.
#[derive(Debug)]
struct Unseen {
    hertz: u16,
}

impl Screen for Unseen {
    fn show(&self, _: Frame, _: (usize, usize), _: Turn) {}

    fn when_turned(&self, _: Box<dyn Fn(Turn) + Send + Sync>) {}

    fn light(&self, on: bool) {
        if let Some(serving) = SERVING.get() {
            serving.tell(|state| state.lit = on, &Message::Lit { on });
        }
    }

    fn hertz(&self) -> u16 {
        self.hertz
    }
}

impl Serving {
    fn new(network: String) -> Self {
        Self {
            network,
            state: Mutex::new(State {
                lit: true,
                ..State::default()
            }),
            changed: Condvar::new(),
            apps: OnceLock::new(),
            opening: Mutex::default(),
            looks: AtomicU32::new(0),
        }
    }

    /// Changes the state, and says `message` to all who joined.
    fn tell(&self, change: impl FnOnce(&mut State), message: &Message) {
        let mut state = lock(&self.state);
        change(&mut state);
        for client in &state.clients {
            client.link.say(message.clone());
        }
    }

    /// Whether `message` is to start an app for `client` that another has open.
    /// Both are told then.
    fn is_elsewhere(&self, client: &Client, message: &Message) -> bool {
        let Message::Start { package, .. } = message else {
            return false;
        };
        if client.package.get().is_some() {
            // It starts its own again.
            return false;
        }
        let has = |other: &&Arc<Client>| other.package.get() == Some(package);
        let state = lock(&self.state);
        let Some(other) = state.clients.iter().find(has) else {
            return false;
        };
        other.link.say(Message::Front {});
        client.link.say(Message::Elsewhere { pid: other.pid });
        true
    }

    fn notice(&self, package: &str, message: &Message) {
        for client in &lock(&self.state).clients {
            if client.package.get().is_some_and(|its| its == package) {
                client.link.say(message.clone());
            }
        }
    }

    fn locate(&self, wanted: bool) {
        let mut state = lock(&self.state);
        state.wants_place = wanted;
        if !wanted && let Some(found) = state.finds.take() {
            found.link.say(Message::Locate { wanted: false });
        }
        state.find();
    }

    fn copied(&self, Copied { text, hidden }: Copied) {
        if let Some(used) = &lock(&self.state).used {
            used.link.say(Message::Copied { text, hidden });
        }
    }

    fn film(&self, wanted: bool) {
        let mut state = lock(&self.state);
        state.wants_film = wanted;
        if !wanted && let Some(films) = state.films.take() {
            films.client.link.say(Message::Film { wanted: false });
        }
        state.find();
    }

    fn record(&self, wanted: bool) {
        let mut state = lock(&self.state);
        state.wants_sound = wanted;
        if !wanted && let Some(listens) = state.listens.take() {
            listens.link.say(Message::Listen { wanted: false });
        }
        state.find();
    }

    /// Whether `message` is of what the Mac hears. Only the app that was asked is
    /// heard.
    fn is_sound(&self, client: &Arc<Client>, message: &Message) -> bool {
        let Message::Sound { samples } = message else {
            return false;
        };
        let asked = lock(&self.state).listens.clone();
        if asked.is_some_and(|asked| Arc::ptr_eq(&asked, client)) {
            microphone::hears(samples);
        }
        true
    }

    /// Whether `message` says that there is a picture of the Mac's camera. Only
    /// the app that was asked is heard.
    fn is_filmed(&self, client: &Arc<Client>, message: &Message) -> bool {
        let &Message::Filmed { number, size } = message else {
            return false;
        };
        let sheet = lock(&self.state).films.as_ref().and_then(|films| {
            let sheet = films.sheets.iter().find(|sheet| sheet.0 == number)?;
            Arc::ptr_eq(&films.client, client).then(|| Arc::clone(&sheet.1))
        });
        if let Some(sheet) = sheet {
            let side = |side: u32| usize::try_from(side).unwrap_or(0);
            if let Some(frame) = sheet.read((side(size.0), side(size.1))) {
                camera::sees(frame);
            }
            client.link.say(Message::Seen { number });
        }
        true
    }

    /// `client` is used now, not another.
    fn is_used(&self, client: &Arc<Client>) {
        let mut state = lock(&self.state);
        state.used = Some(Arc::clone(client));
        state.find();
    }

    /// Whether `message` says where the Mac is. Only the app that was asked is
    /// heard.
    fn is_place(&self, client: &Arc<Client>, message: &Message) -> bool {
        let &Message::Located {
            at,
            within,
            height,
            speed,
            course,
        } = message
        else {
            return false;
        };
        let asked = lock(&self.state).finds.clone();
        if asked.is_some_and(|asked| Arc::ptr_eq(&asked, client)) {
            gnss::found(Position {
                at,
                within,
                height,
                speed,
                course,
            });
        }
        true
    }

    fn fail(&self, why: &str) {
        let first = |state: &mut State| {
            state.failed.get_or_insert_with(|| why.to_owned());
        };
        self.tell(first, &Message::Refused { why: why.into() });
    }

    /// Waits until no app has used it for a while, or it is to leave.
    fn rest(&self) {
        let mut state = lock(&self.state);
        while !state.leaves {
            let used = |state: &mut State| !state.clients.is_empty();
            state = self
                .changed
                .wait_while(state, used)
                .unwrap_or_else(PoisonError::into_inner);
            let idle = |state: &mut State| state.clients.is_empty() && !state.leaves;
            let (rested, waited) = self
                .changed
                .wait_timeout_while(state, IDLE, idle)
                .unwrap_or_else(PoisonError::into_inner);
            state = rested;
            state.leaves |= waited.timed_out();
        }
    }

    /// Tells each app whether something covers it, if that has changed.
    fn look_for_covers(&self) {
        let clients = lock(&self.state).clients.clone();
        for client in clients {
            if let Some((apps, &(id, _))) = self.apps.get().zip(client.shown.get()) {
                let on_use = move |known| {
                    if let Some(is) = known
                        && client.covered.swap(is, Ordering::Relaxed) != is
                    {
                        client.link.say(Message::Covered { is });
                    }
                };
                apps.is_covered(id, Box::new(on_use));
            }
        }
    }

    fn listen(self: &Arc<Self>, listener: &UnixListener) {
        for stream in listener.incoming() {
            let serving = Arc::clone(self);
            // One that cannot be heard finds the socket closed.
            if let Ok(stream) = stream {
                let _ = std::thread::Builder::new()
                    .name("budwood-app".into())
                    .spawn(move || serving.hear(stream));
            }
        }
    }

    /// Takes the first message of another: the port its pictures go to, if it
    /// joins, or why it cannot.
    fn greet(&self, first: Option<Message>) -> Result<Option<Right>, &'static str> {
        match first {
            Some(Message::Hello { protocol, .. }) if protocol != PROTOCOL => Err(
                "apps made by another version of budwood are open. Quit them, or make this one \
                 again",
            ),
            Some(Message::Hello { network, .. }) if network != self.network => Err(
                "apps are open that use the same Android with other network options. Quit them \
                 first",
            ),
            Some(Message::Hello { port, .. }) => Right::named(&port)
                .map(Some)
                .ok_or("macOS does not let budwood share pictures"),
            Some(Message::Leave {}) => {
                let mut state = lock(&self.state);
                if !state.clients.is_empty() {
                    return Err("it is used");
                }
                state.leaves = true;
                self.changed.notify_all();
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Does what an app at the other end of `stream` says, until it goes.
    fn hear(&self, stream: UnixStream) {
        crate::priority::user_waits();
        let pid = peer(&stream);
        let Ok((link, mut heard)) = talk(stream) else {
            return;
        };
        let port = match self.greet(heard.next()) {
            Ok(Some(port)) => port,
            // This process ends, or the other says what it should not.
            Ok(None) => {
                heard.next();
                return;
            }
            Err(why) => {
                link.say(Message::Refused { why: why.into() });
                // Until it has heard, and goes.
                heard.next();
                return;
            }
        };
        link.lend_to(port);
        let client = Arc::new(Client {
            link: link.clone(),
            shown: OnceLock::new(),
            covered: AtomicBool::new(false),
            touched: AtomicBool::new(false),
            package: OnceLock::new(),
            signs: Signs {
                link: link.clone(),
                at: Arc::default(),
            },
            pid,
        });
        {
            let mut state = lock(&self.state);
            if state.leaves {
                // It starts another.
                return;
            }
            link.say(match &state.failed {
                Some(why) => Message::Refused { why: why.clone() },
                None => Message::Welcome {
                    up: state.up,
                    lit: state.lit,
                },
            });
            if state.writes {
                link.say(Message::Writes { is: true });
            }
            state.clients.push(Arc::clone(&client));
            self.changed.notify_all();
        }
        while let Some(message) = heard.next() {
            if let Message::Types { typed } = &message {
                // The keyboard is there before Android is.
                if let Some(layout) = Layout::from_numbers(typed) {
                    input::types(layout);
                }
            } else if self.is_elsewhere(&client, &message) {
                // The other shows it.
            } else if self.is_place(&client, &message)
                || self.is_filmed(&client, &message)
                || self.is_sound(&client, &message)
            {
                // Android's receiver has it, or its camera, or its microphone.
            } else if let Some(apps) = self.apps.get() {
                if message == (Message::Focus { here: true }) {
                    self.is_used(&client);
                }
                client.take(message, apps.as_ref(), &self.opening);
            }
        }
        // It has gone, and so does what is on its display.
        if let Some((apps, (id, _))) = self.apps.get().zip(client.shown.get()) {
            if let Some(inputs) = input::beside(*id) {
                inputs.leave();
            }
            apps.close(*id);
        }
        let mut state = lock(&self.state);
        state.leave(&client);
        self.changed.notify_all();
    }
}

/// The process at the other end of `stream`, or 0 if macOS does not say.
fn peer(stream: &UnixStream) -> u32 {
    let mut pid: libc::pid_t = 0;
    let mut len = libc::socklen_t::try_from(size_of_val(&pid)).expect("a few bytes");
    // SAFETY: `pid` has room for as much as `len` says.
    let failed = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    } != 0;
    if failed { 0 } else { pid.unsigned_abs() }
}

/// Whether `message` is of a finger, a key or a button that goes down, of a
/// window that a finger was on if it is `touched`.
fn is_press(message: &Message, touched: &AtomicBool) -> bool {
    match *message {
        Message::Fingers { first, second } => {
            let is_touched = first.or(second).is_some();
            !touched.swap(is_touched, Ordering::Relaxed) && is_touched
        }
        Message::TakeBack {} | Message::Release {} => {
            touched.store(false, Ordering::Relaxed);
            false
        }
        Message::Key { down, .. } | Message::Button { down, .. } => down,
        Message::MousePressed { .. } => true,
        _ => false,
    }
}

/// Who films with the Mac's camera, and the memory its pictures are in.
#[derive(Debug)]
struct Films {
    client: Arc<Client>,
    sheets: Vec<(u32, Arc<Sheet>)>,
}

impl Films {
    /// Has `client` film.
    fn new(client: &Arc<Client>) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        /// One that is filled, one that is seen, and one more.
        const SHEETS: usize = 3;
        let mut sheets = Vec::new();
        for _ in 0..SHEETS {
            let sheet = Sheet::new();
            if let Some((sheet, right)) = sheet.and_then(|sheet| {
                let right = sheet.right()?;
                Some((sheet, right))
            }) {
                let number = NEXT.fetch_add(1, Ordering::Relaxed);
                client.link.lend(right, Message::Sheet { number });
                sheets.push((number, Arc::new(sheet)));
            }
        }
        client.link.say(Message::Film { wanted: true });
        Self {
            client: Arc::clone(client),
            sheets,
        }
    }
}

impl State {
    /// Has the app that is used ask where the Mac is, film with its camera or listen
    /// with its microphone, if one is to and none does.
    /// Another that is used meanwhile does not: macOS would ask the user for it.
    fn find(&mut self) {
        if self.wants_place
            && self.finds.is_none()
            && let Some(used) = &self.used
        {
            used.link.say(Message::Locate { wanted: true });
            self.finds = Some(Arc::clone(used));
        }
        if self.wants_film
            && self.films.is_none()
            && let Some(used) = &self.used
        {
            self.films = Some(Films::new(used));
        }
        if self.wants_sound
            && self.listens.is_none()
            && let Some(used) = &self.used
        {
            used.link.say(Message::Listen { wanted: true });
            self.listens = Some(Arc::clone(used));
        }
    }

    /// `client` has gone.
    fn leave(&mut self, client: &Arc<Client>) {
        let is_other = |other: &Arc<Client>| !Arc::ptr_eq(other, client);
        self.clients.retain(is_other);
        self.used = self.used.take().filter(is_other);
        self.finds = self.finds.take().filter(is_other);
        self.listens = self.listens.take().filter(is_other);
        self.films = self.films.take().filter(|films| is_other(&films.client));
        self.find();
    }
}

impl Client {
    /// Does what `message` says.
    fn take(&self, message: Message, apps: &dyn Manage, opening: &Mutex<()>) {
        let link = self.link.clone();
        match message {
            Message::WhatOpens { asked, package } => {
                let on_launcher = move |known: Option<Option<Launcher>>| {
                    let names = |launcher: Launcher| (launcher.package, launcher.class);
                    let known = known.map(|launcher| launcher.map(names));
                    link.say(Message::Opens { asked, known });
                };
                apps.launcher(&package, Box::new(on_launcher));
            }
            Message::Open {
                width,
                height,
                dpi,
                hertz,
            } => {
                let display = Display {
                    width: width.clamp(1, LONGEST),
                    height: height.clamp(1, LONGEST),
                    dpi: dpi.max(1),
                    hertz: hertz.clamp(1, FASTEST),
                };
                self.open(display, apps, opening);
            }
            Message::Install { asked, apks } => {
                let on_install = move |done: Result<(), String>| {
                    let why = done.err();
                    link.say(Message::Installed { asked, why });
                };
                apps.install(apks, Box::new(on_install));
            }
            Message::WhatMay { asked, package } => {
                let on_permissions = move |known: Result<Vec<Permission>, String>| {
                    let part = |one: Permission| (one.name, (one.is_given, one.is_fixed));
                    let (known, why) = match known {
                        Ok(known) => (known.into_iter().map(part).collect(), None),
                        Err(why) => (Vec::new(), Some(why)),
                    };
                    link.say(Message::May { asked, known, why });
                };
                apps.permissions(package, Box::new(on_permissions));
            }
            Message::Remove { asked, package } => {
                let on_done = move |done: Result<(), String>| {
                    let why = done.err();
                    link.say(Message::Removed { asked, why });
                };
                apps.remove(package, Box::new(on_done));
            }
            Message::Permit {
                asked,
                package,
                names,
                gives,
            } => {
                let on_done = move |done: Result<(), String>| {
                    let why = done.err();
                    link.say(Message::Permitted { asked, why });
                };
                apps.permit(package, names, gives, Box::new(on_done));
            }
            message => {
                if let Some((id, screen)) = self.shown.get() {
                    self.act(message, *id, screen, apps);
                }
            }
        }
    }

    /// Gives it a display, unless it has one.
    fn open(&self, display: Display, apps: &dyn Manage, opening: &Mutex<()>) {
        let _one = lock(opening);
        if self.shown.get().is_some() {
            return;
        }
        let screen = Arc::new(Lender::new(self.link.clone(), display.hertz));
        let id = apps.open(display, Arc::<Lender>::clone(&screen), None);
        let Some(inputs) = input::beside(id) else {
            // Android has no touchscreen for more.
            apps.close(id);
            self.link.say(Message::Refused {
                why: format!("{} apps are open, which is the most", input::MOST),
            });
            return;
        };
        inputs.resize((display.width, display.height));
        let _ = self.shown.set((id, screen));
    }

    /// Its user signed in, which led back to `link`, or could not on the Mac.
    fn signed(&self, link: Option<String>, id: i64, apps: &dyn Manage) {
        // What it did not ask for is not the app's to get.
        let Some((page, scheme)) = lock(&self.signs.at).take() else {
            return;
        };
        match (link, self.package.get()) {
            (Some(link), Some(package)) if web::has_scheme(&link, &scheme) => {
                apps.view(id, package, &link);
            }
            (Some(_), _) => {}
            (None, _) => {
                web::let_stay(&page);
                apps.view(id, web::BROWSER, &page);
            }
        }
    }

    /// Does what `message` says to display `id`, its own.
    fn act(&self, message: Message, id: i64, screen: &Lender, apps: &dyn Manage) {
        let Some(inputs) = input::beside(id) else {
            return;
        };
        let link = self.link.clone();
        if is_press(&message, &self.touched) {
            web::pressed();
            *lock(&PRESSED) = Some(self.signs.clone());
        }
        match message {
            Message::Start {
                asked,
                package,
                class,
            } => {
                let _ = self.package.set(package.clone());
                let launcher = Launcher { package, class };
                let on_start = move |has| link.say(Message::Started { asked, has });
                apps.start(id, &launcher, Box::new(on_start));
            }
            Message::Resize { width, height } => {
                let size = (width.clamp(1, LONGEST), height.clamp(1, LONGEST));
                inputs.resize(size);
                apps.resize(id, size);
            }
            Message::IsUsed { asked } => {
                let on_use = move |known| link.say(Message::Used { asked, known });
                apps.is_used(id, Box::new(on_use));
            }
            Message::Signed { link } => self.signed(link, id, apps),
            Message::Clicked { key } => {
                if let Ok(number) = i32::try_from(id) {
                    notices::open(&key, number);
                }
            }
            Message::Turns { does } => apps.turns(id, does),
            Message::Focus { here } => apps.focus(if here { id } else { input::FIRST - 1 }),
            Message::Fingers { first, second } => inputs.fingers([first, second]),
            Message::TakeBack {} => inputs.take_back(),
            Message::Key { code, down } => inputs.key(code, down),
            Message::Button { which, down } => {
                if let Some(&button) = Button::ALL.get(usize::from(which)) {
                    inputs.button(button, down);
                }
            }
            Message::Pad {
                which,
                held,
                sticks: (left, right),
                pulled,
            } => {
                let pad = Pad {
                    held,
                    left,
                    right,
                    pulled,
                };
                inputs.pad(usize::from(which), Some(pad));
            }
            Message::NoPad { which } => inputs.pad(usize::from(which), None),
            Message::Release {} => inputs.release(),
            Message::MouseAt { x, y } => apps.mouse(id, Mouse::At(x, y)),
            Message::MousePressed { x, y } => apps.mouse(id, Mouse::Pressed(x, y)),
            Message::MouseReleased {} => apps.mouse(id, Mouse::Released),
            Message::MouseGone {} => apps.mouse(id, Mouse::Gone),
            Message::Composing { text } => inputs.write(&Text::Composing(text)),
            Message::Looks { zone, dark } => inputs.looks(Looks { zone, dark }),
            Message::Done { text } => inputs.write(&Text::Done(text)),
            Message::Edit { which } => {
                if let Some(&edit) = Edit::ALL.get(usize::from(which)) {
                    inputs.edit(edit);
                }
            }
            Message::Added { names } => apps.added(names),
            Message::Returned { number } => screen.take_back(number),
            // What only Android says.
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::apps::{OnDone, OnInstall, OnLauncher, OnPermissions, OnStart, OnTask, OnUse, Task};
    use crate::link::Heard;
    use crate::port::Named;

    #[test]
    fn the_log_is_begun_by_the_one_that_runs_android() {
        let directory = crate::testing::TempDir::new("serving-log");
        let path = directory.join("log");
        let open = || {
            let mut options = File::options();
            options.append(true).create(true).open(&path).unwrap()
        };
        let (mut one, mut other) = (open(), open());
        one.write_all(b"of the last time").unwrap();
        begin_log(one.as_fd());
        one.write_all(b"one\n").unwrap();
        other.write_all(b"other\n").unwrap();
        one.write_all(b"one\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one\nother\none\n");
        // What is no file is let be.
        let (_reads, writes) = std::io::pipe().unwrap();
        begin_log(writes.as_fd());
    }

    /// Writes down what it is asked.
    #[derive(Debug, Default)]
    struct Asked(Arc<Mutex<Vec<String>>>, Arc<Mutex<Option<bool>>>);

    impl Asked {
        fn note(&self, what: String) {
            lock(&self.0).push(what);
        }
    }

    impl Manage for Asked {
        fn front(&self, _: OnTask) {}

        fn open(&self, display: Display, _: Arc<dyn Screen>, _: Option<&Task>) -> i64 {
            self.note(format!("open {}x{}", display.width, display.height));
            // One for which there is no touchscreen.
            if display.dpi == 1 { 99 } else { 4 }
        }

        fn launcher(&self, package: &str, on_launcher: OnLauncher) {
            on_launcher(Some(Some(Launcher {
                package: package.into(),
                class: "Main".into(),
            })));
        }

        fn start(&self, id: i64, launcher: &Launcher, on_start: OnStart) {
            self.note(format!("start {id} {}", launcher.class));
            on_start(true);
        }

        fn view(&self, id: i64, package: &str, link: &str) {
            self.note(format!("view {id} {package} {link}"));
        }

        fn turns(&self, id: i64, does: bool) {
            self.note(format!("turns {id} {does}"));
        }

        fn resize(&self, id: i64, size: (i32, i32)) {
            self.note(format!("resize {id} {size:?}"));
        }

        fn close(&self, id: i64) {
            self.note(format!("close {id}"));
        }

        fn is_used(&self, _: i64, on_use: OnUse) {
            on_use(None);
        }

        fn is_covered(&self, _: i64, on_use: OnUse) {
            on_use(*lock(&self.1));
        }

        fn mouse(&self, id: i64, what: Mouse) {
            self.note(format!("mouse {id} {what:?}"));
        }

        fn focus(&self, id: i64) {
            self.note(format!("focus {id}"));
        }

        fn permissions(&self, package: String, on_permissions: OnPermissions) {
            on_permissions(if package == "a.b" {
                let name = "CAMERA".to_owned();
                Ok(vec![Permission {
                    name,
                    is_given: true,
                    is_fixed: false,
                }])
            } else {
                Err("not there".into())
            });
        }

        fn added(&self, names: Vec<String>) {
            self.note(format!("added {names:?}"));
        }

        fn permit(&self, package: String, names: Vec<String>, gives: bool, on_done: OnDone) {
            self.note(format!("permit {package} {names:?} {gives}"));
            on_done(Ok(()));
        }

        fn remove(&self, package: String, on_done: OnDone) {
            on_done(Err(package));
        }

        fn install(&self, apks: Vec<String>, on_install: OnInstall) {
            on_install(Err(apks.join(" ")));
        }
    }

    type Notes = Arc<Mutex<Vec<String>>>;

    /// Held by a test whose app has a display, until that app is gone. Tests
    /// each serve an Android of their own, but the displays' keys are the
    /// process's, and an app that goes lets go of them.
    static DISPLAY: Mutex<()> = Mutex::new(());

    /// Waits until `serving` has no more than `count` apps.
    fn wait_for_apps(serving: &Serving, count: usize) {
        while lock(&serving.state).clients.len() > count {
            std::thread::yield_now();
        }
    }

    fn serving() -> (Arc<Serving>, Notes) {
        input::prepare(&Inputs::new(10, 10));
        let serving = Arc::new(Serving::new("net".into()));
        let asked = Asked::default();
        let notes = Arc::clone(&asked.0);
        serving.apps.set(Box::new(asked)).unwrap();
        (serving, notes)
    }

    /// An app that joins `serving`.
    fn reach(serving: &Arc<Serving>) -> (Link, Heard) {
        let (here, there) = UnixStream::pair().unwrap();
        let serving = Arc::clone(serving);
        std::thread::spawn(move || serving.hear(there));
        talk(here).unwrap()
    }

    /// One that does, with a port of its own.
    fn join(serving: &Arc<Serving>, name: &str) -> (Link, Heard, Named) {
        let port = format!(
            "io.github.gonokie.budwood.serving.{}.{name}",
            std::process::id()
        );
        let named = Named::new(&port).unwrap();
        let (link, heard) = reach(serving);
        link.say(Message::Hello {
            protocol: PROTOCOL,
            network: "net".into(),
            port,
        });
        (link, heard, named)
    }

    #[test]
    fn a_press_is_what_goes_down() {
        let touched = AtomicBool::new(false);
        let fingers = |first| Message::Fingers {
            first,
            second: None,
        };
        let at = Some((1, 1));
        for (message, is) in [
            (fingers(at), true),
            // It moves, and lifts.
            (fingers(Some((2, 2))), false),
            (fingers(None), false),
            (fingers(at), true),
            (Message::TakeBack {}, false),
            (fingers(at), true),
            (Message::Release {}, false),
            (fingers(at), true),
            (
                Message::Key {
                    code: 1,
                    down: true,
                },
                true,
            ),
            (
                Message::Key {
                    code: 1,
                    down: false,
                },
                false,
            ),
            (
                Message::Button {
                    which: 0,
                    down: true,
                },
                true,
            ),
            (
                Message::Button {
                    which: 0,
                    down: false,
                },
                false,
            ),
            (Message::Focus { here: true }, false),
            (Message::MouseAt { x: 1, y: 2 }, false),
            (Message::MousePressed { x: 1, y: 2 }, true),
        ] {
            assert_eq!(is_press(&message, &touched), is, "{message:?}");
        }
    }

    #[test]
    fn an_app_hears_when_something_covers_it() {
        let _display = lock(&DISPLAY);
        let serving = Arc::new(Serving::new("net".into()));
        let asked = Asked::default();
        let covered = Arc::clone(&asked.1);
        serving.apps.set(Box::new(asked)).unwrap();
        input::prepare(&Inputs::new(10, 10));
        let (link, mut heard, _port) = join(&serving, "covered");
        heard.next();
        let look = |known| {
            *lock(&covered) = known;
            serving.look_for_covers();
        };
        // It has no display yet.
        look(Some(true));
        link.say(Message::Open {
            width: 10,
            height: 20,
            dpi: 320,
            hertz: 60,
        });
        let used = Some(Message::Used {
            asked: 1,
            known: None,
        });
        link.say(Message::IsUsed { asked: 1 });
        assert_eq!(heard.next(), used);
        look(Some(true));
        assert_eq!(heard.next(), Some(Message::Covered { is: true }));
        // It hears of what changes, and not of what is not known.
        look(Some(true));
        look(None);
        look(Some(false));
        assert_eq!(heard.next(), Some(Message::Covered { is: false }));
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
    }

    #[test]
    fn an_app_has_a_display_until_it_goes() {
        let _display = lock(&DISPLAY);
        let (serving, notes) = serving();
        let (link, mut heard, _port) = join(&serving, "app");
        let welcome = |up, lit| Some(Message::Welcome { up, lit });
        assert_eq!(heard.next(), welcome(false, true));
        serving.tell(|state| state.up = true, &Message::Up {});
        assert_eq!(heard.next(), Some(Message::Up {}));
        // Another that joins now knows.
        let (_other, mut others, _its) = join(&serving, "other");
        assert_eq!(others.next(), welcome(true, true));

        link.say(Message::Focus { here: true });
        link.say(Message::WhatOpens {
            asked: 5,
            package: "a.b".into(),
        });
        let known = Some(Some(("a.b".to_owned(), "Main".to_owned())));
        assert_eq!(heard.next(), Some(Message::Opens { asked: 5, known }));
        assert_eq!(*lock(&notes), [""; 0], "it has no display yet");
        let open = |width, dpi| Message::Open {
            width,
            height: 20,
            dpi,
            hertz: 60,
        };
        link.say(open(10, 320));
        // One is all it gets.
        link.say(open(11, 320));
        link.say(Message::Start {
            asked: 6,
            package: "a.b".into(),
            class: "Main".into(),
        });
        assert_eq!(
            heard.next(),
            Some(Message::Started {
                asked: 6,
                has: true
            })
        );
        link.say(Message::Resize {
            width: -1,
            height: 30,
        });
        link.say(Message::Turns { does: false });
        let names = vec!["a b.png".into()];
        link.say(Message::Added { names });
        link.say(Message::MouseAt { x: 5, y: 6 });
        link.say(Message::MousePressed { x: 5, y: 6 });
        link.say(Message::MouseReleased {});
        link.say(Message::MouseGone {});
        link.say(Message::Focus { here: false });
        link.say(Message::IsUsed { asked: 7 });
        assert_eq!(
            heard.next(),
            Some(Message::Used {
                asked: 7,
                known: None
            })
        );
        link.say(Message::Key {
            code: 0,
            down: true,
        });
        link.say(Message::IsUsed { asked: 8 });
        heard.next();
        let inputs = input::beside(4).unwrap();
        assert!(inputs.is_down(0));
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 1);
        assert!(!inputs.is_down(0), "what it held is let go");
        let all = [
            "open 10x20",
            "start 4 Main",
            "resize 4 (1, 30)",
            "turns 4 false",
            r#"added ["a b.png"]"#,
            "mouse 4 At(5, 6)",
            "mouse 4 Pressed(5, 6)",
            "mouse 4 Released",
            "mouse 4 Gone",
            "focus 1",
            "close 4",
        ];
        assert_eq!(*lock(&notes), all);
    }

    #[test]
    fn only_the_app_that_has_a_notification_hears_of_it() {
        let _display = lock(&DISPLAY);
        let (serving, _notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let (link, mut heard, _port) = join(&serving, "notices");
        heard.next();
        let gone = |key: &str| Message::Unnoticed { key: key.into() };
        // It has not said whose it is.
        serving.notice("a.b", &gone("early"));
        link.say(Message::Open {
            width: 10,
            height: 20,
            dpi: 320,
            hertz: 60,
        });
        link.say(Message::Start {
            asked: 1,
            package: "a.b".into(),
            class: "Main".into(),
        });
        let started = Message::Started {
            asked: 1,
            has: true,
        };
        assert_eq!(heard.next(), Some(started));
        serving.notice("a.c", &gone("another's"));
        serving.notice("a.b", &gone("its"));
        assert_eq!(heard.next(), Some(gone("its")));
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
    }

    #[test]
    fn the_app_that_is_used_asks_where_the_mac_is() {
        let _display = lock(&DISPLAY);
        let (serving, _notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let (one, mut hears_one, _port) = join(&serving, "place-one");
        let (other, mut hears_other, _other_port) = join(&serving, "place-other");
        hears_one.next();
        hears_other.next();
        let used = |link: &Link, count| {
            link.say(Message::Focus { here: true });
            let limit = Instant::now() + Duration::from_secs(5);
            let is = || {
                let state = lock(&serving.state);
                let used = state.used.as_ref();
                used.is_some_and(|used| Arc::ptr_eq(used, &state.clients[count]))
            };
            while !is() {
                assert!(Instant::now() < limit, "it takes too long");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        // None is used yet.
        serving.locate(true);
        assert!(lock(&serving.state).finds.is_none());
        used(&one, 0);
        assert_eq!(hears_one.next(), Some(Message::Locate { wanted: true }));
        // The other hears nothing of it until it is asked anew.
        used(&other, 1);
        serving.locate(false);
        assert_eq!(hears_one.next(), Some(Message::Locate { wanted: false }));
        serving.locate(true);
        assert_eq!(hears_other.next(), Some(Message::Locate { wanted: true }));
        let clients = lock(&serving.state).clients.clone();
        let place = Message::Located {
            at: (1, 2),
            within: 3,
            height: None,
            speed: None,
            course: None,
        };
        assert!(serving.is_place(&clients[0], &place) && serving.is_place(&clients[1], &place));
        assert!(!serving.is_place(&clients[1], &Message::Front {}));
        drop(clients);
        // One that goes asks no more.
        drop(hears_other);
        drop(other);
        wait_for_apps(&serving, 1);
        assert!(lock(&serving.state).finds.is_none());
        drop(hears_one);
        drop(one);
        wait_for_apps(&serving, 0);
    }

    #[test]
    fn an_app_says_how_controllers_are_held() {
        let _display = lock(&DISPLAY);
        let (serving, _notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let (link, mut heard, _port) = join(&serving, "controllers");
        heard.next();
        let (width, height) = (10, 10);
        link.say(Message::Open {
            width,
            height,
            dpi: 160,
            hertz: 60,
        });
        link.say(Message::Pad {
            which: 1,
            held: 1,
            sticks: ((5, 0), (0, 0)),
            pulled: (0, 7),
        });
        link.say(Message::IsUsed { asked: 1 });
        while heard.next().unwrap()
            != (Message::Used {
                asked: 1,
                known: None,
            })
        {}
        let inputs = input::beside(input::FIRST).unwrap();
        let says = format!("{:?}", inputs.pads()[1]);
        assert!(says.contains("down: {304}"), "{says}");
        // It is let go as the app ends.
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
        let says = format!("{:?}", inputs.pads()[1]);
        assert!(says.contains("down: {}"), "{says}");
    }

    #[test]
    fn the_app_that_is_used_gets_what_is_copied() {
        let _display = lock(&DISPLAY);
        let (serving, _notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let copied = || Copied {
            text: "a".into(),
            hidden: true,
        };
        let (link, mut heard, _port) = join(&serving, "copied");
        heard.next();
        serving.copied(copied());
        link.say(Message::Focus { here: true });
        while lock(&serving.state).used.is_none() {
            std::thread::yield_now();
        }
        serving.copied(copied());
        serving.record(true);
        let text = "a".into();
        let hidden = true;
        assert_eq!(heard.next(), Some(Message::Copied { text, hidden }));
        // Not what was copied before it was used.
        assert_eq!(heard.next(), Some(Message::Listen { wanted: true }));
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
        serving.copied(copied());
    }

    #[test]
    fn the_app_that_is_used_listens() {
        let _display = lock(&DISPLAY);
        let (serving, _notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let (link, mut heard, _port) = join(&serving, "listen");
        heard.next();
        link.say(Message::Focus { here: true });
        serving.record(true);
        assert_eq!(heard.next(), Some(Message::Listen { wanted: true }));
        let client = lock(&serving.state).clients[0].clone();
        let sound = Message::Sound {
            samples: vec![0; 4],
        };
        assert!(serving.is_sound(&client, &sound));
        assert!(!serving.is_sound(&client, &Message::Front {}));
        drop(client);
        serving.record(false);
        assert_eq!(heard.next(), Some(Message::Listen { wanted: false }));
        // One that goes listens no more.
        serving.record(true);
        assert!(lock(&serving.state).listens.is_some());
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
        assert!(lock(&serving.state).listens.is_none());
    }

    #[test]
    fn the_app_that_is_used_films() {
        let _display = lock(&DISPLAY);
        let (serving, _notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let (link, mut heard, port) = join(&serving, "film");
        heard.next();
        serving.film(true);
        assert!(lock(&serving.state).films.is_none(), "none is used yet");
        link.say(Message::Focus { here: true });
        let mut numbers = Vec::new();
        loop {
            match heard.next() {
                Some(Message::Sheet { number }) => {
                    assert!(port.receive().is_some(), "with its memory");
                    numbers.push(number);
                }
                other => {
                    assert_eq!(other, Some(Message::Film { wanted: true }));
                    break;
                }
            }
        }
        assert_eq!(numbers.len(), 3);
        // Each is said to be seen once it is, and what is none is not.
        let size = (64, 48);
        let number = numbers[1];
        link.say(Message::Filmed { number: 0, size });
        link.say(Message::Filmed { number, size });
        assert_eq!(heard.next(), Some(Message::Seen { number }));
        serving.film(false);
        assert_eq!(heard.next(), Some(Message::Film { wanted: false }));
        assert!(lock(&serving.state).films.is_none());
        // One that goes films no more.
        serving.film(true);
        assert!(lock(&serving.state).films.is_some());
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
        assert!(lock(&serving.state).films.is_none());
    }

    #[test]
    fn an_app_that_is_open_comes_to_the_front_in_place_of_another() {
        let _display = lock(&DISPLAY);
        let (serving, notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let start = |package: &str| Message::Start {
            asked: 1,
            package: package.into(),
            class: "Main".into(),
        };
        let open = || Message::Open {
            width: 10,
            height: 20,
            dpi: 320,
            hertz: 60,
        };
        let started = Some(Message::Started {
            asked: 1,
            has: true,
        });
        let (link, mut heard, _port) = join(&serving, "first");
        heard.next();
        link.say(open());
        for _ in 0..2 {
            // It may have to be started again.
            link.say(start("a.b"));
            assert_eq!(heard.next(), started);
        }
        let (other, mut others, _its) = join(&serving, "second");
        others.next();
        lock(&notes).clear();
        other.say(start("a.b"));
        let pid = std::process::id();
        assert_eq!(others.next(), Some(Message::Elsewhere { pid }));
        assert_eq!(heard.next(), Some(Message::Front {}));
        assert_eq!(*lock(&notes), [""; 0], "it is not started");
        drop((heard, link, others, other));
        wait_for_apps(&serving, 0);
    }

    #[test]
    fn who_signs_in_on_the_mac_gets_back_to_the_app() {
        let _display = lock(&DISPLAY);
        let (serving, notes) = serving();
        input::prepare(&Inputs::new(10, 10));
        let (link, mut heard, _port) = join(&serving, "signs");
        heard.next();
        link.say(Message::Open {
            width: 10,
            height: 20,
            dpi: 320,
            hertz: 60,
        });
        link.say(Message::Start {
            asked: 1,
            package: "a.b".into(),
            class: "Main".into(),
        });
        heard.next();
        link.say(Message::MousePressed { x: 1, y: 1 });
        let mut signs = |back: Option<&str>| {
            // So that what was said before was heard.
            link.say(Message::IsUsed { asked: 2 });
            heard.next();
            lock(&notes).clear();
            assert!(sign_in("https://page", "app"));
            let asks = Message::SignIn {
                link: "https://page".into(),
                scheme: "app".into(),
            };
            assert_eq!(heard.next(), Some(asks));
            let signed = Message::Signed {
                link: back.map(Into::into),
            };
            // The second is one that nothing asked for.
            link.say(signed.clone());
            link.say(signed);
            link.say(Message::IsUsed { asked: 3 });
            heard.next();
            lock(&notes).clone()
        };
        assert_eq!(signs(Some("app:/done")), ["view 4 a.b app:/done"]);
        assert_eq!(signs(Some("other:/done")), [""; 0]);
        let stays = format!("view 4 {} https://page", web::BROWSER);
        assert_eq!(signs(None), [stays]);
        *lock(&PRESSED) = None;
        assert!(!sign_in("https://page", "app"), "nobody pressed");
        drop(heard);
        drop(link);
        wait_for_apps(&serving, 0);
    }

    #[test]
    fn permissions_are_told_and_changed_without_a_window() {
        let (serving, noted) = serving();
        let (link, mut heard, _port) = join(&serving, "may");
        assert!(matches!(heard.next(), Some(Message::Welcome { .. })));
        let package = || "a.b".to_owned();
        link.say(Message::WhatMay {
            asked: 1,
            package: package(),
        });
        let known = vec![("CAMERA".to_owned(), (true, false))];
        let may = Message::May {
            asked: 1,
            known,
            why: None,
        };
        assert_eq!(heard.next(), Some(may));
        link.say(Message::WhatMay {
            asked: 2,
            package: "c".into(),
        });
        let may = Message::May {
            asked: 2,
            known: Vec::new(),
            why: Some("not there".into()),
        };
        assert_eq!(heard.next(), Some(may));
        link.say(Message::Permit {
            asked: 3,
            package: package(),
            names: vec!["CAMERA".into()],
            gives: false,
        });
        let done = Message::Permitted {
            asked: 3,
            why: None,
        };
        assert_eq!(heard.next(), Some(done));
        assert_eq!(*lock(&noted), [r#"permit a.b ["CAMERA"] false"#]);
        link.say(Message::Remove {
            asked: 4,
            package: package(),
        });
        let why = Some(package());
        assert_eq!(heard.next(), Some(Message::Removed { asked: 4, why }));
    }

    #[test]
    fn who_cannot_be_served_is_told_why() {
        let (serving, notes) = serving();
        let refused = |message: Option<Message>| match message {
            Some(Message::Refused { why }) => why,
            other => panic!("{other:?}"),
        };
        let says = |protocol, network: &str| {
            let (link, mut heard) = reach(&serving);
            link.say(Message::Hello {
                protocol,
                network: network.into(),
                port: "none".into(),
            });
            refused(heard.next())
        };
        assert!(says(PROTOCOL + 1, "net").contains("version"));
        assert!(says(PROTOCOL, "").contains("network"));
        assert!(says(PROTOCOL, "net").contains("pictures"));
        let (link, mut heard, _port) = join(&serving, "many");
        heard.next();
        link.say(Message::Open {
            width: 1,
            height: 1,
            dpi: 1,
            hertz: 60,
        });
        assert!(refused(heard.next()).contains("the most"));
        assert_eq!(*lock(&notes), ["open 1x1", "close 99"]);
        // While it is there, Android stays.
        let (other, mut others) = reach(&serving);
        other.say(Message::Leave {});
        assert_eq!(refused(others.next()), "it is used");
        serving.fail("first");
        serving.fail("second");
        assert_eq!(refused(heard.next()), "first");
        let (_late, mut later, _port) = join(&serving, "late");
        assert_eq!(refused(later.next()), "first");
    }

    #[test]
    fn it_leaves_when_asked_and_not_used() {
        let (serving, _) = serving();
        let rests = Arc::clone(&serving);
        let rests = std::thread::spawn(move || rests.rest());
        let (link, _heard) = reach(&serving);
        link.say(Message::Leave {});
        rests.join().unwrap();
        // Who comes too late has to start another.
        let (_link, mut heard, _port) = join(&serving, "too-late");
        assert_eq!(heard.next(), None);
    }

    #[test]
    fn a_root_is_claimed_once_and_listened_for_by_what_it_is() {
        let root = std::env::temp_dir().join(format!("budwood-serving-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        assert!(claim(&root).unwrap().is_none(), "no Android");
        std::fs::write(root.join("init.environ.rc"), "").unwrap();
        let claimed = claim(&root).unwrap().expect("a claim");
        assert!(claim(&root).unwrap_err().contains("Quit it first"));
        let waits = root.clone();
        let waits = std::thread::spawn(move || claim_soon(&waits, false));
        drop(claimed);
        assert!(waits.join().unwrap().unwrap().is_some());
        let path = socket(&root).unwrap();
        assert_eq!(Some(&path), socket(&root.join(".")).as_ref());
        assert!(path.as_os_str().len() < 104, "macOS takes no longer one");
        assert!(socket(&root.join("none")).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
