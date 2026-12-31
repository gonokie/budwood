//! The Android that another budwood runs, for the app that is all there is to
//! see here.
//!
//! What the window does is said to that one, and what it says is done to the
//! window ([`crate::link`]). It is started if there is none yet.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::{LIT, Surface, app, board, film, listen, notify, place, signs};
use crate::apps::{
    Launcher, Manage, OnDone, OnInstall, OnLauncher, OnPermissions, OnStart, OnTask, OnUse, Task,
};
use crate::bundle::Setup;
use crate::clipboard::Copied;
use crate::compositor::Display;
use crate::gamepad::Pad;
use crate::gnss::Position;
use crate::input::{Button, CAPS_LOCK, FIRST, Input};
use crate::layout::Layout;
use crate::link::{Link, Message, PROTOCOL, talk};
use crate::mac::Looks;
use crate::mouse::Mouse;
use crate::permissions::Permission;
use crate::port::Named;
use crate::scene::Screen;
use crate::serving;
use crate::text::{self, Edit, Text};
use crate::turn::Turn;

/// How long a budwood that was started may take to listen, and how long to
/// wait before looking again.
const STARTS: Duration = Duration::from_secs(10);
const LOOKS: Duration = Duration::from_millis(20);
/// How long to look on for one that another app started, once this one's has
/// ended.
const ENDED: Duration = Duration::from_secs(1);
/// How often to start anew if the one there was about to end.
const TRIES: usize = 3;
/// How many pictures are kept: the one shown, and the one before, which the
/// window server may still read.
const KEPT: usize = 2;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What waits for an answer.
enum Waits {
    Opens(OnLauncher),
    Started(OnStart),
    Used(OnUse),
    Installed(OnInstall),
    May(OnPermissions),
    Permitted(OnDone),
    Removed(OnDone),
}

impl std::fmt::Debug for Waits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Opens(_) => "Opens",
            Self::Started(_) => "Started",
            Self::Used(_) => "Used",
            Self::Installed(_) => "Installed",
            Self::May(_) => "May",
            Self::Permitted(_) => "Permitted",
            Self::Removed(_) => "Removed",
        })
    }
}

/// That Android.
#[derive(Debug, Default)]
pub(crate) struct Far {
    link: OnceLock<Link>,
    asked: AtomicU32,
    waits: Mutex<HashMap<u32, Waits>>,
    /// What is pressed on this window.
    touched: AtomicBool,
    keys: Mutex<BTreeSet<u16>>,
    /// What its keys type, if macOS has said.
    layout: Mutex<Option<Layout>>,
    /// The game controllers there are, and how they are held.
    pads: Mutex<BTreeMap<u8, Pad>>,
}

/// The one there is.
pub(crate) fn far() -> &'static Arc<Far> {
    static FAR: OnceLock<Arc<Far>> = OnceLock::new();
    FAR.get_or_init(Arc::default)
}

impl Far {
    pub(super) fn say(&self, message: Message) {
        // Nothing is to be done before it is there.
        if let Some(link) = self.link.get() {
            link.say(message);
        }
    }

    /// Asks what `message` makes of a number for it, for `waits`.
    fn ask(&self, waits: Waits, message: impl FnOnce(u32) -> Message) {
        let asked = self.asked.fetch_add(1, Ordering::Relaxed);
        lock(&self.waits).insert(asked, waits);
        self.say(message(asked));
    }

    /// The notification with `key` was clicked.
    pub(super) fn noticed(&self, key: &str) {
        self.say(Message::Clicked { key: key.into() });
    }

    /// The user signed in, which led back to `link`. Without one, macOS cannot
    /// have them do so.
    pub(super) fn signed(&self, link: Option<String>) {
        self.say(Message::Signed { link });
    }

    /// The Mac is at `position`.
    pub(super) fn located(&self, position: Position) {
        let Position {
            at,
            within,
            height,
            speed,
            course,
        } = position;
        self.say(Message::Located {
            at,
            within,
            height,
            speed,
            course,
        });
    }

    fn answered(&self, asked: u32) -> Option<Waits> {
        lock(&self.waits).remove(&asked)
    }
}

impl Manage for Arc<Far> {
    fn front(&self, on_task: OnTask) {
        // The app here is all there is to see.
        on_task(None);
    }

    fn open(&self, display: Display, _: Arc<dyn Screen>, _: Option<&Task>) -> i64 {
        self.say(Message::Open {
            width: display.width,
            height: display.height,
            dpi: display.dpi,
            hertz: display.hertz,
        });
        // Android heard nothing of them before.
        for (&which, &pad) in lock(&self.pads).iter() {
            self.say(held(which, pad));
        }
        // It has one, whichever ID Android knows it by.
        FIRST
    }

    fn launcher(&self, package: &str, on_launcher: OnLauncher) {
        self.ask(Waits::Opens(on_launcher), |asked| Message::WhatOpens {
            asked,
            package: package.to_owned(),
        });
    }

    fn start(&self, _: i64, launcher: &Launcher, on_start: OnStart) {
        self.ask(Waits::Started(on_start), |asked| Message::Start {
            asked,
            package: launcher.package.clone(),
            class: launcher.class.clone(),
        });
    }

    fn resize(&self, _: i64, (width, height): (i32, i32)) {
        self.say(Message::Resize { width, height });
    }

    fn turns(&self, _: i64, does: bool) {
        self.say(Message::Turns { does });
    }

    fn close(&self, _: i64) {
        // This process ends with its window, and the other hears of that.
    }

    fn is_used(&self, _: i64, on_use: OnUse) {
        self.ask(Waits::Used(on_use), |asked| Message::IsUsed { asked });
    }

    fn focus(&self, id: i64) {
        self.say(Message::Focus { here: id == FIRST });
    }

    fn mouse(&self, _: i64, what: Mouse) {
        self.say(match what {
            Mouse::At(x, y) => Message::MouseAt { x, y },
            Mouse::Pressed(x, y) => Message::MousePressed { x, y },
            Mouse::Released => Message::MouseReleased {},
            Mouse::Gone => Message::MouseGone {},
        });
    }

    fn install(&self, apks: Vec<String>, on_install: OnInstall) {
        self.ask(Waits::Installed(on_install), |asked| Message::Install {
            asked,
            apks,
        });
    }

    fn remove(&self, package: String, on_done: OnDone) {
        self.ask(Waits::Removed(on_done), |asked| Message::Remove {
            asked,
            package,
        });
    }

    fn permissions(&self, package: String, on_permissions: OnPermissions) {
        self.ask(Waits::May(on_permissions), |asked| Message::WhatMay {
            asked,
            package,
        });
    }

    fn added(&self, names: Vec<String>) {
        self.say(Message::Added { names });
    }

    fn permit(&self, package: String, names: Vec<String>, gives: bool, on_done: OnDone) {
        self.ask(Waits::Permitted(on_done), |asked| Message::Permit {
            asked,
            package,
            names,
            gives,
        });
    }
}

/// Says that game controller `which` is held as `pad` says.
fn held(which: u8, pad: Pad) -> Message {
    Message::Pad {
        which,
        held: pad.held,
        sticks: (pad.left, pad.right),
        pulled: pad.pulled,
    }
}

impl Input for Far {
    fn pad(&self, which: usize, pad: Option<Pad>) {
        let which = u8::try_from(which).expect("one of few");
        let mut pads = lock(&self.pads);
        let before = match pad {
            Some(pad) => pads.insert(which, pad),
            None => pads.remove(&which),
        };
        // Said in the order it happens, and what has not changed is not.
        if before != pad {
            self.say(pad.map_or(Message::NoPad { which }, |pad| held(which, pad)));
        }
    }

    fn button(&self, button: Button, down: bool) {
        let which = Button::ALL.iter().position(|&other| other == button);
        let which = which.and_then(|which| u8::try_from(which).ok());
        self.say(Message::Button {
            which: which.expect("one of few"),
            down,
        });
    }

    fn fingers(&self, fingers: [Option<(i32, i32)>; 2]) {
        let touches = fingers != [None; 2];
        if self.touched.swap(touches, Ordering::Relaxed) || touches {
            let [first, second] = fingers;
            self.say(Message::Fingers { first, second });
        }
    }

    fn is_touched(&self) -> bool {
        self.touched.load(Ordering::Relaxed)
    }

    fn take_back(&self) {
        if self.touched.swap(false, Ordering::Relaxed) {
            self.say(Message::TakeBack {});
        }
    }

    fn key(&self, code: u16, down: bool) {
        if code == CAPS_LOCK {
            // Another program's window may have changed it since.
            self.say(Message::Key { code, down });
            return;
        }
        let mut keys = lock(&self.keys);
        let changed = if down {
            keys.insert(code)
        } else {
            keys.remove(&code)
        };
        if changed {
            self.say(Message::Key { code, down });
        }
    }

    fn is_down(&self, code: u16) -> bool {
        lock(&self.keys).contains(&code)
    }

    fn types(&self, layout: Layout) {
        let typed = layout.to_numbers();
        *lock(&self.layout) = Some(layout);
        self.say(Message::Types { typed });
    }

    fn looks(&self, Looks { zone, dark }: Looks) {
        self.say(Message::Looks { zone, dark });
    }

    fn write(&self, text: &Text) {
        self.say(match text.clone() {
            Text::Composing(text) => Message::Composing { text },
            Text::Done(text) => Message::Done { text },
        });
    }

    fn edit(&self, edit: Edit) {
        let which = Edit::ALL.iter().position(|&other| other == edit);
        let which = which.and_then(|which| u8::try_from(which).ok());
        self.say(Message::Edit {
            which: which.expect("one of few"),
        });
    }

    fn release(&self) {
        let touched = self.touched.swap(false, Ordering::Relaxed);
        let keys = std::mem::take(&mut *lock(&self.keys));
        // Others may have keys down, which these are shared with.
        if touched || !keys.is_empty() {
            self.say(Message::Release {});
        }
    }
}

/// Joins the Android of `setup`, or has the budwood at `program` start one with
/// `arguments`, for a screen of `hertz`, and does what it says for as long as it runs. `on_up` is called once Android has started,
/// and must not wait. Gives why it cannot go on.
pub(crate) fn join(
    setup: &Setup,
    program: &Path,
    hertz: u16,
    arguments: &[OsString],
    on_up: fn(),
) -> String {
    for _ in 0..TRIES {
        let port = format!("io.github.gonokie.budwood.app.{}", std::process::id());
        let Some(pictures) = Named::new(&port) else {
            return "macOS does not let budwood share pictures".into();
        };
        let (link, mut heard) = match connect(setup, program, hertz, arguments).map(talk) {
            Ok(Ok(both)) => both,
            Ok(Err(e)) => return format!("cannot reach Android: {e}"),
            Err(why) => return why,
        };
        link.say(Message::Hello {
            protocol: PROTOCOL,
            network: serving::network(setup),
            port,
        });
        match heard.next() {
            Some(Message::Welcome { up, lit }) => {
                let far = far();
                // It is welcome once.
                let _ = far.link.set(link);
                let typed = lock(&far.layout).as_ref().map(Layout::to_numbers);
                if let Some(typed) = typed {
                    far.say(Message::Types { typed });
                }
                LIT.store(lit, Ordering::Relaxed);
                app::serve(Arc::clone(far));
                if up {
                    on_up();
                }
                let mut shows = Shows {
                    pictures,
                    on_up,
                    has: HashMap::new(),
                    kept: VecDeque::new(),
                };
                while let Some(message) = heard.next() {
                    if let Err(why) = shows.take(message, far) {
                        return why;
                    }
                }
                return "Android has ended".into();
            }
            Some(Message::Refused { why }) => return why,
            // It was about to end.
            _ => {}
        }
    }
    "Android ends as soon as it starts".into()
}

/// The pictures the window shows.
struct Shows {
    pictures: Named,
    on_up: fn(),
    has: HashMap<u32, Surface>,
    /// Those that may be on the screen, the latest last.
    kept: VecDeque<u32>,
}

impl Shows {
    /// Does what `message` says, or gives why it cannot.
    fn take(&mut self, message: Message, far: &Far) -> Result<(), String> {
        match message {
            Message::Refused { why } => return Err(why),
            Message::Up {} => (self.on_up)(),
            Message::Lit { on } => LIT.store(on, Ordering::Relaxed),
            Message::Writes { is } => text::want(is),
            Message::Opens { asked, known } => {
                if let Some(Waits::Opens(on_launcher)) = far.answered(asked) {
                    let launcher = |(package, class)| Launcher { package, class };
                    on_launcher(known.map(|names| names.map(launcher)));
                }
            }
            Message::Started { asked, has } => {
                if let Some(Waits::Started(on_start)) = far.answered(asked) {
                    on_start(has);
                }
            }
            Message::Used { asked, known } => {
                if let Some(Waits::Used(on_use)) = far.answered(asked) {
                    on_use(known);
                }
            }
            Message::Installed { asked, why } => {
                if let Some(Waits::Installed(on_install)) = far.answered(asked) {
                    on_install(why.map_or(Ok(()), Err));
                }
            }
            Message::May { asked, known, why } => {
                if let Some(Waits::May(on_permissions)) = far.answered(asked) {
                    let part = |(name, (is_given, is_fixed))| Permission {
                        name,
                        is_given,
                        is_fixed,
                    };
                    let known = known.into_iter().map(part).collect();
                    on_permissions(why.map_or(Ok(known), Err));
                }
            }
            Message::Permitted { asked, why } => {
                if let Some(Waits::Permitted(on_done)) = far.answered(asked) {
                    on_done(why.map_or(Ok(()), Err));
                }
            }
            Message::Removed { asked, why } => {
                if let Some(Waits::Removed(on_done)) = far.answered(asked) {
                    on_done(why.map_or(Ok(()), Err));
                }
            }
            Message::Covered { is } => app::cover(is),
            Message::Front {} => app::come_to_front(),
            Message::Elsewhere { pid } => app::give_way(pid),
            Message::Noticed {
                key,
                title,
                text,
                quiet,
            } => notify::show(key, title, text, quiet),
            Message::Unnoticed { key } => notify::hide(&key),
            Message::Locate { wanted } => place::want(wanted),
            Message::Film { wanted } => film::want(wanted),
            Message::Listen { wanted } => listen::want(wanted),
            Message::Copied { text, hidden } => board::put(Copied { text, hidden }),
            Message::Seen { number } => film::again(number),
            Message::Sheet { number } => {
                let right = self.pictures.receive();
                let sheet = right.and_then(|right| film::Sheet::from_right(&right));
                film::take(number, sheet.ok_or("Android's memory does not arrive")?);
            }
            Message::SignIn { link, scheme } => signs::begin(&link, &scheme),
            Message::Lent { number, first } => {
                if first {
                    // The layer keeps the one it shows.
                    self.has.clear();
                    self.kept.clear();
                }
                let right = self.pictures.receive();
                let surface = right.and_then(|right| Surface::from_right(&right));
                let surface = surface.ok_or("Android's pictures do not arrive")?;
                self.has.insert(number, surface);
            }
            Message::Shows {
                number,
                turn,
                filled,
            } => {
                let picture = number.and_then(|number| self.has.get(&number));
                let turn = Turn::from_rotation(turn).unwrap_or_default();
                app::present(picture, turn, filled);
                if let Some(number) = number {
                    self.kept.retain(|&other| other != number);
                    self.kept.push_back(number);
                }
                while self.kept.len() > KEPT {
                    let number = self.kept.pop_front().expect("more than none");
                    far.say(Message::Returned { number });
                }
            }
            // What only an app says.
            _ => {}
        }
        Ok(())
    }
}

/// Reaches the budwood that runs the Android of `setup`, or one at `program`
/// that is started with `arguments`, for a screen of `hertz`.
fn connect(
    setup: &Setup,
    program: &Path,
    hertz: u16,
    arguments: &[OsString],
) -> Result<UnixStream, String> {
    let path = serving::socket(&setup.root)
        .ok_or_else(|| format!("root {} is not a directory", setup.root.display()))?;
    let start = Instant::now();
    let (mut started, mut ended) = (None, None);
    loop {
        if let Ok(stream) = UnixStream::connect(&path) {
            return Ok(stream);
        }
        let (child, log) = match &mut started {
            Some(started) => started,
            None => started.insert(launch(&setup.root, program, hertz, arguments)?),
        };
        // Another app may have started one at the same time, which this one's
        // has made way for.
        if !matches!(child.try_wait(), Ok(None)) {
            ended.get_or_insert_with(Instant::now);
        }
        let has_ended = ended.is_some_and(|ended: Instant| ended.elapsed() > ENDED);
        if has_ended || start.elapsed() > STARTS {
            // Most likely a phone's window has it.
            serving::claim(&setup.root)?;
            return Err(format!("Android did not start. {} says why", log.display()));
        }
        std::thread::sleep(LOOKS);
    }
}

/// Where the budwood that runs the Android under `root` writes what happens.
pub(crate) fn log(root: &Path) -> Option<PathBuf> {
    let name = serving::name(root).unwrap_or_default();
    let log = format!("Library/Logs/budwood/android-{name}.log");
    Some(std::env::home_dir()?.join(log))
}

/// Starts the budwood at `program` to run Android, and gives where it writes
/// what happens.
fn launch(
    root: &Path,
    program: &Path,
    hertz: u16,
    arguments: &[OsString],
) -> Result<(Child, PathBuf), String> {
    let log = log(root).ok_or("there is no home folder")?;
    let logs = log.parent().expect("in a directory");
    let failed = |e| format!("cannot write {}: {e}", log.display());
    std::fs::create_dir_all(logs).map_err(failed)?;
    // Another app may have started one at the same time, which writes here too:
    // the one that gets to run Android begins the file anew.
    let mut options = File::options();
    let file = options.append(true).create(true).open(&log);
    let file = file.map_err(failed)?;
    let again = file.try_clone().map_err(failed)?;
    let child = Command::new(program)
        .arg("--serve")
        .arg(hertz.to_string())
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(again)
        // Control-C in a Terminal is for the app alone.
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot start Android: {e}"))?;
    Ok((child, log))
}
