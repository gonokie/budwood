//! Android's init's services, as budwood starts them when they are asked
//! for.
//!
//! On a device, init reads each `.rc` file's `service` sections: a program
//! and its arguments, the user, groups and capabilities it runs with, the
//! sockets init makes for it, and the interfaces it serves. Init starts most
//! at boot. A `disabled` service waits to be asked: a program sets
//! `ctl.start` to its name, or servicemanager sets `ctl.interface_start` to
//! an interface it serves (`aidl/artd`) when someone waits for one that is
//! not yet registered. Init sets `init.svc.<name>` to say whether it runs.
//!
//! budwood boots no device: what an app's processes need runs because they
//! ask for it. So it reads the same sections, and starts a service when
//! asked, as init would, with its credentials, its limits, its sockets,
//! init's environment and the service's own, `/dev/null` for its standard
//! files, in a session of its own. budwood is its parent, and reaps it.
//!
//! A few services nothing asks for: their clients take them to run since
//! boot, and fail if they don't. [`BOOT`] names those system_server needs,
//! and they start with Zygote, whose socket ([`ZYGOTE`]) says it is being
//! started. The rest of what a device boots stays off.
//!
//! Users and groups are Android's, by name: [`aid`] has every one the
//! image's bionic knows.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use lx::fs::SocketType;

use crate::data;

/// The socket init makes for Zygote.
pub const ZYGOTE: &str = "zygote";

/// The services started with Zygote, in order, if the image has them.
/// They are named one by one, not by init's classes, which also hold the
/// radio's and more that no app on a Mac has a use for.
pub const BOOT: &[&str] = &[
    // Everything else is found through these two.
    "servicemanager",
    "hwservicemanager",
    // Keeps the reports of programs that crash.
    "tombstoned",
    // Keeps each package's files.
    "installd",
    // The vendor's software KeyMint, which keystore2 keeps its keys with.
    "vendor.keymint-default",
    "keystore2",
    // Read what is in sound and video files, for whoever scans shared
    // storage. Some wait for them without end, and others for five seconds
    // each time.
    "mediametrics",
    "mediaextractor",
    "media",
    // Decodes and encodes sound and video.
    "media.swcodec",
    // Mixes sound, for the speaker budwood gives it.
    crate::audio::SERVER,
    // Lets apps take pictures, with the cameras budwood gives it.
    "cameraserver",
    "statsd",
];

/// The property system_server sets once Android has started.
pub const STARTED: &str = "sys.boot_completed";
/// The services started then, in order, which are budwood's own.
pub const ONCE_STARTED: &[&str] = &[
    // First, as a device that is set up locks its screen.
    "budwood-no-lock-screen",
    "budwood-set-up-device",
    "budwood-set-up-user",
];

/// What a device's own `.rc` file would have: the device and its user are
/// marked as set up, which a setup app does, and budwood has none. Until
/// then, Settings does not open and the home button does nothing. From then
/// on Android starts at its lock screen, which a window on a Mac has no use
/// for: it is turned off, though a PIN or password still locks.
pub(crate) const DEVICE_RC: &str = "
service budwood-no-lock-screen /system/bin/cmd lock_settings set-disabled true
    user root
    disabled
    oneshot
service budwood-set-up-device /system/bin/cmd settings put global device_provisioned 1
    user root
    disabled
    oneshot
service budwood-set-up-user /system/bin/cmd settings put secure user_setup_complete 1
    user root
    disabled
    oneshot
";

/// A resource limit a service is given, as its `rlimit` option names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rlimit {
    /// Which, as Linux numbers them (`RLIMIT_*`).
    pub resource: usize,
    /// The soft limit.
    pub soft: u64,
    /// The hard limit.
    pub hard: u64,
}

/// A socket init makes for a service, as its `socket` option names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// Its name, under `/dev/socket`.
    pub name: String,
    /// Its type.
    pub kind: SocketType,
    /// Its permissions.
    pub mode: u32,
    /// Its user and group: root's unless named.
    pub owner: (u32, u32),
    /// Whether what it receives comes with the sender's credentials
    /// (`+passcred`).
    pub pass_credentials: bool,
}

/// A service, as an `.rc` file's `service` section defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// Its name.
    pub name: String,
    /// Its program and arguments, the program first.
    pub args: Vec<Vec<u8>>,
    /// Its user.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its supplementary groups.
    pub groups: Vec<u32>,
    /// The capabilities it is given, as bits, if it names any.
    pub capabilities: Option<u64>,
    /// The resource limits it is given, in place of init's.
    pub rlimits: Vec<Rlimit>,
    /// The sockets made for it.
    pub sockets: Vec<Socket>,
    /// The interfaces it serves, as `ctl.interface_start` names them:
    /// `aidl/<name>`, or `<interface>/<instance>`.
    pub interfaces: Vec<String>,
    /// Its environment, besides init's.
    pub env: Vec<(String, String)>,
}

impl Service {
    /// The program it runs.
    pub fn program(&self) -> &[u8] {
        &self.args[0]
    }
}

/// The ID of Android's user or group `name`, as the image's bionic gives
/// it (`android_filesystem_config.h`), or a number given as one.
pub fn aid(name: &str) -> Option<u32> {
    data::aid(name).or_else(|| name.parse().ok())
}

/// Linux's capability `name`, without its `CAP_`, as init's
/// `capabilities` option names them.
fn capability(name: &str) -> Option<u64> {
    const NAMES: [&str; 41] = [
        "CHOWN",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "FOWNER",
        "FSETID",
        "KILL",
        "SETGID",
        "SETUID",
        "SETPCAP",
        "LINUX_IMMUTABLE",
        "NET_BIND_SERVICE",
        "NET_BROADCAST",
        "NET_ADMIN",
        "NET_RAW",
        "IPC_LOCK",
        "IPC_OWNER",
        "SYS_MODULE",
        "SYS_RAWIO",
        "SYS_CHROOT",
        "SYS_PTRACE",
        "SYS_PACCT",
        "SYS_ADMIN",
        "SYS_BOOT",
        "SYS_NICE",
        "SYS_RESOURCE",
        "SYS_TIME",
        "SYS_TTY_CONFIG",
        "MKNOD",
        "LEASE",
        "AUDIT_WRITE",
        "AUDIT_CONTROL",
        "SETFCAP",
        "MAC_OVERRIDE",
        "MAC_ADMIN",
        "SYSLOG",
        "WAKE_ALARM",
        "BLOCK_SUSPEND",
        "AUDIT_READ",
        "PERFMON",
        "BPF",
        "CHECKPOINT_RESTORE",
    ];
    let index = NAMES.iter().position(|&n| n == name)?;
    Some(u64::try_from(index).expect("a small index"))
}

/// A `socket` option's type: `stream`, `dgram` or `seqpacket`, with
/// `+passcred` or `+listen` after it. (`+listen` says nothing to budwood:
/// the service listens on it again itself.)
fn socket_type(kind: &str) -> Option<SocketType> {
    match kind.split('+').next()? {
        "stream" => Some(SocketType::Stream),
        "dgram" => Some(SocketType::Datagram),
        "seqpacket" => Some(SocketType::SeqPacket),
        _ => None,
    }
}

/// The `rlimit` option's limit: a resource, by Linux's name in either case,
/// with or without its `RLIMIT_`, or by number, and its soft and hard
/// limits, each a number or `unlimited`.
fn rlimit(resource: &str, soft: &str, hard: &str) -> Option<Rlimit> {
    const NAMES: [&str; 16] = [
        "cpu",
        "fsize",
        "data",
        "stack",
        "core",
        "rss",
        "nproc",
        "nofile",
        "memlock",
        "as",
        "locks",
        "sigpending",
        "msgqueue",
        "nice",
        "rtprio",
        "rttime",
    ];
    let name = resource.to_ascii_lowercase();
    let name = name
        .strip_prefix("rlimit_")
        .or_else(|| name.strip_prefix("rlim_"))
        .unwrap_or(&name);
    let limit = |value: &str| match value {
        "unlimited" | "-1" => Some(u64::MAX),
        _ => value.parse().ok(),
    };
    Some(Rlimit {
        resource: NAMES
            .iter()
            .position(|&n| n == name)
            .or_else(|| name.parse().ok())?,
        soft: limit(soft)?,
        hard: limit(hard)?,
    })
}

/// The limits a `.rc` file has init set itself, with `setrlimit` as the
/// device starts, in order.
fn limits(rc: &str) -> Vec<Rlimit> {
    ["early-init", "init"]
        .into_iter()
        .flat_map(|trigger| data::commands(rc, trigger))
        .filter_map(|words| match words[..] {
            ["setrlimit", resource, soft, hard] => rlimit(resource, soft, hard),
            _ => None,
        })
        .collect()
}

/// The service a `service` line starts, with no options yet: `service`,
/// a name, a program and its arguments.
fn service_line(words: &[&str]) -> Option<Service> {
    let [_, name, args @ ..] = words else {
        return None;
    };
    if args.is_empty() {
        return None;
    }
    Some(Service {
        name: (*name).to_owned(),
        args: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        uid: 0,
        gid: 0,
        groups: Vec::new(),
        capabilities: None,
        rlimits: Vec::new(),
        sockets: Vec::new(),
        interfaces: Vec::new(),
        env: Vec::new(),
    })
}

/// Applies a service's option, as `words` gives it, to `service`. Gives
/// whether it is `override`.
fn option(service: &mut Service, words: &[&str]) -> bool {
    match words {
        ["user", user, ..] => service.uid = aid(user).unwrap_or(0),
        ["group", group, rest @ ..] => {
            service.gid = aid(group).unwrap_or(0);
            service.groups = rest.iter().filter_map(|g| aid(g)).collect();
        }
        ["capabilities", names @ ..] => {
            let set = names
                .iter()
                .filter_map(|n| capability(n))
                .fold(0, |set, n| set | 1 << n);
            service.capabilities = Some(set);
        }
        ["rlimit", resource, soft, hard] => service.rlimits.extend(rlimit(resource, soft, hard)),
        ["socket", name, options, mode, owner @ ..] => {
            let id = |name: Option<&&str>| name.and_then(|n| aid(n)).unwrap_or(0);
            if let (Some(kind), Ok(mode)) = (socket_type(options), u32::from_str_radix(mode, 8)) {
                service.sockets.push(Socket {
                    name: (*name).to_owned(),
                    kind,
                    mode,
                    owner: (id(owner.first()), id(owner.get(1))),
                    pass_credentials: options.split('+').any(|o| o == "passcred"),
                });
            }
        }
        // `aidl <name>` is `aidl/<name>` too.
        ["interface", interface, instance] => {
            service.interfaces.push(format!("{interface}/{instance}"));
        }
        ["setenv", name, value] => service.env.push(((*name).to_owned(), (*value).to_owned())),
        ["override"] => return true,
        _ => {}
    }
    false
}

/// The services `rc`, an `.rc` file, defines, in order, each with whether
/// it overrides one of the same name.
pub fn parse(rc: &str) -> Vec<(Service, bool)> {
    let mut services = Vec::new();
    let mut current: Option<(Service, bool)> = None;
    // A line ending in `\` goes on in the next.
    let mut joined = String::new();
    for line in rc.lines() {
        if let Some(start) = line.strip_suffix('\\') {
            joined.push_str(start);
            joined.push(' ');
            continue;
        }
        joined.push_str(line);
        let line = std::mem::take(&mut joined);
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.first().copied() {
            // Comments, as other words no option has, change nothing.
            None => {}
            Some("service") => {
                services.extend(current.take());
                current = service_line(&words).map(|s| (s, false));
            }
            Some("on" | "import") => services.extend(current.take()),
            Some(_) => {
                if let Some((service, overrides)) = &mut current {
                    *overrides |= option(service, &words);
                }
            }
        }
    }
    services.extend(current);
    services
}

/// The `.rc` files of the image at `root` in the order init reads them:
/// [`data::rc_files`]'s, then each APEX's, as apexd has init read them.
pub fn rc_files(root: &Path) -> Vec<PathBuf> {
    let mut files = data::rc_files(root);
    let Ok(apexes) = std::fs::read_dir(root.join("apex")) else {
        return files;
    };
    let mut apexes: Vec<PathBuf> = apexes.filter_map(|e| Some(e.ok()?.path())).collect();
    apexes.sort();
    for apex in apexes {
        files.extend(data::rc_in(&apex.join("etc")));
    }
    files
}

/// What a service is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Start, unless it runs.
    Start(usize),
    /// Stop, if it runs.
    Stop(usize),
}

/// Init's services, and which run: what control messages ask of them,
/// waiting to be done.
#[derive(Debug, Default)]
pub struct Services {
    services: Vec<Service>,
    /// The limits init sets itself, which all it starts begin with.
    limits: Vec<Rlimit>,
    state: Mutex<State>,
    asked: Condvar,
    /// What else is to happen once Android has started.
    when_up: OnceLock<fn()>,
}

#[derive(Debug, Default)]
struct State {
    /// The process each running service is, by its index.
    running: HashMap<usize, u32>,
    /// Requests not yet taken.
    requests: VecDeque<Request>,
}

impl Services {
    /// The services `rc_files` define, in order: the first of a name,
    /// unless a later one says it overrides it.
    pub fn new(rc_files: &[String]) -> Self {
        let mut services: Vec<Service> = Vec::new();
        for rc in rc_files {
            for (service, overrides) in parse(rc) {
                match services.iter().position(|s| s.name == service.name) {
                    Some(at) if overrides => services[at] = service,
                    Some(_) => {}
                    None => services.push(service),
                }
            }
        }
        Self {
            services,
            limits: rc_files.iter().flat_map(|rc| limits(rc)).collect(),
            ..Self::default()
        }
    }

    /// The services the image at `root` defines, and the device's own.
    pub fn load(root: &Path) -> Self {
        let rcs: Vec<String> = rc_files(root)
            .iter()
            .filter_map(|f| std::fs::read_to_string(f).ok())
            .chain([DEVICE_RC.to_owned()])
            .collect();
        Self::new(&rcs)
    }

    /// The limits init sets itself, in order.
    pub fn limits(&self) -> &[Rlimit] {
        &self.limits
    }

    /// The service at `index`.
    pub fn get(&self, index: usize) -> &Service {
        &self.services[index]
    }

    /// The service named `name`.
    pub fn named(&self, name: &str) -> Option<usize> {
        self.services.iter().position(|s| s.name == name)
    }

    /// The service serving `interface`.
    fn serving(&self, interface: &str) -> Option<usize> {
        self.services
            .iter()
            .position(|s| s.interfaces.iter().any(|i| i == interface))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes control message `ctl.<action>` for `target`, as init does:
    /// `start`, `stop` and `restart` a service by name, and
    /// `interface_start`, `interface_stop` and `interface_restart` the one
    /// serving an interface. Gives whether it was taken.
    pub fn control(&self, action: &str, target: &str) -> bool {
        let (verb, index) = match action.strip_prefix("interface_") {
            Some(verb) => (verb, self.serving(target)),
            None => (action, self.named(target)),
        };
        let Some(index) = index else {
            return false;
        };
        let requests: &[Request] = match verb {
            "start" => &[Request::Start(index)],
            "stop" => &[Request::Stop(index)],
            "restart" => &[Request::Stop(index), Request::Start(index)],
            _ => return false,
        };
        self.lock().requests.extend(requests);
        self.asked.notify_all();
        true
    }

    /// Asks for the services that start with Zygote ([`BOOT`]). Those the
    /// image lacks are left out, as init leaves out what it cannot find.
    pub fn boot(&self) {
        for name in BOOT {
            self.control("start", name);
        }
    }

    /// Has `then` called once Android has started. It must not wait.
    pub fn when_up(&self, then: fn()) {
        // There is one window to tell.
        let _ = self.when_up.set(then);
    }

    /// Asks for the services that start once Android has
    /// ([`ONCE_STARTED`]).
    pub fn started_up(&self) {
        for name in ONCE_STARTED {
            self.control("start", name);
        }
        if let Some(then) = self.when_up.get() {
            then();
        }
    }

    /// The next request, waiting up to `timeout` for one.
    pub fn next(&self, timeout: Duration) -> Option<Request> {
        let state = self.lock();
        let (mut state, _) = self
            .asked
            .wait_timeout_while(state, timeout, |s| s.requests.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        state.requests.pop_front()
    }

    /// The process service `index` runs as, if it runs.
    pub fn running(&self, index: usize) -> Option<u32> {
        self.lock().running.get(&index).copied()
    }

    /// Records that service `index` runs as process `pid`.
    pub fn started(&self, index: usize, pid: u32) {
        self.lock().running.insert(index, pid);
    }

    /// Records that process `pid` exited: gives the service it was, if any.
    pub fn exited(&self, pid: u32) -> Option<usize> {
        let mut state = self.lock();
        let index = state
            .running
            .iter()
            .find_map(|(&index, &p)| (p == pid).then_some(index))?;
        state.running.remove(&index);
        Some(index)
    }
}

/// The property init sets to say whether service `name` runs.
pub fn status_property(name: &str) -> String {
    format!("init.svc.{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ART: &str = "\
# The ART daemon.
service artd /apex/com.android.art/bin/artd
    interface aidl artd
    disabled  # Prevents the service from automatically starting at boot.
    oneshot
    class core
    user artd
    group artd
    capabilities DAC_OVERRIDE DAC_READ_SEARCH FOWNER CHOWN CHOWN

service artd_pre_reboot /apex/com.android.art/bin/art_exec \\
        --chroot=/mnt/pre_reboot_dexopt/chroot \\
        -- \\
        /apex/com.android.art/bin/artd --pre-reboot
    interface aidl artd_pre_reboot
    user artd

on property:sys.boot_completed=1
    start statsd
";

    const STATS: &str = "\
service statsd /apex/com.android.os.statsd/bin/statsd
    class main
    socket statsdw dgram+passcred 0222 statsd statsd
    socket bad unknown 0222
    socket plain stream+listen 0660
    rlimit memlock unlimited 65536
    rlimit nosuch 1 1
    rlimit nofile many 1
    user statsd
    group statsd log 99999 nosuchgroup
    setenv STATSD_DEBUG 1
    interface android.hardware.stats@1.0::IStats default
";

    #[test]
    fn services_are_their_programs_users_and_interfaces() {
        let services = parse(ART);
        assert_eq!(services.len(), 2);
        let (artd, overrides) = &services[0];
        assert!(!overrides);
        assert_eq!(artd.name, "artd");
        assert_eq!(artd.program(), b"/apex/com.android.art/bin/artd");
        assert_eq!(artd.args.len(), 1);
        assert_eq!((artd.uid, artd.gid), (1082, 1082));
        assert!(artd.groups.is_empty());
        assert_eq!(artd.capabilities, Some(0b1111));
        assert_eq!(artd.interfaces, ["aidl/artd"]);
        // A line ending in `\` goes on in the next.
        let pre_reboot = &services[1].0;
        assert_eq!(
            pre_reboot.args,
            [
                &b"/apex/com.android.art/bin/art_exec"[..],
                b"--chroot=/mnt/pre_reboot_dexopt/chroot",
                b"--",
                b"/apex/com.android.art/bin/artd",
                b"--pre-reboot",
            ]
        );
        // The trigger after it is not one of its options.
        assert_eq!(pre_reboot.capabilities, None);
        assert_eq!(pre_reboot.gid, 0);
    }

    #[test]
    fn init_sets_its_own_limits_as_the_device_starts() {
        let rc = "\
on init
    setrlimit memlock 65536 unlimited
on early-init
    setrlimit nice 40 40
    setrlimit nonsense 1 1
    mkdir /dev/x
on boot
    setrlimit core 1 1
service thing /system/bin/thing
    rlimit rtprio 10 10
";
        let services = Services::new(&[String::new(), rc.to_owned()]);
        let limit = |resource, soft, hard| Rlimit {
            resource,
            soft,
            hard,
        };
        let expected = [limit(13, 40, 40), limit(8, 65536, u64::MAX)];
        assert_eq!(services.limits(), expected);
    }

    #[test]
    fn sockets_groups_and_environments_are_kept() {
        let (statsd, _) = &parse(STATS)[0];
        assert_eq!(
            statsd.sockets,
            [
                Socket {
                    name: "statsdw".into(),
                    kind: SocketType::Datagram,
                    mode: 0o222,
                    owner: (1066, 1066),
                    pass_credentials: true,
                },
                Socket {
                    name: "plain".into(),
                    kind: SocketType::Stream,
                    mode: 0o660,
                    owner: (0, 0),
                    pass_credentials: false,
                },
            ]
        );
        let limit = |resource, soft, hard| Rlimit {
            resource,
            soft,
            hard,
        };
        assert_eq!(statsd.rlimits, [limit(8, u64::MAX, 65536)]);
        assert_eq!(
            rlimit("RLIMIT_CPU", "-1", "-1"),
            Some(limit(0, u64::MAX, u64::MAX))
        );
        assert_eq!(rlimit("RLIM_RTTIME", "1", "2"), Some(limit(15, 1, 2)));
        assert_eq!(rlimit("14", "10", "10"), Some(limit(14, 10, 10)));
        assert_eq!((statsd.uid, statsd.gid), (1066, 1066));
        // Groups by name or number; a name bionic doesn't know is none.
        assert_eq!(statsd.groups, [1007, 99999]);
        assert_eq!(statsd.env, [("STATSD_DEBUG".into(), "1".into())]);
        assert_eq!(
            statsd.interfaces,
            ["android.hardware.stats@1.0::IStats/default"]
        );
        for (kind, expected) in [
            ("stream", Some(SocketType::Stream)),
            ("seqpacket+listen", Some(SocketType::SeqPacket)),
            ("raw", None),
        ] {
            assert_eq!(socket_type(kind), expected, "{kind}");
        }
        assert_eq!(capability("CHECKPOINT_RESTORE"), Some(40));
        assert_eq!(capability("NO_SUCH"), None);
        assert!(parse("service lonely\n").is_empty(), "no program");
    }

    #[test]
    fn the_first_of_a_name_is_kept_unless_another_overrides_it() {
        let later = "service artd /other/artd\n    user system\n";
        let services = Services::new(&[ART.into(), later.into()]);
        assert_eq!(services.get(0).program(), b"/apex/com.android.art/bin/artd");
        let overriding = "service artd /other/artd\n    override\n    user system\n";
        let services = Services::new(&[ART.into(), overriding.into()]);
        assert_eq!(services.get(0).program(), b"/other/artd");
        assert_eq!(services.get(0).uid, 1000);
        assert_eq!(services.named("artd_pre_reboot"), Some(1));
        assert_eq!(services.named("nope"), None);
    }

    #[test]
    fn control_messages_queue_what_they_ask() {
        let services = Services::new(&[ART.into(), STATS.into()]);
        let wait = Duration::from_millis(1);
        assert!(services.control("interface_start", "aidl/artd"));
        assert!(services.control("start", "statsd"));
        assert!(services.control("interface_restart", "aidl/artd_pre_reboot"));
        assert!(services.control(
            "interface_stop",
            "android.hardware.stats@1.0::IStats/default"
        ));
        assert!(!services.control("interface_start", "aidl/nothing"));
        assert!(!services.control("start", "nothing"));
        assert!(!services.control("sigstop_on", "artd"));
        let taken: Vec<Request> = std::iter::from_fn(|| services.next(wait)).collect();
        assert_eq!(
            taken,
            [
                Request::Start(0),
                Request::Start(2),
                Request::Stop(1),
                Request::Start(1),
                Request::Stop(2),
            ]
        );
        assert_eq!(services.next(wait), None);
    }

    #[test]
    fn the_boot_services_the_image_has_are_asked_for_in_order() {
        let services = Services::new(&[
            STATS.into(),
            "service keystore2 /system/bin/keystore2\n".into(),
            "service bootanim /system/bin/bootanimation\n".into(),
        ]);
        services.boot();
        let wait = Duration::from_millis(1);
        assert_eq!(services.next(wait), Some(Request::Start(1)));
        assert_eq!(services.next(wait), Some(Request::Start(0)));
        assert_eq!(services.next(wait), None);
    }

    #[test]
    fn the_device_and_its_user_are_set_up_once_android_has_started() {
        let services = Services::load(Path::new("/nowhere"));
        services.started_up();
        let wait = Duration::from_millis(1);
        for asked in [
            "lock_settings set-disabled true",
            "settings put global device_provisioned 1",
            "settings put secure user_setup_complete 1",
        ] {
            let Some(Request::Start(index)) = services.next(wait) else {
                panic!("one for {asked}");
            };
            let service = services.get(index);
            let command = format!("/system/bin/cmd {asked}");
            let args: Vec<&[u8]> = command.split(' ').map(str::as_bytes).collect();
            assert_eq!(service.args, args);
            assert_eq!((service.uid, service.gid), (0, 0));
        }
        assert_eq!(services.next(wait), None);
    }

    #[test]
    fn running_services_are_their_processes_until_they_exit() {
        let services = Services::new(&[ART.into()]);
        assert_eq!(services.running(0), None);
        services.started(0, 42);
        assert_eq!(services.running(0), Some(42));
        assert_eq!(services.exited(7), None);
        assert_eq!(services.exited(42), Some(0));
        assert_eq!(services.running(0), None);
        assert_eq!(status_property("artd"), "init.svc.artd");
    }

    #[test]
    fn apexes_rc_files_follow_the_systems() {
        let dir = std::env::temp_dir().join(format!("budwood-init-{}", std::process::id()));
        for d in ["system/etc/init", "apex/b/etc", "apex/a/etc", "apex/c"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in [
            "system/etc/init/x.rc",
            "apex/b/etc/init.rc",
            "apex/a/etc/z.rc",
            "apex/a/etc/notes.txt",
        ] {
            std::fs::write(dir.join(f), ART).unwrap();
        }
        let files = rc_files(&dir);
        let names: Vec<String> = files
            .iter()
            .map(|f| f.strip_prefix(&dir).unwrap().display().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "system/etc/init/hw/init.rc",
                "system/etc/init/x.rc",
                "apex/a/etc/z.rc",
                "apex/b/etc/init.rc",
            ]
        );
        assert_eq!(Services::load(&dir).named("artd"), Some(0));
        assert!(rc_files(Path::new("/nonexistent")).len() == 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
