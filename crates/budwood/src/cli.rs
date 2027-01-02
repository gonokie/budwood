//! Command-line parsing.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use lx::layout::{HOST_PAGE_SIZE, RAM_MAX_SIZE};

use lx::fs::SocketType;

use crate::gnss::Position;
use crate::machine::{Config, InitSocket};

/// The most guest RAM without asking for more. Guest RAM and windows on
/// files share the guest's physical addresses, and Android needs many.
const DEFAULT_MEMORY_MAX_MIB: u64 = 16 << 10;
/// The least, for Android's home screen to start.
const MIN_DEFAULT_MEMORY_MIB: u64 = 4 << 10;
/// The most guest RAM the IPA layout allows.
const MAX_MEMORY_MIB: u64 = RAM_MAX_SIZE >> 20;

/// Usage text for `--help`.
pub const USAGE: &str = "\
Run an AArch64 Linux program on macOS.

Usage: budwood [OPTIONS] <PROGRAM> [ARGS...]
       budwood --root <DIR> --app <PACKAGE> [OPTIONS]
       budwood --root <DIR> --window [OPTIONS]
       budwood --prepare <DIR> [--accept-terms | --image <ZIP>]
       budwood --root <DIR> [OPTIONS] --install [--yes] <APK>...
       budwood --root <DIR> [OPTIONS] --make-app <PACKAGE>

PROGRAM is a path in the guest's file system: under --root if given. Without
one, --app and --window start Android, as its init would start Zygote.

Options:
      --root <DIR>     Use DIR as the guest's root directory [default: /]
      --trace          Print every system call to stderr
      --permissive     Return ENOSYS for unimplemented system calls instead of stopping
      --memory <MIB>   Guest RAM in MiB [default: half the Mac's, up to
                       16384]. It is taken from macOS as programs use it, and
                       given back as they free it
      --stdio <inherit|null>
                       Give the program budwood's standard streams
                       (inherit, the default) or /dev/null, as Android's
                       init gives its services; budwood's own output still
                       goes to its stderr
      --socket <NAME[:TYPE]>
                       Bind a socket at /dev/socket/NAME and pass it in
                       ANDROID_SOCKET_NAME, as Android's init does; TYPE is
                       stream (default), dgram or seqpacket. Needs --root.
                       With an Android root, zygote also starts the
                       services system_server needs, such as keystore2
      --vulkan <LIBRARY>
                       Draw with the Vulkan library at LIBRARY on the Mac,
                       such as libMoltenVK.dylib. Needs an Android root.
                       Experimental
      --window         Show Android's display in a macOS window. Needs an
                       Android root. The mouse is a finger on it
      --app <PACKAGE>  Open the installed app PACKAGE, such as
                       com.android.settings, in a macOS window of its own, and
                       show no phone. Apps of one root opened so share one
                       Android, which starts with the first and ends a while
                       after the last. Needs what --window does
      --network        Let programs use the Mac's network: TCP and UDP. They
                       reach each other on 127.0.0.1, but not the Mac itself,
                       and nothing outside can connect to them. The default
                       with an Android root
      --no-network     Keep programs off the network
      --network-allow <ADDRESS:PORT>
                       As --network, and let programs reach this address of
                       the Mac itself, such as 127.0.0.1:8080. May be given
                       again for others
      --location <LATITUDE,LONGITUDE>
                       Tell Android that it is there, such as 48.8584,2.2945,
                       and not ask macOS where the Mac is. Only an app that
                       was made a Mac app can ask macOS
      --camera <PICTURE>
                       Have Android's cameras see the picture in this file,
                       and not what the Mac's camera does. Only an app that
                       was made a Mac app can use that
      --microphone <SOUND>
                       Have Android's microphone hear the sound in this file,
                       over and over, and not what the Mac's does. Only an app
                       that was made a Mac app can use that
      --prepare <DIR>  Make an Android root at DIR, for --root. Android's
                       image, of 811 MB, is downloaded from Google, whose
                       terms have to be accepted with --accept-terms, unless
                       --image names one that is there
      --install [--yes] <APK>...
                       Install an app in Android: its APK, or all APKs that are
                       its parts. Android starts for that if no app is open.
                       budwood does not know whether the app is safe, and asks
                       you first, unless there is --yes
      --make-app <PACKAGE>
                       Make a Mac app of the installed app PACKAGE in
                       ~/Applications, which opens it with this --root, and
                       the --vulkan and network options given before this one
  -h, --help           Print help
  -V, --version        Print version

Exit status is the program's own, 128+N if it is killed by signal N, or 125
if budwood itself fails.";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Run a program.
    Run {
        /// Runtime options.
        config: Config,
        /// The host directory to use as the guest's `/`, if not the host's.
        root: Option<PathBuf>,
        /// Sockets to make for the program.
        sockets: Vec<InitSocket>,
        /// The host's Vulkan library to draw with.
        vulkan: Option<PathBuf>,
        /// Whether to show Android's display in a macOS window.
        window: bool,
        /// The app to show alone in windows, if one is.
        app: Option<String>,
        /// The rate of the Mac's screen, if this is to run Android for the apps
        /// that join it.
        serves: Option<u16>,
        /// Where Android is told that it is, if not where macOS says.
        location: Option<Position>,
        /// The picture Android's cameras see, if not what the Mac's does.
        camera: Option<PathBuf>,
        /// The sound its microphone hears, if not what the Mac's does.
        microphone: Option<PathBuf>,
        /// Whether the network was turned off, and so stays off for Android.
        offline: bool,
        /// Whether no program was given, and so Android starts.
        boots: bool,
        /// The program's guest path.
        program: OsString,
        /// Its arguments, including `argv[0]`.
        args: Vec<OsString>,
    },
    /// Make an Android root.
    Prepare {
        /// Where.
        root: PathBuf,
        /// The image to make it from, if it is not to be downloaded.
        image: Option<PathBuf>,
        /// Whether the user accepts Google's terms for the image.
        accepts: bool,
    },
    /// Do something with Android's apps, and end.
    Manage {
        /// Android's root.
        root: PathBuf,
        /// The host's Vulkan library to draw with.
        vulkan: Option<PathBuf>,
        /// What of the Mac's network apps reach besides the internet. Nothing
        /// if they have no network.
        network: Option<Vec<SocketAddr>>,
        /// What to do.
        does: Manage,
    },
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

/// What there is to do with Android's apps.
#[derive(Debug, PartialEq, Eq)]
pub enum Manage {
    /// Install an app.
    Install {
        /// Its parts.
        apks: Vec<PathBuf>,
        /// Whether the user need not be asked.
        agrees: bool,
    },
    /// Make a Mac app of this package's.
    MakeApp(String),
}

/// The guest RAM to have on a Mac with `memory` bytes: half of it, in whole
/// MiB. Only what programs use of it is taken.
fn default_memory(memory: u64) -> u64 {
    ((memory / 2) >> 20).clamp(MIN_DEFAULT_MEMORY_MIB, DEFAULT_MEMORY_MAX_MIB) << 20
}

/// The Mac's memory in bytes, or 0 if macOS does not say.
fn mac_memory() -> u64 {
    lx::system_number(c"hw.memsize").unwrap_or(0)
}

/// Parses arguments (without the executable name). Options end at the first
/// non-option argument, which is the program; everything after it belongs to
/// the program.
pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut config = Config {
        ram_size: default_memory(mac_memory()),
        trace: false,
        permissive: false,
        null_stdio: false,
        network: None,
    };
    let mut root = None;
    let mut sockets = Vec::new();
    let mut vulkan = None;
    let mut window = false;
    let mut app = None;
    let mut offline = false;
    let mut serves = None;
    let mut location = None;
    let mut camera = None;
    let mut microphone = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("-V" | "--version") => return Ok(Command::Version),
            Some("--prepare") => {
                let root = args.next().ok_or("--prepare needs a value")?;
                return parse_prepare(root.into(), args);
            }
            Some("--trace") => config.trace = true,
            Some("--window") => window = true,
            Some("--app") => {
                app = Some(parse_app("--app", args.next())?);
                window = true;
            }
            Some(option @ ("--install" | "--make-app")) => {
                let does = if option == "--install" {
                    parse_install(args)?
                } else {
                    let package = parse_app(option, args.next())?;
                    if let Some(other) = args.next() {
                        let other = other.to_string_lossy();
                        return Err(format!("{option} takes one package, and not {other}"));
                    }
                    Manage::MakeApp(package)
                };
                return Ok(Command::Manage {
                    root: root.ok_or_else(|| format!("{option} needs --root before it"))?,
                    vulkan,
                    // Android has one unless it was turned off.
                    network: (!offline).then(|| config.network.unwrap_or_default()),
                    does,
                });
            }
            // For budwood's own use, before the arguments of an app.
            Some("--serve") => {
                let value = args.next().ok_or("--serve needs a value")?;
                let rate = value.to_str().and_then(|rate| rate.parse().ok());
                serves = Some(rate.ok_or("invalid --serve value")?);
            }
            Some("--permissive") => config.permissive = true,
            Some("--memory") => {
                let value = args.next().ok_or("--memory needs a value")?;
                config.ram_size = parse_memory(&value)?;
            }
            Some("--stdio") => {
                let value = args.next().ok_or("--stdio needs a value")?;
                config.null_stdio = match value.to_str() {
                    Some("inherit") => false,
                    Some("null") => true,
                    _ => return Err(format!("invalid --stdio value {}", value.to_string_lossy())),
                };
            }
            Some("--root") => {
                root = Some(PathBuf::from(args.next().ok_or("--root needs a value")?));
            }
            Some("--socket") => {
                let value = args.next().ok_or("--socket needs a value")?;
                sockets.push(parse_socket(&value)?);
            }
            Some("--network") => {
                config.network.get_or_insert_default();
                offline = false;
            }
            Some("--network-allow") => {
                let value = args.next().ok_or("--network-allow needs a value")?;
                let address = parse_address(&value)?;
                config.network.get_or_insert_default().push(address);
                offline = false;
            }
            Some("--no-network") => {
                config.network = None;
                offline = true;
            }
            Some("--location") => {
                let value = args.next().ok_or("--location needs a value")?;
                let position = value.to_str().and_then(Position::parse);
                location = Some(position.ok_or_else(|| {
                    format!("invalid --location value {}", value.to_string_lossy())
                })?);
            }
            Some("--camera") => {
                camera = Some(PathBuf::from(args.next().ok_or("--camera needs a value")?));
            }
            Some("--microphone") => {
                let sound = args.next().ok_or("--microphone needs a value")?;
                microphone = Some(PathBuf::from(sound));
            }
            Some("--vulkan") => {
                vulkan = Some(PathBuf::from(args.next().ok_or("--vulkan needs a value")?));
            }
            Some("--") => {
                let program = args.next().ok_or("missing program")?;
                let options = (
                    root, sockets, vulkan, window, app, offline, serves, location, camera,
                    microphone,
                );
                return Ok(run(config, options, program, args));
            }
            Some(option) if option.starts_with('-') => {
                return Err(format!("unknown option {option}"));
            }
            _ => {
                let options = (
                    root, sockets, vulkan, window, app, offline, serves, location, camera,
                    microphone,
                );
                return Ok(run(config, options, arg, args));
            }
        }
    }
    if !window || root.is_none() {
        return Err("missing program".into());
    }
    // As init starts Zygote.
    config.permissive = true;
    config.null_stdio = true;
    for name in ["zygote", "usap_pool_primary:seqpacket"] {
        let socket = parse_socket(&name.into())?;
        if !sockets.iter().any(|other| other.name == socket.name) {
            sockets.push(socket);
        }
    }
    let options = (
        root, sockets, vulkan, window, app, offline, serves, location, camera, microphone,
    );
    let zygote = ZYGOTE.iter().map(OsString::from);
    let mut command = run(config, options, "/system/bin/app_process64".into(), zygote);
    if let Command::Run { boots, .. } = &mut command {
        *boots = true;
    }
    Ok(command)
}

/// What is after `--prepare` and its value.
fn parse_prepare(
    root: PathBuf,
    mut args: impl Iterator<Item = OsString>,
) -> Result<Command, String> {
    let (mut image, mut accepts) = (None, false);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--image") => {
                image = Some(PathBuf::from(args.next().ok_or("--image needs a value")?));
            }
            Some("--accept-terms") => accepts = true,
            _ => {
                let arg = arg.to_string_lossy();
                return Err(format!("--prepare does not take {arg}"));
            }
        }
    }
    Ok(Command::Prepare {
        root,
        image,
        accepts,
    })
}

/// What is after `--install`.
fn parse_install(args: impl Iterator<Item = OsString>) -> Result<Manage, String> {
    let (mut apks, mut agrees) = (Vec::new(), false);
    for arg in args {
        match arg.to_str() {
            Some("--yes") => agrees = true,
            Some(option) if option.starts_with('-') => {
                return Err(format!(
                    "--install does not take {option}. Other options go before it"
                ));
            }
            _ => apks.push(PathBuf::from(arg)),
        }
    }
    if apks.is_empty() {
        return Err("--install needs an APK".into());
    }
    Ok(Manage::Install { apks, agrees })
}

/// Zygote's arguments, as its `.rc` file has them.
const ZYGOTE: [&str; 5] = [
    "-Xzygote",
    "/system/bin",
    "--zygote",
    "--start-system-server",
    "--socket-name=zygote",
];

/// The options besides [`Config`]'s, in [`Command::Run`]'s order.
type Options = (
    Option<PathBuf>,
    Vec<InitSocket>,
    Option<PathBuf>,
    bool,
    Option<String>,
    bool,
    Option<u16>,
    Option<Position>,
    Option<PathBuf>,
    Option<PathBuf>,
);

fn run(
    config: Config,
    (root, sockets, vulkan, window, app, offline, serves, location, camera, microphone): Options,
    program: OsString,
    rest: impl Iterator<Item = OsString>,
) -> Command {
    let args = core::iter::once(program.clone()).chain(rest).collect();
    Command::Run {
        config,
        root,
        sockets,
        vulkan,
        window,
        app,
        offline,
        serves,
        location,
        camera,
        microphone,
        boots: false,
        program,
        args,
    }
}

/// The value of `option`: a package's name.
fn parse_app(option: &str, value: Option<OsString>) -> Result<String, String> {
    let value = value.ok_or_else(|| format!("{option} needs a value"))?;
    let legal = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    value
        .to_str()
        .filter(|name| !name.is_empty() && name.chars().all(legal))
        .map(str::to_owned)
        .ok_or_else(|| format!("invalid {option} value {}", value.to_string_lossy()))
}

/// A `--network-allow` value: `ADDRESS:PORT`.
fn parse_address(value: &OsString) -> Result<SocketAddr, String> {
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| format!("invalid --network-allow value {}", value.to_string_lossy()))
}

/// A `--socket` value: `NAME` or `NAME:TYPE`.
fn parse_socket(value: &OsString) -> Result<InitSocket, String> {
    let invalid = || format!("invalid --socket value {}", value.to_string_lossy());
    let value = value.to_str().ok_or_else(invalid)?;
    let (name, kind) = value.split_once(':').unwrap_or((value, "stream"));
    let kind = match kind {
        "stream" => SocketType::Stream,
        "dgram" => SocketType::Datagram,
        "seqpacket" => SocketType::SeqPacket,
        _ => return Err(invalid()),
    };
    if name.is_empty() || name.contains(['/', '\0']) || name == "." || name == ".." {
        return Err(invalid());
    }
    Ok(InitSocket {
        name: name.to_owned(),
        kind,
    })
}

fn parse_memory(value: &OsString) -> Result<u64, String> {
    let mib: u64 = value
        .to_str()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid --memory value {}", value.to_string_lossy()))?;
    if !(16..=MAX_MEMORY_MIB).contains(&mib) {
        return Err(format!(
            "--memory must be between 16 and {MAX_MEMORY_MIB} MiB"
        ));
    }
    let bytes = mib << 20;
    debug_assert_eq!(bytes % HOST_PAGE_SIZE, 0);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn android_starts_without_a_program() {
        let args = ["--root", "/r", "--app", "a.b"];
        let Ok(Command::Run {
            config,
            sockets,
            boots,
            program,
            args,
            ..
        }) = parse_strs(&args)
        else {
            panic!("expected Run");
        };
        assert!(boots && config.permissive && config.null_stdio);
        let names: Vec<_> = sockets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["zygote", "usap_pool_primary"]);
        assert_eq!(program, "/system/bin/app_process64");
        assert_eq!((args.len(), &args[0]), (6, &program));
        for few in [&["--root", "/r"][..], &["--app", "a.b"], &["--window"]] {
            assert_eq!(parse_strs(few), Err("missing program".into()), "{few:?}");
        }
    }

    #[test]
    fn apps_are_installed_and_made_mac_apps() {
        let manage = |vulkan: Option<&str>, network, does| {
            Ok(Command::Manage {
                root: "/r".into(),
                vulkan: vulkan.map(PathBuf::from),
                network,
                does,
            })
        };
        let install = |agrees| Manage::Install {
            apks: vec!["a.apk".into(), "b.apk".into()],
            agrees,
        };
        let on = || Some(Vec::new());
        let args = ["--root", "/r", "--install", "a.apk", "b.apk"];
        assert_eq!(parse_strs(&args), manage(None, on(), install(false)));
        let args = [
            "--root",
            "/r",
            "--no-network",
            "--install",
            "a.apk",
            "b.apk",
            "--yes",
        ];
        assert_eq!(parse_strs(&args), manage(None, None, install(true)));
        let args = ["--root", "/r", "--vulkan", "/v", "--make-app", "a.b"];
        let made = Manage::MakeApp("a.b".into());
        assert_eq!(parse_strs(&args), manage(Some("/v"), on(), made));
        for wrong in [
            &["--install", "a.apk"][..],
            &["--make-app", "a.b"],
            &["--root", "/r", "--install"],
            &["--root", "/r", "--install", "--yes"],
            &["--root", "/r", "--install", "a.apk", "--trace"],
            &["--root", "/r", "--make-app"],
            &["--root", "/r", "--make-app", "a/b"],
            &["--root", "/r", "--make-app", "a.b", "c.d"],
        ] {
            assert!(parse_strs(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn android_may_be_prepared() {
        let prepare = |image: Option<&str>, accepts| Command::Prepare {
            root: "/r".into(),
            image: image.map(PathBuf::from),
            accepts,
        };
        assert_eq!(parse_strs(&["--prepare", "/r"]), Ok(prepare(None, false)));
        let all = ["--prepare", "/r", "--accept-terms", "--image", "/i"];
        assert_eq!(parse_strs(&all), Ok(prepare(Some("/i"), true)));
        assert!(parse_strs(&all[..4]).is_err());
        assert!(parse_strs(&["--prepare", "/r", "--window"]).is_err());
        assert!(parse_strs(&["--prepare"]).is_err());
    }

    #[test]
    fn android_may_run_for_apps_that_join() {
        let serves = |args: &[&str]| match parse_strs(args) {
            Ok(Command::Run { serves, .. }) => Ok(serves),
            Ok(_) => unreachable!(),
            Err(why) => Err(why),
        };
        let app = ["--serve", "120", "--root", "/r", "--app", "a.b"];
        assert_eq!(serves(&app), Ok(Some(120)));
        assert_eq!(serves(&app[2..]), Ok(None));
        assert!(serves(&["--serve", "x", "p"]).is_err());
        assert!(serves(&["--serve"]).is_err());
    }

    #[test]
    fn an_app_may_be_shown_alone() {
        let parsed = |args: &[&str]| match parse_strs(args) {
            Ok(Command::Run { window, app, .. }) => Ok((window, app)),
            Ok(_) => unreachable!(),
            Err(why) => Err(why),
        };
        let settings = Some("com.android.settings".to_owned());
        assert_eq!(
            parsed(&["--app", "com.android.settings", "p"]),
            Ok((true, settings)),
            "in a window"
        );
        assert_eq!(parsed(&["--window", "p"]), Ok((true, None)));
        for bad in ["", "a/b", "a b", "é"] {
            assert!(parsed(&["--app", bad, "p"]).is_err(), "{bad}");
        }
        assert!(parsed(&["--app"]).is_err());
    }

    #[test]
    fn sockets_as_init_makes_them() {
        let Command::Run { sockets, .. } = parse_strs(&[
            "--socket",
            "zygote",
            "--socket",
            "usap_pool_primary:seqpacket",
            "--socket",
            "logdw:dgram",
            "--socket",
            "a.b-c:stream",
            "p",
        ])
        .unwrap() else {
            panic!("expected Run");
        };
        let found: Vec<_> = sockets.iter().map(|s| (s.name.as_str(), s.kind)).collect();
        assert_eq!(
            found,
            [
                ("zygote", SocketType::Stream),
                ("usap_pool_primary", SocketType::SeqPacket),
                ("logdw", SocketType::Datagram),
                ("a.b-c", SocketType::Stream),
            ]
        );
        assert_eq!(sockets[0].path(), b"/dev/socket/zygote");
        assert_eq!(sockets[0].variable(), "ANDROID_SOCKET_zygote");
        assert_eq!(sockets[3].variable(), "ANDROID_SOCKET_a_b_c");
        for bad in ["", ":stream", "a/b", "..", ".", "z:raw", "z:"] {
            assert_eq!(
                parse_strs(&["--socket", bad, "p"]),
                Err(format!("invalid --socket value {bad}")),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_strs(&["--socket"]),
            Err("--socket needs a value".into())
        );
    }

    #[test]
    fn program_and_arguments() {
        let Command::Run {
            config,
            root,
            sockets,
            vulkan,
            window,
            app,
            offline,
            serves: None,
            location: None,
            camera: None,
            microphone: None,
            boots,
            program,
            args,
        } = parse_strs(&["--trace", "./hello", "--trace", "x"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert!(config.trace && !config.permissive);
        assert_eq!(root, None);
        assert!(
            sockets.is_empty()
                && vulkan.is_none()
                && !window
                && app.is_none()
                && !offline
                && !boots
        );
        assert_eq!(program, "./hello");
        assert_eq!(
            args,
            ["./hello", "--trace", "x"],
            "options after the program belong to it"
        );
        assert_eq!(config.ram_size, default_memory(mac_memory()));
    }

    #[test]
    fn the_display_is_shown_if_asked() {
        let shown = parse_strs(&["--window", "p"]);
        assert!(matches!(shown, Ok(Command::Run { window: true, .. })));
    }

    #[test]
    fn the_network_is_off_until_asked_for() {
        let network = |args: &[&str]| match parse_strs(&[args, &["p"]].concat()) {
            Ok(Command::Run { config, .. }) => config.network,
            other => panic!("{other:?}"),
        };
        assert_eq!(network(&[]), None);
        assert_eq!(network(&["--network"]), Some(Vec::new()));
        let (one, other) = ("127.0.0.1:8080", "[::1]:9");
        let both = Some(vec![one.parse().unwrap(), other.parse().unwrap()]);
        let allow = "--network-allow";
        assert_eq!(network(&[allow, one, "--network", allow, other]), both);
        for bad in ["", "localhost:80", "127.0.0.1", "127.0.0.1:x"] {
            let error = Err(format!("invalid --network-allow value {bad}"));
            assert_eq!(parse_strs(&[allow, bad, "p"]), error);
        }
        assert_eq!(network(&["--network", "--no-network"]), None);
        assert_eq!(network(&["--no-network", "--network"]), Some(Vec::new()));
        let offline = |args: &[&str]| match parse_strs(&[args, &["p"]].concat()) {
            Ok(Command::Run { offline, .. }) => offline,
            other => panic!("{other:?}"),
        };
        for (args, expected) in [
            (&[][..], false),
            (&["--no-network"], true),
            (&["--no-network", "--network"], false),
            (&["--no-network", allow, one], false),
        ] {
            assert_eq!(offline(args), expected, "{args:?}");
        }
        let error = Err("--network-allow needs a value".into());
        assert_eq!(parse_strs(&[allow]), error);
    }

    #[test]
    fn a_location_may_be_given() {
        let parsed = parse_strs(&["--location", "1.5,-2", "p"]);
        let Ok(Command::Run { location, .. }) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(location, Position::parse("1.5,-2"));
        for (args, why) in [
            (&["--location"][..], "--location needs a value"),
            (
                &["--location", "here", "p"],
                "invalid --location value here",
            ),
        ] {
            assert_eq!(parse_strs(args), Err(why.into()));
        }
    }

    #[test]
    fn a_picture_may_be_what_the_cameras_see() {
        let parsed = parse_strs(&["--camera", "a.png", "p"]);
        let Ok(Command::Run { camera, .. }) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(camera, Some("a.png".into()));
        let error = parse_strs(&["--camera"]);
        assert_eq!(error, Err("--camera needs a value".into()));
    }

    #[test]
    fn a_sound_may_be_what_the_microphone_hears() {
        let parsed = parse_strs(&["--microphone", "a.wav", "p"]);
        let Ok(Command::Run { microphone, .. }) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(microphone, Some("a.wav".into()));
        let error = parse_strs(&["--microphone"]);
        assert_eq!(error, Err("--microphone needs a value".into()));
    }

    #[test]
    fn the_vulkan_library_is_the_users() {
        let library = "/lib/libMoltenVK.dylib";
        let Command::Run { vulkan, .. } = parse_strs(&["--vulkan", library, "p"]).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(vulkan, Some(library.into()));
        let error = parse_strs(&["--vulkan"]);
        assert_eq!(error, Err("--vulkan needs a value".into()));
    }

    #[test]
    fn options() {
        let Command::Run { config, .. } =
            parse_strs(&["--permissive", "--memory", "64", "p"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert!(config.permissive && !config.null_stdio);
        assert_eq!(config.ram_size, 64 << 20);
        let stdio = |value: &str| match parse_strs(&["--stdio", value, "p"]) {
            Ok(Command::Run { config, .. }) => Ok(config.null_stdio),
            other => Err(format!("{other:?}")),
        };
        assert_eq!(stdio("null"), Ok(true));
        assert_eq!(stdio("inherit"), Ok(false));
        assert_eq!(
            parse_strs(&["--stdio", "tty", "p"]),
            Err("invalid --stdio value tty".into())
        );
        assert_eq!(
            parse_strs(&["--stdio"]),
            Err("--stdio needs a value".into())
        );
        assert_eq!(parse_strs(&["-h"]), Ok(Command::Help));
        assert_eq!(parse_strs(&["--version", "p"]), Ok(Command::Version));
        let Command::Run { program, .. } = parse_strs(&["--", "-dash"]).unwrap() else {
            panic!("expected Run")
        };
        assert_eq!(program, "-dash");
        let Command::Run { root, program, .. } =
            parse_strs(&["--root", "/tmp/android", "/system/bin/sh"]).unwrap()
        else {
            panic!("expected Run")
        };
        assert_eq!(root, Some(PathBuf::from("/tmp/android")));
        assert_eq!(program, "/system/bin/sh");
    }

    #[test]
    fn errors() {
        assert_eq!(parse_strs(&[]), Err("missing program".into()));
        assert_eq!(
            parse_strs(&["--bogus", "p"]),
            Err("unknown option --bogus".into())
        );
        assert_eq!(
            parse_strs(&["--memory"]),
            Err("--memory needs a value".into())
        );
        assert_eq!(parse_strs(&["--root"]), Err("--root needs a value".into()));
        assert!(
            parse_strs(&["--memory", "lots", "p"])
                .unwrap_err()
                .contains("invalid --memory")
        );
        assert!(
            parse_strs(&["--memory", "8", "p"])
                .unwrap_err()
                .contains("between")
        );
        assert!(
            parse_strs(&["--memory", "1000000", "p"])
                .unwrap_err()
                .contains("between")
        );
    }

    #[test]
    fn guest_ram_follows_the_macs() {
        // Macs have 8 GB or more, but virtual ones, as GitHub's are, may not.
        assert!(mac_memory() >= 2 << 30, "it is known");
        assert_eq!(default_memory(24 << 30), 12 << 30);
        assert_eq!(
            default_memory((24 << 30) + (3 << 20)),
            (12 << 30) + (1 << 20)
        );
        assert_eq!(default_memory(8 << 30), 4 << 30);
        assert_eq!(default_memory(0), 4 << 30, "unknown");
        assert_eq!(default_memory(512 << 30), 16 << 30);
    }
}
