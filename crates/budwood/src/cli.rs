//! Command-line parsing.

use std::ffi::OsString;
use std::path::PathBuf;

use lx::layout::{HOST_PAGE_SIZE, RAM_MAX_SIZE};

use lx::fs::SocketType;

use crate::machine::{Config, InitSocket};

/// Default guest RAM: 4 GiB, reserved lazily on the host.
const DEFAULT_MEMORY_MIB: u64 = 4096;
/// The most guest RAM the IPA layout allows.
const MAX_MEMORY_MIB: u64 = RAM_MAX_SIZE >> 20;

/// Usage text for `--help`.
pub const USAGE: &str = "\
Run an AArch64 Linux program on macOS.

Usage: budwood [OPTIONS] <PROGRAM> [ARGS...]

PROGRAM is a path in the guest's file system: under --root if given.

Options:
      --root <DIR>     Use DIR as the guest's root directory [default: /]
      --trace          Print every system call to stderr
      --permissive     Return ENOSYS for unimplemented system calls instead of stopping
      --memory <MIB>   Guest RAM in MiB [default: 4096]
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
                       Android root. There is no touch or keyboard yet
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
        /// The program's guest path.
        program: OsString,
        /// Its arguments, including `argv[0]`.
        args: Vec<OsString>,
    },
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

/// Parses arguments (without the executable name). Options end at the first
/// non-option argument, which is the program; everything after it belongs to
/// the program.
pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut config = Config {
        ram_size: DEFAULT_MEMORY_MIB << 20,
        trace: false,
        permissive: false,
        null_stdio: false,
    };
    let mut root = None;
    let mut sockets = Vec::new();
    let mut vulkan = None;
    let mut window = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("-V" | "--version") => return Ok(Command::Version),
            Some("--trace") => config.trace = true,
            Some("--window") => window = true,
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
            Some("--vulkan") => {
                vulkan = Some(PathBuf::from(args.next().ok_or("--vulkan needs a value")?));
            }
            Some("--") => {
                let program = args.next().ok_or("missing program")?;
                return Ok(run(config, (root, sockets, vulkan, window), program, args));
            }
            Some(option) if option.starts_with('-') => {
                return Err(format!("unknown option {option}"));
            }
            _ => return Ok(run(config, (root, sockets, vulkan, window), arg, args)),
        }
    }
    Err("missing program".into())
}

fn run(
    config: Config,
    (root, sockets, vulkan, window): (Option<PathBuf>, Vec<InitSocket>, Option<PathBuf>, bool),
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
        program,
        args,
    }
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
            program,
            args,
        } = parse_strs(&["--trace", "./hello", "--trace", "x"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert!(config.trace && !config.permissive);
        assert_eq!(root, None);
        assert!(sockets.is_empty() && vulkan.is_none() && !window);
        assert_eq!(program, "./hello");
        assert_eq!(
            args,
            ["./hello", "--trace", "x"],
            "options after the program belong to it"
        );
        assert_eq!(config.ram_size, 4096 << 20);
    }

    #[test]
    fn the_display_is_shown_if_asked() {
        let shown = parse_strs(&["--window", "p"]);
        assert!(matches!(shown, Ok(Command::Run { window: true, .. })));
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
}
