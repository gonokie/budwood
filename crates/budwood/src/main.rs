//! The `budwood` command.

#![allow(clippy::print_stdout, reason = "--help and --version print to stdout")]

use std::ffi::OsString;
use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use budwood::android::DeclaredHal;
use budwood::android::{self, AreaFull, PropertyArea};
use budwood::apexservice::{self, ApexService};
use budwood::audio;
use budwood::audio_hal;
use budwood::bpfloader;
use budwood::bundle::{self, Setup};
use budwood::camera::{self, Cameras};
use budwood::cli::{self, Command, Manage};
use budwood::codec;
use budwood::compositor::{self, Compositor, Display, HEADLESS};
use budwood::connectivity::Connectivity;
use budwood::data;
use budwood::desk::Desk;
use budwood::dnsresolver;
use budwood::gatekeeper;
use budwood::gnss::{self, Gnss, Position};
use budwood::health;
use budwood::init;
use budwood::input::{self, Inputs};
use budwood::layout;
use budwood::lmkd;
use budwood::logd;
use budwood::machine::{self, Launch, Outcome};
use budwood::microphone;
use budwood::netd;
use budwood::power;
use budwood::prepare::{self, Step};
use budwood::properties::PropertyService;
use budwood::scene::Screen;
use budwood::sensors::{self, Sensors};
use budwood::serving;
use budwood::settle;
use budwood::suspend;
use budwood::vold;
use budwood::{gralloc, mapper};
use lx::binder::host::HostService;
use lx::fs::IdMap;
use lx::process::Identity;

/// Exit status when budwood itself fails, as `env` and `timeout` use.
const EXIT_RUNTIME_ERROR: u8 = 125;
/// Exit status for usage errors.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let mut arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    // A Mac app made of an Android app has its own.
    if arguments.is_empty()
        && let Some(own) = bundle::arguments()
    {
        arguments = own;
    }
    match cli::parse(arguments.clone().into_iter()) {
        Ok(Command::Run {
            mut config,
            root,
            sockets,
            mut vulkan,
            window,
            app,
            serves,
            offline,
            location,
            camera,
            microphone,
            boots,
            program: _,
            args,
        }) => {
            if let Some(picture) = camera {
                let read = std::fs::read(&picture).map_err(|e| e.to_string());
                let shown = read.and_then(|file| camera::show(&file).map_err(str::to_owned));
                if let Err(why) = shown {
                    complain(&format!("cannot show {}: {why}", picture.display()));
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                }
            }
            if let Some(sound) = microphone
                && let Err(why) = microphone::play(sound.as_os_str())
            {
                complain(&format!("cannot play {}: {why}", sound.display()));
                return ExitCode::from(EXIT_RUNTIME_ERROR);
            }
            if boots && vulkan.is_none() {
                vulkan = bundle::vulkan();
            }
            // Android's apps expect a network, as a phone has.
            if !offline && root.as_deref().is_some_and(android::is_android_root) {
                config.network.get_or_insert_default();
            }
            if vulkan.is_some() && std::env::var_os("MVK_CONFIG_LOG_LEVEL").is_none() {
                // MoltenVK describes the GPU at each start; its errors are
                // enough.
                // SAFETY: budwood has no other threads yet.
                unsafe { std::env::set_var("MVK_CONFIG_LOG_LEVEL", "1") };
            }
            open_many_files();
            let env = match &root {
                Some(root) if boots => android::environment(root),
                _ => Vec::new(),
            };
            let setup = root
                .as_ref()
                .map(|root| set_up(root, vulkan.clone(), config.network.as_deref()));
            // The budwood that runs Android for this app does the rest.
            if let (Some(package), None) = (&app, serves) {
                let Some(setup) = setup.filter(|setup| android::is_android_root(&setup.root))
                else {
                    complain("--app needs --root with an Android system");
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                };
                complain(&budwood::window::run_app(setup, package.clone(), arguments));
                return ExitCode::from(EXIT_RUNTIME_ERROR);
            }
            let run = move |window| {
                run(
                    &config,
                    root.as_deref(),
                    sockets,
                    vulkan.as_deref(),
                    window,
                    location,
                    &args,
                    boots.then_some(env.as_slice()),
                )
            };
            if window {
                let setup = setup.unwrap_or_default();
                // Two would both write to its files.
                let claimed = match serving::claim_soon(&setup.root, serves.is_none()) {
                    Ok(claimed) => claimed,
                    Err(message) => {
                        complain(&message);
                        return ExitCode::from(EXIT_RUNTIME_ERROR);
                    }
                };
                if let Some(hertz) = serves {
                    let status = match serving::start(&setup, hertz, claimed) {
                        Ok(shown) => run(Some(shown)),
                        Err(why) => {
                            complain(&why);
                            EXIT_RUNTIME_ERROR
                        }
                    };
                    serving::end();
                    return ExitCode::from(status);
                }
                let side = |n: i32| u16::try_from(n).expect("a small display");
                let size = (side(HEADLESS.width), side(HEADLESS.height));
                let why =
                    budwood::window::run(size, setup, |screen, inputs| run(Some((screen, inputs))));
                complain(&why);
                drop(claimed);
                ExitCode::from(EXIT_RUNTIME_ERROR)
            } else {
                ExitCode::from(run(None))
            }
        }
        Ok(Command::Prepare {
            root,
            image,
            accepts,
        }) => match prepare_root(&root, image, accepts) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                complain(&why);
                ExitCode::from(EXIT_RUNTIME_ERROR)
            }
        },
        Ok(Command::Manage {
            root,
            vulkan,
            network,
            does,
        }) => {
            let setup = set_up(&root, vulkan.or_else(bundle::vulkan), network.as_deref());
            match manage(setup, does) {
                Ok(()) => ExitCode::SUCCESS,
                Err(why) => {
                    complain(&why);
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            }
        }
        Ok(Command::Help) => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("budwood {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("budwood: {message}\n\n{}", cli::USAGE);
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Whether this budwood runs Android for others, and has no window.
fn serves_others() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|first| first == "--serve")
}

/// What apps of the Android at `root` are opened with.
fn set_up(root: &Path, vulkan: Option<PathBuf>, network: Option<&[SocketAddr]>) -> Setup {
    let network = match network {
        None => vec!["--no-network".into()],
        Some(allowed) => allowed
            .iter()
            .flat_map(|to| ["--network-allow".into(), to.to_string().into()])
            .collect(),
    };
    Setup {
        root: root.canonicalize().unwrap_or_else(|_| root.to_path_buf()),
        vulkan,
        network,
    }
}

/// Does what there is to do with Android's apps, and says what came of it.
fn manage(setup: Setup, does: Manage) -> Result<(), String> {
    if !android::is_android_root(&setup.root) {
        return Err(format!("there is no Android at {}", setup.root.display()));
    }
    let root = setup.root.clone();
    let desk = Desk {
        setup,
        program: std::env::current_exe().map_err(|e| format!("cannot find budwood: {e}"))?,
        hertz: Desk::screen_hertz(),
    };
    match does {
        Manage::Install { apks, agrees } => {
            let parts = Desk::parts(&apks)?;
            if !agrees && !may_install(&apks)? {
                return Err("nothing was installed".into());
            }
            eprintln!("installing, which takes longer if Android has to start");
            let package = desk.install_now(&parts)?;
            println!("installed {package}");
            eprintln!(
                "To open it: budwood --root '{}' --app {package}",
                root.display()
            );
        }
        Manage::MakeApp(package) => {
            println!("{}", desk.make_app(&package)?.display());
        }
    }
    Ok(())
}

/// Asks the user whether to install the app with the parts `apks`.
fn may_install(apks: &[PathBuf]) -> Result<bool, String> {
    eprintln!("This app is to be installed:");
    for apk in apks {
        eprintln!("  {}", apk.display());
    }
    eprintln!(
        "budwood does not know whether it is safe. Apps act with your Mac user's permissions, \
         and budwood is not a sandbox: install only what you trust."
    );
    if !std::io::stdin().is_terminal() {
        return Err("nobody is there to ask. Add --yes if you trust the app".into());
    }
    eprint!("Install it? [y/N] ");
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("cannot read your answer: {e}"))?;
    let answer = answer.trim();
    Ok(["y", "yes"]
        .iter()
        .any(|yes| answer.eq_ignore_ascii_case(yes)))
}

/// Makes an Android root at `root`, and says how far it is.
fn prepare_root(root: &Path, image: Option<PathBuf>, accepts: bool) -> Result<(), String> {
    let on = |step| match step {
        // Over what was there, as it changes often.
        Step::Downloading(done, all) => {
            eprint!("\rdownloading Android: {}%  ", done * 100 / all);
        }
        Step::Unpacking(percent) => eprint!("\runpacking Android: {percent}%    "),
        Step::Finishing => eprintln!("\nstarting its programs"),
    };
    let budwood = std::env::current_exe().map_err(|e| format!("cannot find budwood: {e}"))?;
    let image = if let Some(image) = image {
        image
    } else {
        if !accepts {
            return Err(format!(
                "Android's image is downloaded from Google. Read Google's terms for it at \
                 {}, and add --accept-terms if you accept them",
                prepare::TERMS
            ));
        }
        let home = std::env::home_dir().ok_or("there is no home folder")?;
        let image = home.join("Library/Caches/budwood/arm64-v8a-36_r02.zip");
        prepare::download(&image, &on)?;
        image
    };
    prepare::prepare(root, &image, &budwood, &on)?;
    println!("Android is at {}", root.display());
    Ok(())
}

/// Says why budwood ends, in an alert too if it is a Mac app.
fn complain(why: &str) {
    eprintln!("budwood: {why}");
    if serves_others() {
        // They say so.
        serving::fail(why);
    } else if bundle::is_own() {
        budwood::window::alert(why);
    }
}

/// Lets budwood have as many files open as macOS allows one program. All
/// guest programs share them, and a Terminal's limit is 256. Failing leaves
/// that.
fn open_many_files() {
    let Some(most) = lx::system_number(c"kern.maxfilesperproc") else {
        return;
    };
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid place for the limits.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return;
    }
    limit.rlim_cur = limit.rlim_cur.max(most.min(limit.rlim_max));
    // SAFETY: `limit` holds valid limits.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
}

/// Runs the program that is first in `args`, with `env` or budwood's own
/// environment, and gives budwood's exit status.
#[expect(clippy::too_many_arguments, reason = "each is an option of the user's")]
fn run(
    config: &machine::Config,
    root: Option<&Path>,
    sockets: Vec<machine::InitSocket>,
    vulkan: Option<&Path>,
    window: Option<(Arc<dyn Screen>, Arc<Inputs>)>,
    location: Option<Position>,
    args: &[OsString],
    env: Option<&[(String, String)]>,
) -> u8 {
    let fail = |message: String| {
        complain(&message);
        EXIT_RUNTIME_ERROR
    };
    if !sockets.is_empty() && root.is_none() {
        return fail("--socket needs --root: it binds under the guest's /dev/socket".into());
    }
    if vulkan.is_some() && !root.is_some_and(android::is_android_root) {
        return fail("--vulkan needs --root with an Android system: it is Android's driver".into());
    }
    if window.is_some() && !root.is_some_and(android::is_android_root) {
        return fail(
            "--window needs --root with an Android system: it is Android's display".into(),
        );
    }
    // With the host's own root, start in the host's working directory, so
    // relative program paths work as in a shell.
    let (root, cwd) = match root {
        Some(root) => (root.to_path_buf(), b"/".to_vec()),
        None => match std::env::current_dir() {
            Ok(cwd) => (PathBuf::from("/"), cwd.as_os_str().as_bytes().to_vec()),
            Err(e) => return fail(format!("cannot read the working directory: {e}")),
        },
    };
    // The root's real path: path resolution walks the guest's paths from
    // it, and would find a symlink where it expects the root directory.
    let root = match std::fs::canonicalize(&root) {
        Ok(real) if real.is_dir() => real,
        _ => return fail(format!("root {} is not a directory", root.display())),
    };
    // Without a root of its own, a program most likely writes where it
    // starts.
    settle::at_exit(if root == Path::new("/") {
        Path::new(".")
    } else {
        &root
    });
    // Init makes the directory its sockets go in.
    if !sockets.is_empty()
        && let Err(e) = std::fs::create_dir_all(root.join("dev/socket"))
    {
        return fail(format!("cannot make /dev/socket under the root: {e}"));
    }
    let args: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
    let env: Vec<Vec<u8>> = match env {
        Some(env) => env
            .iter()
            .map(|(name, value)| format!("{name}={value}").into_bytes())
            .collect(),
        None => std::env::vars_os()
            .map(|(key, value)| [key.as_bytes(), b"=", value.as_bytes()].concat())
            .collect(),
    };
    let mut random = [0u8; 16];
    // SAFETY: `random` is valid for 16 bytes, within getentropy's limit.
    if unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) } != 0 {
        return fail(format!(
            "getentropy failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut ids = host_identity();
    let mut owners = IdMap::Identity;
    let mut provided = Vec::new();
    let mut vendor: Option<Arc<dyn lx::vendor::Vendor>> = None;
    let mut property_service = None;
    let mut tmpfs = Vec::new();
    let mut binds = Vec::new();
    let mut shared_storage = Vec::new();
    let shared_system = Arc::default();
    let mut bpf = Vec::new();
    let mut init_services = None;
    let mut audio_module = None;
    let mut motion = None;
    let mut input_devices = Vec::new();
    let mut keyboard = None;
    let mut binder_services: Vec<(String, Arc<dyn HostService>)> = Vec::new();
    if root != Path::new("/") {
        // A separate root is a system image: run as its root user, with
        // the extracted files (owned by the host user) as root's, the way a
        // user namespace maps them.
        (ids.uid, ids.gid) = (0, 0);
        owners = IdMap::current_user_as(0, 0);
        if android::is_android_root(&root) {
            let mut properties = android::load_properties(&root, config.ram_size);
            if let Some(library) = vulkan {
                match budwood::vulkan::Host::open(library) {
                    Ok(host) => vendor = Some(Arc::new(host)),
                    Err(e) => return fail(format!("cannot use {}: {e}", library.display())),
                }
                for (name, value) in budwood::vulkan::PROPERTIES {
                    properties.insert((*name).to_owned(), (*value).to_owned());
                }
                provided.push((
                    budwood::vulkan::path().into_bytes(),
                    Arc::from(budwood::vulkan::library()),
                ));
            }
            for (name, value) in compositor::PROPERTIES {
                properties.insert((*name).to_owned(), (*value).to_owned());
            }
            for (name, value) in budwood::mac::start(&root) {
                properties.insert(name.to_owned(), value);
            }
            let area = PropertyArea::from_properties(
                properties.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            );
            let area = match area {
                Ok(area) => area,
                Err(AreaFull) => {
                    return fail("the system properties do not fit in one area".into());
                }
            };
            match PropertyService::new(area, &std::env::temp_dir()) {
                Ok(service) => property_service = Some(service),
                Err(e) => return fail(format!("cannot make the property area: {e}")),
            }
            // The services init starts when asked, as its .rc files have
            // them, and those that start with Zygote.
            let services = init::Services::load(&root);
            let starts = sockets.iter().any(|s| s.name == init::ZYGOTE);
            if starts {
                services.boot();
            }
            if window.is_some() {
                services.when_up(if serving::is_on() {
                    serving::android_is_up
                } else {
                    budwood::window::app::android_is_up
                });
            }
            let hears = starts && services.named(audio::SERVER).is_some();
            init_services = Some(Arc::new(services));
            // What init and vold make in /data at boot, installd and
            // system_server expect.
            match data::prepare(&root, owners) {
                Ok(mounts) => {
                    tmpfs.push((data::MIRROR.as_bytes().to_vec(), mounts.mirror));
                    binds = mounts.binds;
                }
                Err(e) => return fail(format!("cannot lay out /data: {e}")),
            }
            match android::features(&root) {
                Ok(features) => {
                    tmpfs.extend(features.map(|f| (android::FEATURES_PATH.to_vec(), f)));
                }
                Err(e) => return fail(format!("cannot declare the device's features: {e}")),
            }
            match android::mnt_tmpfs() {
                Ok(mnt) => {
                    binds.extend(android::mnt_binds(&mnt));
                    shared_storage = android::shared_storage(&root);
                    tmpfs.push((b"/mnt".to_vec(), mnt));
                }
                Err(e) => return fail(format!("cannot make /mnt: {e}")),
            }
            // What init mounts and netbpfload pins at boot, which the
            // Connectivity module looks for.
            let build = properties
                .get("ro.build.type")
                .map_or("user", String::as_str);
            match bpfloader::bpffs(&root, build) {
                Ok((sys_fs, bpffs, pins)) => {
                    tmpfs.push((b"/sys/fs".to_vec(), sys_fs));
                    tmpfs.push((bpfloader::MOUNT.to_vec(), bpffs));
                    bpf = pins;
                }
                Err(e) => return fail(format!("cannot load the BPF objects: {e}")),
            }
            match android::hidden_apps(&root) {
                Ok(hidden) => tmpfs.extend(hidden),
                Err(e) => return fail(format!("cannot leave out apps: {e}")),
            }
            let apexes = android::installed_apexes(&root);
            provided.push((
                android::APEX_INFO_LIST_PATH.to_vec(),
                Arc::from(android::apex_info_list(&root, &apexes).into_bytes()),
            ));
            // budwood activated them, so it answers for apexd.
            binder_services.push((
                apexservice::NAME.to_owned(),
                Arc::new(ApexService::new(android::active_apexes(&root, &apexes))),
            ));
            // Nothing suspends a macOS process but macOS.
            binder_services.extend(suspend::services());
            // Nor powered: the health and power HALs, which servicemanager
            // lets register only once a manifest declares them.
            binder_services.push(health::service());
            binder_services.push(power::service());
            // Nor are its disks anything but macOS's.
            binder_services.extend(vold::services(&root, owners, Arc::clone(&shared_system)));
            // And its network macOS's.
            let network = config.network.as_ref().map(|_| Connectivity::default());
            binder_services.push(netd::service(network));
            // And its names macOS's to resolve.
            binder_services.push(dnsresolver::service());
            // Its user is the Mac's, with no lock screen of Android's.
            binder_services.push(gatekeeper::service());
            // And no sound but the Mac's: audioserver mixes it if it runs, for
            // a speaker of budwood's.
            if hears {
                let module = Arc::new(audio_hal::Module::new(window.is_some()));
                binder_services.extend(audio_hal::services(&module));
                audio_module = Some(module);
            } else {
                binder_services.extend(audio::services());
            }
            // And what it draws is in the Mac's memory.
            binder_services.push(gralloc::service());
            // And its videos are the Mac's to decode.
            binder_services.push(codec::service());
            // And it is held as its display is shown.
            let moves = Arc::new(Sensors::default());
            binder_services.push((sensors::NAME.to_owned(), Arc::clone(&moves) as _));
            // And it is where the Mac is.
            let receiver = Arc::new(Gnss::new(location));
            binder_services.push((gnss::NAME.to_owned(), receiver));
            // And it sees what the Mac's camera does.
            binder_services.push((camera::NAME.to_owned(), Arc::new(Cameras::default())));
            let mut declared = vec![
                DeclaredHal {
                    package: camera::PACKAGE,
                    version: camera::VERSION.number,
                    instance: camera::INSTANCE,
                },
                DeclaredHal {
                    package: gnss::PACKAGE,
                    version: gnss::VERSION.number,
                    instance: gnss::INSTANCE,
                },
                DeclaredHal {
                    package: gralloc::PACKAGE,
                    version: gralloc::VERSION.number,
                    instance: gralloc::INSTANCE,
                },
                DeclaredHal {
                    package: codec::PACKAGE,
                    version: codec::VERSION.number,
                    instance: codec::INSTANCE,
                },
                DeclaredHal {
                    package: sensors::PACKAGE,
                    version: sensors::VERSION.number,
                    instance: sensors::INSTANCE,
                },
                DeclaredHal {
                    package: health::PACKAGE,
                    version: health::VERSION,
                    instance: health::INSTANCE,
                },
                DeclaredHal {
                    package: power::PACKAGE,
                    version: power::VERSION.number,
                    instance: power::INSTANCE,
                },
            ];
            if hears {
                declared.extend(audio_hal::DECLARED);
            }
            if let Some(manifest) = android::vendor_manifest(&root, &declared, mapper::SUFFIX) {
                provided.push((mapper::path().into_bytes(), Arc::from(mapper::library())));
                provided.push((
                    android::VENDOR_MANIFEST_PATH.to_vec(),
                    Arc::from(manifest.into_bytes()),
                ));
                provided.push((
                    codec::CODECS_PATH.to_vec(),
                    Arc::from(codec::CODECS.as_bytes()),
                ));
                provided.push((
                    camera::PROFILES_PATH.as_bytes().to_vec(),
                    Arc::from(camera::profiles().into_bytes()),
                ));
                provided.push((
                    android::EXTRACTOR_POLICY_PATH.to_vec(),
                    Arc::from(android::EXTRACTOR_POLICY.as_bytes()),
                ));
                provided.push((
                    android::VENDOR_MATRIX_PATH.to_vec(),
                    Arc::from(android::VENDOR_MATRIX.as_bytes()),
                ));
            }
            // Nor is anything composed but by macOS.
            let (screen, inputs) = window.unzip();
            if let Some(inputs) = inputs {
                input_devices = inputs.devices().to_vec();
                // Those of the windows apps may have.
                let ids = input::ids;
                input_devices.extend(input::touchscreens());
                input_devices.extend(inputs.pads());
                provided.push((
                    input::PORTS_PATH.as_bytes().to_vec(),
                    Arc::from(input::ports(ids()).into_bytes()),
                ));
                match Inputs::directory(ids()) {
                    Ok(dir) => tmpfs.push((input::DIRECTORY.as_bytes().to_vec(), dir)),
                    Err(e) => return fail(format!("cannot make the input devices: {e}")),
                }
                // An image that has its own there keeps it.
                if !root.join(&layout::PARTS[1..]).exists() {
                    match layout::parts() {
                        Ok(dir) => tmpfs.push((layout::PARTS.as_bytes().to_vec(), dir)),
                        Err(e) => return fail(format!("cannot set the keyboard up: {e}")),
                    }
                }
                keyboard = Some(inputs);
            }
            let display = Display {
                hertz: screen.as_ref().map_or(HEADLESS.hertz, |s| s.hertz()),
                ..HEADLESS
            };
            let compositor = Compositor::new(display);
            compositor.move_with(Arc::clone(&moves));
            motion = Some(moves);
            binder_services.push((
                compositor::TRANSACTIONS_NAME.to_owned(),
                Arc::new(compositor.transactions(screen)),
            ));
            if let Some(apps) = compositor.apps() {
                if serving::is_on() {
                    serving::serve(apps);
                } else {
                    budwood::window::app::serve(apps);
                }
            }
            binder_services.push((compositor::NAME.to_owned(), Arc::new(compositor)));
        }
    }
    let lmkd = lmkd::Lmkd::default();
    let launch = Launch {
        apps: Arc::clone(&lmkd.apps),
        root: &root,
        cwd: &cwd,
        program: &args[0],
        args: &args,
        env: &env,
        ids,
        session: host_session(),
        owners,
        provided,
        // Android's logging reaches the terminal.
        services: vec![(
            logd::SOCKET_PATH.to_vec(),
            Arc::new(logd::Logd::new(std::io::stderr())),
        )],
        connection_services: vec![(lmkd::SOCKET_PATH.to_vec(), Arc::new(lmkd))],
        sockets,
        tmpfs,
        binds,
        shared_storage,
        shared_system,
        cgroups: init_services.is_some(),
        sees_processes: init_services.is_some().then_some(android::READPROC),
        binder_services,
        properties: property_service,
        bpf,
        vendor,
        inputs: input_devices,
        keyboard,
        random,
        init_services,
        audio: audio_module,
        sensors: motion,
    };
    match machine::run(config, &launch) {
        Ok(Outcome::Exited(status)) => status,
        Ok(Outcome::Signaled {
            signal,
            detail,
            abort_message,
        }) => {
            eprintln!("budwood: program killed by {signal}: {detail}");
            if let Some(message) = abort_message {
                eprintln!("budwood: abort message: {message}");
            }
            128 + signal.number()
        }
        Err(e) => fail(e.to_string()),
    }
}

/// The runtime's own IDs, which the guest reports as its own.
/// budwood's own process group and session, which the program takes: not
/// a session leader, but a shell's job as it would be on Linux.
fn host_session() -> (u32, u32) {
    // SAFETY: getpgrp has no preconditions.
    let pgid = unsafe { libc::getpgrp() };
    // SAFETY: getsid(0) asks about the calling process and cannot fail.
    let sid = unsafe { libc::getsid(0) };
    let pid = std::process::id();
    (
        u32::try_from(pgid).unwrap_or(pid),
        u32::try_from(sid).unwrap_or(pid),
    )
}

fn host_identity() -> Identity {
    // SAFETY: getppid has no preconditions.
    let ppid = unsafe { libc::getppid() };
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    // SAFETY: getgid has no preconditions.
    let gid = unsafe { libc::getgid() };
    Identity {
        pid: std::process::id(),
        ppid: u32::try_from(ppid).unwrap_or(0),
        uid,
        gid,
    }
}
