//! The cost of looking paths up, for a user who must be allowed to search
//! each directory and for nobody in particular. No VM: this measures the
//! runtime's own work.
//!
//! Run with `cargo bench -p lx --bench path`.

#![allow(clippy::print_stdout, reason = "the report is the benchmark's output")]

use std::os::unix::fs::PermissionsExt as _;
use std::time::{Duration, Instant};

use lx::creds::Credentials;
use lx::fs::{Follow, IdMap, Root, chown_path};

/// Lookups in each round.
const LOOKUPS: u32 = 5000;
/// Rounds of each measurement; the report gives the median.
const ROUNDS: usize = 15;

fn median_per_lookup(mut lookup: impl FnMut()) -> Duration {
    let mut samples: Vec<Duration> = (0..ROUNDS)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..LOOKUPS {
                lookup();
            }
            start.elapsed() / LOOKUPS
        })
        .collect();
    samples.sort_unstable();
    samples[ROUNDS / 2]
}

fn main() {
    const APP: u32 = 10001;
    let dir = std::env::temp_dir().join(format!("budwood-bench-path-{}", std::process::id()));
    let ids = IdMap::current_user_as(0, 0);
    // An app's own file, as deep as they are.
    let file = "data/user/0/com.example.app/files/f";
    std::fs::create_dir_all(dir.join(file)).expect("a directory to work in");
    let root = Root::new(&dir).with_ids(ids);
    let (app, path) = (Credentials::new(APP, APP), format!("/{file}"));
    for (name, mode) in [("open to all", 0o755), ("the user's alone", 0o700)] {
        let mut at = dir.clone();
        for part in file.split('/') {
            at.push(part);
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&at, mode).expect("a directory of ours");
            chown_path(ids, &at, APP, APP).expect("an owner to keep");
        }
        let nobody = median_per_lookup(|| {
            root.resolve(b"/", path.as_bytes(), Follow::Yes)
                .expect("a file that is there");
        });
        let user = median_per_lookup(|| {
            root.resolve_for(&app, b"/", path.as_bytes(), Follow::Yes)
                .expect("a file it may reach");
        });
        println!("{name:<17} unchecked {nobody:>8.2?}  checked {user:>8.2?}");
    }
    std::fs::remove_dir_all(&dir).expect("our own directory");
}
