//! Gets Android's image from Google.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};

use super::mapped::Mapped;
use super::{OnStep, Step};

/// Android 16 (API 36), the AOSP image of the ARM emulator, from Google's index
/// <https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml>.
const IMAGE: &str = "https://dl.google.com/android/repository/sys-img/android/arm64-v8a-36_r02.zip";
/// How long it is, in bytes.
pub const SIZE: u64 = 810_736_863;
const SHA256: &str = "c6194eb8ace128b174ea86b5fbc0c78204147123b3b5ce6d0e3d615a06ad31d1";
/// The terms Google has for it, which who downloads it has to accept.
pub const TERMS: &str = "https://developer.android.com/studio/terms";
/// How often a download that breaks off is gone on with.
const TRIES: usize = 5;

unsafe extern "C" {
    fn CC_SHA256(data: *const u8, len: u32, digest: *mut u8) -> *mut u8;
}

/// Downloads Android's image to `to`, unless it is there. One that broke off is
/// gone on with. The user has to have accepted [`TERMS`].
pub fn download(to: &Path, on: OnStep<'_>) -> Result<(), String> {
    if to.exists() && is_image(to) {
        return Ok(());
    }
    let failed = |e| format!("cannot write {}: {e}", to.display());
    fs::create_dir_all(to.parent().ok_or("no place for the image")?).map_err(failed)?;
    let part = to.with_extension("partial");
    let mut why = String::new();
    for _ in 0..TRIES {
        let mut options = OpenOptions::new();
        let file = options.append(true).create(true).open(&part);
        let mut file = file.map_err(failed)?;
        let there = file.metadata().map_err(failed)?.len();
        if there < SIZE
            && let Err(e) = go_on(&mut file, there, on)
        {
            why = e;
            continue;
        }
        if is_image(&part) {
            return fs::rename(&part, to).map_err(failed);
        }
        // It cannot be mended.
        fs::remove_file(&part).map_err(failed)?;
        why = "what was downloaded is not Android's image".into();
    }
    Err(why)
}

/// Adds the rest of the image to `file`, which has `there` bytes of it.
fn go_on(file: &mut File, mut there: u64, on: OnStep<'_>) -> Result<(), String> {
    let no_answer = || "the download from Google broke off".to_owned();
    on(Step::Downloading(there, SIZE));
    let mut curl = Command::new("/usr/bin/curl")
        .args(["-fsS", "--proto", "=https", "--connect-timeout", "20"])
        // It is given up if nothing comes for a while.
        .args(["--speed-limit", "1", "--speed-time", "30"])
        .args(["-C", &there.to_string(), "--", IMAGE])
        .stdin(Stdio::null())
        // Through budwood, so that it ends if budwood does.
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot download: {e}"))?;
    let mut from = curl.stdout.take().expect("piped");
    let mut buffer = vec![0; 1 << 20];
    let mut told = there >> 22;
    let copied = loop {
        let len = match from.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(len) => len,
            Err(e) => break Err(e.to_string()),
        };
        there += len as u64;
        if there > SIZE {
            break Err("the image is longer than it should be".into());
        }
        if let Err(e) = file.write_all(&buffer[..len]) {
            break Err(format!("cannot write the image: {e}"));
        }
        // Every 4 MB is often enough.
        if there >> 22 != told {
            told = there >> 22;
            on(Step::Downloading(there, SIZE));
        }
    };
    // It ends, as nobody reads what it has.
    drop(from);
    let status = curl.wait().map_err(|_| no_answer())?;
    copied?;
    if !status.success() || there < SIZE {
        return Err(no_answer());
    }
    Ok(())
}

/// Whether the file at `path` is the image.
fn is_image(path: &Path) -> bool {
    let is_long = path.metadata().is_ok_and(|about| about.len() == SIZE);
    is_long && Mapped::open(path).is_ok_and(|data| sha256(&data) == SHA256)
}

fn sha256(data: &[u8]) -> String {
    let mut digest = [0; 32];
    let len = u32::try_from(data.len()).expect("under 4 GB");
    // SAFETY: `data` has `len` bytes, and a digest is 32 long.
    unsafe { CC_SHA256(data.as_ptr(), len, digest.as_mut_ptr()) };
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_sha256() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(sha256(b""), empty);
    }

    #[test]
    fn another_file_is_not_the_image() {
        let directory = crate::testing::TempDir::new("prepare-image");
        let path = directory.join("image");
        fs::write(&path, "x").unwrap();
        assert!(!is_image(&path));
        // As long, but empty. It takes no room.
        File::create(&path).unwrap().set_len(SIZE).unwrap();
        assert!(!is_image(&path));
    }
}
