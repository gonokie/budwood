#!/usr/bin/env python3
"""Build an Android root filesystem directory from Google's emulator image.

The result is what an Android device's init and apexd would present to
processes: /system and /system_ext from the image's dynamic partitions,
every APEX in /system/apex unpacked at /apex/<name>, and what init sets up at
boot before any app runs (the /data directories, the dynamic linker's
configuration from linkerconfig, and the classpaths from derive_classpath;
the last two run under budwood). Run programs in it with
`budwood --root DIR`.

Usage: scripts/android-rootfs.py OUT_DIR [--image ZIP] [--budwood PATH]
       scripts/android-rootfs.py OUT_DIR --init-only [--budwood PATH]

Without --image, the pinned image is downloaded (and its SHA-1 verified) to
~/Library/Caches/budwood. --init-only redoes only init's steps, in a root
built before. budwood is found on PATH unless --budwood names it. Requires
7zz, debugfs and fsck.erofs:
    brew install sevenzip e2fsprogs erofs-utils
"""

import argparse
import hashlib
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

# Android 16 (API 36), AOSP arm64 emulator image, from Google's SDK index
# https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml
IMAGE_URL = "https://dl.google.com/android/repository/sys-img/android/arm64-v8a-36_r02.zip"
IMAGE_SHA1 = "62ad6714df790f89c8a8ad32552ffe20bb16fe87"
CACHE = Path.home() / "Library" / "Caches" / "budwood"

EXT4_MAGIC_OFFSET, EXT4_MAGIC = 1080, b"\x53\xef"
EROFS_MAGIC_OFFSET, EROFS_MAGIC = 1024, b"\xe2\xe1\xf5\xe0"


def fail(message):
    """The exception that ends the script with `message`; raise it."""
    return SystemExit(f"android-rootfs: {message}")


def tool(name, brew_package):
    candidates = [shutil.which(name)]
    if name == "debugfs":
        candidates.append("/opt/homebrew/opt/e2fsprogs/sbin/debugfs")
    for path in candidates:
        if path and Path(path).exists():
            return path
    raise fail(f"{name} not found; install it with: brew install {brew_package}")


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise fail(f"{' '.join(map(str, args))} failed:\n{result.stdout}{result.stderr}")


# What init creates at boot that programs here rely on: linkerconfig
# writes to /linkerconfig, derive_classpath to /data/system/environ, and
# programs and the tests keep their files in /data/local/tmp.
BOOT_DIRECTORIES = ("linkerconfig", "data/system/environ", "data/local/tmp")


def boot(root, budwood):
    """Do what init does at boot, before any app runs, in `root`."""
    for directory in BOOT_DIRECTORIES:
        (root / directory).mkdir(parents=True, exist_ok=True)
    # The dynamic linker reads its namespaces from /linkerconfig; without
    # it, programs in APEXes cannot find their libraries.
    run(
        budwood,
        "--root",
        root,
        "/apex/com.android.runtime/bin/linkerconfig",
        "--target",
        "/linkerconfig",
    )
    # BOOTCLASSPATH and the other classpaths, which ART needs, as exports in
    # /data/system/environ/classpath.
    run(budwood, "--root", root, "/apex/com.android.sdkext/bin/derive_classpath")


def sha1(path):
    digest = hashlib.sha1()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch_image():
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / IMAGE_URL.rsplit("/", 1)[1]
    if not path.exists() or sha1(path) != IMAGE_SHA1:
        print(f"downloading {IMAGE_URL}")
        partial = path.with_suffix(".partial")
        request = urllib.request.Request(IMAGE_URL, headers={"User-Agent": "android-rootfs"})
        with urllib.request.urlopen(request) as response, open(partial, "wb") as out:
            shutil.copyfileobj(response, out, 1 << 20)
        if sha1(partial) != IMAGE_SHA1:
            partial.unlink()
            raise fail("downloaded image has the wrong SHA-1")
        partial.rename(path)
    return path


def filesystem_kind(image):
    with open(image, "rb") as f:
        f.seek(EXT4_MAGIC_OFFSET)
        if f.read(2) == EXT4_MAGIC:
            return "ext4"
        f.seek(EROFS_MAGIC_OFFSET)
        if f.read(4) == EROFS_MAGIC:
            return "erofs"
    raise fail(f"{image}: unknown filesystem")


def extract_filesystem(image, dest, tools):
    dest.mkdir(parents=True, exist_ok=True)
    if filesystem_kind(image) == "ext4":
        # debugfs reports failing to chown every file to root; that is expected.
        subprocess.run(
            [tools["debugfs"], "-R", f"rdump / {dest}", image], capture_output=True, check=False
        )
        if not any(dest.iterdir()):
            raise fail(f"debugfs extracted nothing from {image}")
    else:
        run(tools["fsck.erofs"], f"--extract={dest}", "--overwrite", "--no-preserve", image)


def extract_apex(apex, dest, tools, scratch):
    with zipfile.ZipFile(apex) as outer:
        if "original_apex" in outer.namelist():  # compressed APEX (.capex)
            inner = scratch / "original.apex"
            inner.write_bytes(outer.read("original_apex"))
            extract_apex(inner, dest, tools, scratch)
            return
        payload = scratch / "apex_payload.img"
        payload.write_bytes(outer.read("apex_payload.img"))
    extract_filesystem(payload, dest, tools)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("out", type=Path, help="directory to create")
    parser.add_argument("--image", type=Path, help="emulator image zip (default: download)")
    parser.add_argument("--budwood", help="the budwood binary (default: found on PATH)")
    parser.add_argument(
        "--init-only", action="store_true", help="only redo init's steps in an existing root"
    )
    args = parser.parse_args()

    budwood = args.budwood or shutil.which("budwood")
    if not budwood or not Path(budwood).exists():
        raise fail("budwood not found; install it, or name it with --budwood")
    if args.init_only:
        if not (args.out / "apex").is_dir():
            raise fail(f"{args.out} is not a root this script built")
        boot(args.out, budwood)
        print(f"done: {args.out}")
        return

    tools = {
        "7zz": tool("7zz", "sevenzip"),
        "debugfs": tool("debugfs", "e2fsprogs"),
        "fsck.erofs": tool("fsck.erofs", "erofs-utils"),
    }
    if args.out.exists() and any(args.out.iterdir()):
        raise fail(f"{args.out} exists and is not empty")
    image_zip = args.image or fetch_image()

    with tempfile.TemporaryDirectory(prefix="android-rootfs-") as tmp:
        scratch = Path(tmp)
        with zipfile.ZipFile(image_zip) as z:
            z.extract("arm64-v8a/system.img", scratch)
        disk = scratch / "arm64-v8a" / "system.img"
        # The disk holds a GPT whose main partition is "super" (dynamic
        # partitions); 7-Zip understands both layers.
        run(tools["7zz"], "e", "-y", f"-o{scratch}", disk, "1.super.img")
        disk.unlink()
        run(
            tools["7zz"],
            "e",
            "-y",
            f"-o{scratch}",
            scratch / "1.super.img",
            "system.img",
            "system_ext.img",
        )
        (scratch / "1.super.img").unlink()

        print("extracting system")
        extract_filesystem(scratch / "system.img", args.out, tools)
        print("extracting system_ext")
        extract_filesystem(scratch / "system_ext.img", args.out / "system_ext", tools)

        apex_root = args.out / "apex"
        for apex in sorted((args.out / "system" / "apex").iterdir()):
            if apex.suffix not in (".apex", ".capex"):
                continue
            print(f"extracting {apex.name}")
            work = scratch / apex.stem
            work.mkdir()
            extract_apex(apex, apex_root / apex.stem, tools, work)
            shutil.rmtree(work)
    print("running init's boot steps")
    boot(args.out, budwood)
    print(f"done: {args.out}")


if __name__ == "__main__":
    main()
