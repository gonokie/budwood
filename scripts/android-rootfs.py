#!/usr/bin/env python3
"""Build an Android root filesystem directory from Google's emulator image.

The result is what an Android device's init and apexd would present to
processes: /system, /system_ext and /product from the image's dynamic
partitions, the software KeyMint from its /vendor, every APEX in /system/apex unpacked at /apex/<name>, each file
with the owner, mode and label the image gives it, and what init sets up
at boot before any app runs (the /data directories, the dynamic linker's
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
import ctypes
import hashlib
import os
import re
import shutil
import stat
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
LIBC = ctypes.CDLL(None, use_errno=True)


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


# Where budwood keeps what the host cannot: a guest owner, as `uid:gid`, and
# the guest's security.selinux, as chown and setfilecon under budwood keep
# them. The host owner stays the host user.
OWNER_ATTR = "user.budwood.owner"
LABEL_ATTR = "user.budwood.attr.security.selinux"
XATTR_NOFOLLOW = 1

# debugfs's report of an inode, and of its label.
STAT = re.compile(
    r"Type: (?P<kind>\S+)\s+Mode:\s+(?P<mode>[0-7]+)"
    r".*?User:\s+(?P<uid>\d+)\s+Group:\s+(?P<gid>\d+)",
    re.S,
)
LABEL = re.compile(r'^security\.selinux \(\d+\) = "(?P<label>[^"]*)"$', re.M)


def tree(dest):
    """Every path under `dest`, `dest` first, without following links."""
    yield dest
    for top, dirs, files in os.walk(dest):
        for name in dirs + files:
            yield Path(top) / name


def image_metadata(image, dest, debugfs):
    """What the ext4 `image` gives each file extracted from it at `dest`:
    by host path, its kind, mode bits, owner and label (None if it has
    none)."""
    paths = {}
    commands = []
    for path in tree(dest):
        inside = "/" + path.relative_to(dest).as_posix() if path != dest else "/"
        if '"' in inside or "\n" in inside:
            raise fail(f"{inside}: a name debugfs cannot be given")
        paths[inside] = path
        commands += [f'stat "{inside}"', f'ea_get "{inside}" security.selinux']
    with tempfile.NamedTemporaryFile("w", suffix=".debugfs") as script:
        script.write("\n".join(commands) + "\n")
        script.flush()
        result = subprocess.run(
            [debugfs, "-f", script.name, image], capture_output=True, text=True, check=False
        )
    # Each command's report follows its echo, "debugfs: <command>".
    reports = {}
    for part in re.split(r"^debugfs: ", result.stdout + result.stderr, flags=re.M)[1:]:
        command, _, report = part.partition("\n")
        reports[command] = report
    metadata = {}
    for inside, path in paths.items():
        found = STAT.search(reports.get(f'stat "{inside}"', ""))
        if not found:
            raise fail(f"debugfs did not report {inside} in {image}")
        label = LABEL.search(reports.get(f'ea_get "{inside}" security.selinux', ""))
        metadata[path] = (
            found["kind"],
            int(found["mode"], 8),
            (int(found["uid"]), int(found["gid"])),
            label["label"].replace("\\000", "") if label else None,
        )
    return metadata


def set_attribute(path, name, value):
    """Sets the extended attribute `name` of `path`, not following a link."""
    data = value.encode()
    if LIBC.setxattr(os.fsencode(path), name.encode(), data, len(data), 0, XATTR_NOFOLLOW) != 0:
        error = ctypes.get_errno()
        raise fail(f"cannot set {name} on {path}: {os.strerror(error)}")


def keep_metadata(metadata):
    """Gives each file the owner, mode and label `metadata` has for it."""
    # Deepest first, so a directory is not closed to its owner before what
    # is in it is changed.
    for path in sorted(metadata, key=lambda p: len(p.parts), reverse=True):
        kind, mode, owner, label = metadata[path]
        if kind != "symlink":
            # The host sets attributes only on a file its owner may write.
            os.chmod(path, os.lstat(path).st_mode & 0o7777 | stat.S_IWUSR)
        # Root's too: without one, a file's owner is its host owner's,
        # whose group is wherever the root was built.
        set_attribute(path, OWNER_ATTR, f"{owner[0]}:{owner[1]}")
        if label is not None:
            set_attribute(path, LABEL_ATTR, label + "\0")
        if kind != "symlink":
            if mode & stat.S_ISGID and os.lstat(path).st_gid not in os.getgroups():
                # The host keeps setgid only on a file of a group of the
                # user's, and clears it without saying so otherwise.
                os.chown(path, -1, os.getgid())
            os.chmod(path, mode)


# The partitions mounted under /, after system: system_ext for the
# platform's own additions, product for the image's apps (ModuleMetadata,
# WebView, the keyboard), its overlays and its configuration.
PARTITIONS = ("system_ext.img", "product.img")


# What budwood runs of the vendor partition: its software KeyMint, which
# keystore2 keeps its keys with, and the libraries that takes. The rest is
# for the emulator's hardware (a radio, sensors, cameras), which budwood
# doesn't have, and declaring it would have system_server wait for it.
VENDOR_FILES = (
    "bin/hw/android.hardware.security.keymint-service",
    "etc/init/android.hardware.security.keymint-service.rc",
    "etc/vintf/manifest/android.hardware.security.keymint-service.xml",
    "etc/vintf/manifest/android.hardware.security.secureclock-service.xml",
    "etc/vintf/manifest/android.hardware.security.sharedsecret-service.xml",
    "lib64/android.hardware.security.keymint-V4-ndk.so",
    "lib64/android.hardware.security.rkp-V3-ndk.so",
    "lib64/android.hardware.security.secureclock-V1-ndk.so",
    "lib64/android.hardware.security.sharedsecret-V1-ndk.so",
    "lib64/lib_android_keymaster_keymint_utils.so",
    "lib64/libbase.so",
    "lib64/libc++.so",
    "lib64/libcppbor.so",
    "lib64/libcppcose_rkp.so",
    "lib64/libcrypto.so",
    "lib64/libcutils.so",
    "lib64/libhardware.so",
    "lib64/libhidlbase.so",
    "lib64/libkeymaster_messages.so",
    "lib64/libkeymaster_portable.so",
    "lib64/libkeymint.so",
    "lib64/libpuresoftkeymasterdevice.so",
    "lib64/libsoft_attestation_cert.so",
    "lib64/libutils.so",
)


def extract_files(image, dest, files, tools):
    """Extracts only `files` of the ext4 `image`, and the directories they
    are in."""
    for name in files:
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [tools["debugfs"], "-R", f"dump /{name} {path}", image],
            capture_output=True,
            check=False,
        )
        # debugfs makes the file, empty, even when the image has none.
        if not path.exists() or path.stat().st_size == 0:
            raise fail(f"{image} has no {name}")
    keep_metadata(image_metadata(image, dest, tools["debugfs"]))


def extract_filesystem(image, dest, tools):
    dest.mkdir(parents=True, exist_ok=True)
    if filesystem_kind(image) == "ext4":
        # debugfs reports failing to chown every file to root; that is expected.
        subprocess.run(
            [tools["debugfs"], "-R", f"rdump / {dest}", image], capture_output=True, check=False
        )
        if not any(dest.iterdir()):
            raise fail(f"debugfs extracted nothing from {image}")
        # rdump keeps no owners or labels, and drops setuid and setgid.
        keep_metadata(image_metadata(image, dest, tools["debugfs"]))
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
            *PARTITIONS,
            "vendor.img",
        )
        (scratch / "1.super.img").unlink()

        print("extracting system")
        extract_filesystem(scratch / "system.img", args.out, tools)
        for partition in PARTITIONS:
            name = partition.removesuffix(".img")
            print(f"extracting {name}")
            extract_filesystem(scratch / partition, args.out / name, tools)
        print("extracting vendor's KeyMint")
        extract_files(scratch / "vendor.img", args.out / "vendor", VENDOR_FILES, tools)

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
