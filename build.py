#!/usr/bin/env python3
import argparse
import hashlib
import os
import plistlib
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parent
ENGINE_VERSION = "1.14.10"
ENGINE_FOLDER = f"sing-box-{ENGINE_VERSION}-darwin-amd64-legacy-macos-10.13"
ENGINE_URL = (
    f"https://github.com/SagerNet/sing-box/releases/download/v{ENGINE_VERSION}/"
    f"{ENGINE_FOLDER}.tar.gz"
)
ENGINE_SHA256 = "109841f166ab98bb6da675db11e2e3dfc158138e352399a447bc9452bec44bec"


def minimum_macos(binary):
    header = struct.unpack_from("<8I", binary)
    if header[:3] != (0xFEEDFACF, 0x01000007, 3):
        raise ValueError("Expected a 64-bit Intel Mach-O executable")
    offset = 32
    for _ in range(header[4]):
        command, size = struct.unpack_from("<II", binary, offset)
        if command == 0x24:  # LC_VERSION_MIN_MACOSX
            version, = struct.unpack_from("<I", binary, offset + 8)
            break
        if command == 0x32:  # LC_BUILD_VERSION
            platform, version = struct.unpack_from("<II", binary, offset + 8)
            if platform != 1:
                raise ValueError("Expected a macOS executable")
            break
        offset += size
    else:
        raise ValueError("Mach-O executable has no macOS deployment target")
    return version >> 16, (version >> 8) & 255, version & 255


def add_file(zip_output, name, data, executable=False):
    entry = zipfile.ZipInfo(name)
    entry.create_system = 3
    entry.external_attr = (0o100755 if executable else 0o100644) << 16
    zip_output.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)


def build(go, engine_archive, output_dir):
    version = subprocess.check_output([go, "version"], text=True).split()[2]
    if version != "go1.20.14":
        raise SystemExit("Install Go 1.20.14 to build the macOS 10.13 launcher.")
    info_path = ROOT / "Info.plist"
    app_info = plistlib.loads(info_path.read_bytes())
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir)
        archive_path = engine_archive
        if archive_path is None:
            archive_path = temp / "sing-box.tar.gz"
            with urllib.request.urlopen(ENGINE_URL, timeout=60) as response:
                with archive_path.open("wb") as target:
                    shutil.copyfileobj(response, target)
        if hashlib.sha256(archive_path.read_bytes()).hexdigest() != ENGINE_SHA256:
            raise SystemExit("The sing-box archive SHA-256 does not match the pinned release.")
        with tarfile.open(archive_path, "r:gz") as archive:
            with archive.extractfile(f"{ENGINE_FOLDER}/sing-box") as source:
                engine = source.read()
            with archive.extractfile(f"{ENGINE_FOLDER}/LICENSE") as source:
                engine_license = source.read()

        executable = temp / app_info["CFBundleExecutable"]
        build_env = {
            **os.environ,
            "GOOS": "darwin",
            "GOARCH": "amd64",
            "GOAMD64": "v1",
            "CGO_ENABLED": "0",
        }
        subprocess.run(
            [go, "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", str(executable), "."],
            env=build_env, cwd=ROOT, check=True,
        )
        launcher = executable.read_bytes()
        for component, binary in (("launcher", launcher), ("sing-box", engine)):
            minimum = minimum_macos(binary)
            if minimum > (10, 13, 0):
                raise SystemExit(f"{component} requires macOS {minimum}. Expected 10.13 or earlier.")
            print(f"{component} targets macOS " + ".".join(map(str, minimum)))

        output_dir.mkdir(parents=True, exist_ok=True)
        app = app_info["CFBundleName"] + ".app/Contents"
        release = output_dir / (
            f"HighSierra-VLESS-{app_info['CFBundleShortVersionString']}-macOS10.13-x86_64.zip"
        )
        with zipfile.ZipFile(release, "w") as bundle:
            add_file(bundle, f"{app}/Info.plist", info_path.read_bytes())
            add_file(bundle, f"{app}/MacOS/{executable.name}", launcher, executable=True)
            add_file(bundle, f"{app}/Resources/sing-box", engine, executable=True)
            add_file(bundle, f"{app}/Resources/sing-box-LICENSE", engine_license)
            add_file(bundle, f"{app}/Resources/LICENSE", (ROOT / "LICENSE").read_bytes())
            add_file(bundle, "README.md", (ROOT / "README.md").read_bytes())
        digest = hashlib.sha256(release.read_bytes()).hexdigest()
        release.with_suffix(".zip.sha256").write_text(f"{digest}  {release.name}\n", encoding="ascii")
        print(release)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the macOS 10.13 Intel app archive.")
    parser.add_argument("--go", default="go")
    parser.add_argument("--engine-archive", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    arguments = parser.parse_args()
    build(arguments.go, arguments.engine_archive, arguments.output)
