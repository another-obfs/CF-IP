"""Build a fresh Windows GUI bundle with the locked dependencies."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
APP_NAME = "CF-IP"
ARCHIVE_NAME = "CF-IP-Windows-x64"


def run_python(python, *args):
    subprocess.run([str(python), *args], check=True, cwd=ROOT)


def sign_gui(executable, signtool, thumbprint, timestamp_url):
    tool = str(signtool.resolve(strict=True))
    subprocess.run(
        [tool, "sign", "/sha1", thumbprint, "/fd", "SHA256", "/tr", timestamp_url,
         "/td", "SHA256", str(executable)],
        check=True,
    )
    subprocess.run([tool, "verify", "/pa", "/tw", str(executable)], check=True)


def verify_archive(archive):
    with ZipFile(archive) as bundle:
        members = set(bundle.namelist())
        expected = {
            f"{APP_NAME}/{APP_NAME}.exe",
            f"{APP_NAME}/logo.png",
            f"{APP_NAME}/offline-scan.xml",
            f"{APP_NAME}/python314.dll",
            f"{APP_NAME}/WINDOWS-BUILD.md",
        }
        if missing := expected - members:
            raise ValueError(f"Build output is missing files: {sorted(missing)}")

        excluded = {"masscan.exe", "cloudflarest.exe", "ip_ranges.txt", "links.txt", "port_ranges.txt"}
        for member in members:
            name = Path(member).name.lower()
            if name in excluded or name.startswith("winpcap"):
                raise ValueError(f"Unexpected file in Windows archive: {member}")

        if bad_member := bundle.testzip():
            raise ValueError(f"Windows archive failed its checksum check: {bad_member}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signtool", type=Path, help="Path to Windows SDK signtool.exe")
    parser.add_argument("--certificate-thumbprint", help="Code-signing certificate in the current user's certificate store")
    parser.add_argument("--timestamp-url", help="RFC 3161 service URL supplied by the certificate issuer")
    args = parser.parse_args(argv)
    sign_options = (args.signtool, args.certificate_thumbprint, args.timestamp_url)
    if any(sign_options):
        if not all(sign_options) or not re.fullmatch(r"[0-9a-fA-F]{40}", args.certificate_thumbprint):
            parser.error("Signing requires --signtool, a 40-digit --certificate-thumbprint and --timestamp-url.")

    if sys.version_info[:2] != (3, 14) or sysconfig.get_platform() != "win-amd64":
        raise SystemExit("Building CF-IP requires 64-bit Windows CPython 3.14.")

    output_directory = ROOT / "dist"
    output_directory.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="cf-ip-build-", dir=output_directory) as scratch_path:
        scratch = Path(scratch_path)
        venv = scratch / "venv"
        run_python(sys.executable, "-m", "venv", str(venv))
        build_python = venv / "Scripts" / "python.exe"
        run_python(
            build_python, "-m", "pip", "--isolated", "install", "--require-hashes",
            "--only-binary=:all:", "--index-url", "https://pypi.org/simple/",
            "-r", "requirements-build.txt",
        )
        run_python(build_python, "-m", "pip", "check")
        run_python(build_python, "-m", "unittest", "discover", "-s", "tests", "-v")

        stage = scratch / "stage"
        # PyInstaller resolves inputs in the generated spec relative to its directory.
        run_python(
            build_python, "-m", "PyInstaller", "--onedir", "--windowed", "--noupx",
            "--contents-directory", ".", "--icon", str(ROOT / "logo.ico"),
            "--manifest", str(ROOT / "dpi.manifest"),
            "--add-data", f"{ROOT / 'logo.png'}:.", "--name", APP_NAME, "--distpath", str(stage),
            "--workpath", str(scratch / "work"), "--specpath", str(scratch), str(ROOT / "gui.py"),
        )
        shutil.copyfile(ROOT / "docs" / "windows-build.md", stage / APP_NAME / "WINDOWS-BUILD.md")
        shutil.copyfile(ROOT / "examples" / "offline-scan.xml", stage / APP_NAME / "offline-scan.xml")
        if args.signtool:
            sign_gui(stage / APP_NAME / f"{APP_NAME}.exe", *sign_options)

        archive = Path(shutil.make_archive(str(scratch / ARCHIVE_NAME), "zip", stage, APP_NAME))
        verify_archive(archive)
        with archive.open("rb") as archive_file:
            digest = hashlib.file_digest(archive_file, "sha256").hexdigest()
        checksums = scratch / "SHA256SUMS.txt"
        checksums.write_text(f"{digest}  {archive.name}\n", encoding="ascii", newline="\n")
        archive.replace(output_directory / archive.name)
        checksums.replace(output_directory / checksums.name)

    print(f"Built {output_directory / (ARCHIVE_NAME + '.zip')}")


if __name__ == "__main__":
    main()
