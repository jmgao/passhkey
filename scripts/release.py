#!/usr/bin/env python3
"""Package verified Passhkey builds or check downloaded release assets."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


UNSIGNED = "passhkey-unsigned.apk"
SIGNED = "passhkey.apk"
BUILDS = ("passhkey", UNSIGNED)
BINARIES = (*BUILDS, SIGNED)
ASSETS = (*BINARIES, "SHA256SUMS")
GPG = ("gpg", "--no-options", "--batch")


def require_file(file: Path) -> None:
    if file.is_symlink() or not file.is_file() or not file.stat().st_size:
        raise ValueError(f"expected a nonempty regular file: {file}")


def checksums(directory: Path, names: tuple[str, ...]) -> bytes:
    lines = []
    for name in names:
        with (directory / name).open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        lines.append(f"{digest}  {name}\n")
    return "".join(lines).encode("ascii")


def central_directory(apk: bytes) -> int:
    # Passhkey builds use ordinary ZIPs with no archive comment. The final
    # 22-byte end record stores the central directory size and offset.
    if apk[-22:-18] != b"PK\x05\x06" or apk[-2:] != b"\0\0":
        raise ValueError("expected an APK without a ZIP comment")
    size = int.from_bytes(apk[-10:-6], "little")
    offset = int.from_bytes(apk[-6:-2], "little")
    if offset + size != len(apk) - 22 or apk[offset:offset + 4] != b"PK\x01\x02":
        raise ValueError("invalid APK central directory")
    return offset


def verify_apk(unsigned_path: Path, signed_path: Path, cert: str, pqc_cert: str) -> None:
    report = subprocess.check_output(
        ["apksigner", "verify", "-Werr", "--verbose", "--print-certs", "--in", signed_path],
        text=True,
    )
    # Build Tools 37 counts a hybrid pair as one signer. Pin each role and
    # require the older Android signing identity to match the classical key.
    digests = re.findall(r"^(.*?): .*certificate SHA-256 digest: (.*)$", report, re.MULTILINE)
    expected = [
        ("V3.2 Hybrid Classical Signer", cert.lower()),
        ("V3.2 Hybrid PQC Signer", pqc_cert.lower()),
        ("V3.0 Signer", cert.lower()),
    ]
    required = {
        "Number of signers: 1",
        "Verified using v3 scheme (APK Signature Scheme v3): true",
        "Verified using v3.2 scheme (APK Signature Scheme v3.2): true",
    }
    if not required.issubset(report.splitlines()) or digests != expected:
        raise ValueError("expected v3.2 hybrid and v3 signatures with the pinned certificates")

    unsigned = unsigned_path.read_bytes()
    signed = signed_path.read_bytes()
    original = central_directory(unsigned)
    moved = central_directory(signed)
    # V2/V3 signing inserts zero alignment padding and an APK Signing Block
    # before the directory, changing only its offset in the ZIP end record.
    # Compare even compressed bytes and metadata; don't exempt META-INF.
    if signed[moved - 16:moved] != b"APK Sig Block 42":
        raise ValueError("missing APK Signing Block")
    block_size = int.from_bytes(signed[moved - 24:moved - 16], "little")
    block = moved - block_size - 8
    if not original <= block < original + 4096 or any(signed[original:block]):
        raise ValueError("unexpected APK signing padding or payload size")
    if signed[:original] != unsigned[:original] or signed[moved:-6] != unsigned[original:-6]:
        raise ValueError("signed APK payload differs from the verified unsigned APK")


def verify_signatures(directory: Path, signer: str) -> None:
    for name in ASSETS:
        subprocess.run(
            [*GPG, "--assert-signer", signer, "--verify", name + ".asc", name],
            cwd=directory, check=True,
        )


def verify(directory: Path, signer: str, cert: str, pqc_cert: str) -> None:
    expected = {*ASSETS, *(name + ".asc" for name in ASSETS)}
    if {file.name for file in directory.iterdir()} != expected:
        raise ValueError("expected exactly the four release files and their .asc signatures")
    for name in expected:
        require_file(directory / name)
    verify_signatures(directory, signer)
    if (directory / "SHA256SUMS").read_bytes() != checksums(directory, BINARIES):
        raise ValueError("release checksums do not match")
    verify_apk(directory / UNSIGNED, directory / SIGNED, cert, pqc_cert)


def package(build: Path, signed: Path, output: Path, signer: str, cert: str, pqc_cert: str) -> None:
    if output.exists() or output.is_symlink():
        raise ValueError(f"output already exists: {output}")
    for name in (*BUILDS, "SHA256SUMS"):
        require_file(build / name)
    require_file(signed)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "release"
        stage.mkdir()
        for name in BUILDS:
            shutil.copyfile(build / name, stage / name)
        (stage / "passhkey").chmod(0o755)
        expected = checksums(stage, BUILDS).splitlines()
        supplied = (build / "SHA256SUMS").read_bytes().replace(b" *", b"  ").splitlines()
        if sorted(supplied) != sorted(expected):
            raise ValueError("verified build checksums do not match")
        shutil.copyfile(signed, stage / SIGNED)
        verify_apk(stage / UNSIGNED, stage / SIGNED, cert, pqc_cert)
        (stage / "SHA256SUMS").write_bytes(checksums(stage, BINARIES))
        for name in ASSETS:
            subprocess.run(
                [*GPG, "--local-user", signer, "--armor", "--detach-sign", name],
                cwd=stage, check=True,
            )
        verify_signatures(stage, signer)
        stage.rename(output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("package", help="create and sign a local release directory")
    pack.add_argument("build", type=Path, help="output of verify-reproducible.sh")
    pack.add_argument("--signed-apk", type=Path, required=True)
    check = commands.add_parser("verify", help="check a release using only public keys")
    for command in (pack, check):
        command.add_argument("directory", type=Path, help="release directory")
        command.add_argument("--signer", required=True, help="OpenPGP primary fingerprint")
        command.add_argument("--cert-sha256", required=True, help="P-521 certificate SHA-256")
        command.add_argument("--pqc-cert-sha256", required=True, help="ML-DSA-87 certificate SHA-256")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-fA-F]{40}", args.signer):
        parser.error("--signer must be a full 40-hex OpenPGP fingerprint")
    for digest in (args.cert_sha256, args.pqc_cert_sha256):
        if not re.fullmatch("[0-9a-fA-F]{64}", digest):
            parser.error("expected a 64-hex certificate digest")
    try:
        if args.command == "package":
            package(args.build, args.signed_apk, args.directory, args.signer,
                    args.cert_sha256, args.pqc_cert_sha256)
        else:
            verify(args.directory, args.signer, args.cert_sha256, args.pqc_cert_sha256)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"release: {exc}\n")
    print(f"OK: {args.directory}")


if __name__ == "__main__":
    main()
