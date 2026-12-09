#!/usr/bin/env python3
"""Sign a Passhkey APK using the P-521 and ML-DSA-87 keys in a PKCS#12 store."""

import argparse
import getpass
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from release import verify_apk


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("keystore", type=Path)
    parser.add_argument("unsigned", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    java_home = os.getenv("PASSHKEY_SIGNING_JAVA_HOME")
    jar = os.getenv("PASSHKEY_APKSIGNER_JAR")
    if not java_home or not jar:
        parser.error("run in the pinned Nix shell")
    if args.output.resolve() == args.keystore.resolve():
        parser.error("refusing to overwrite the keystore")

    if sys.stdin.isatty():
        password = getpass.getpass("Keystore password: ")
    else:
        password = sys.stdin.readline().rstrip("\n")
    if not password:
        parser.error("missing keystore password")
    try:
        with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
            signed = Path(tmp) / "signed.apk"
            pins = subprocess.check_output(
                [Path(java_home) / "bin/java", "-cp", jar, Path(__file__).with_name("SignApk.java"),
                 args.keystore, args.unsigned, signed],
                input=password + "\n", text=True,
            )
            classical, pqc = pins.splitlines()
            verify_apk(args.unsigned, signed, classical, pqc)
            signed.replace(args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"sign-apk: {exc}\n")
    print(f"OK: {args.output}")


if __name__ == "__main__":
    main()
