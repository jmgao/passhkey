"""End-to-end release checks with disposable OpenPGP and Android keys."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).resolve().with_name("release.py")
GENERATE = SCRIPT.with_name("generate-keystore.sh")
SIGN = SCRIPT.with_name("sign-apk.py")
PASSWORD = b"test passphrase\n"


class ReleaseTest(unittest.TestCase):
    @classmethod
    def cmd(cls, *args, public=False, fail=False, data=None):
        home = cls.root / ("public" if public else "private")
        env = dict(os.environ, GNUPGHOME=str(home), HOME=str(cls.root))
        result = subprocess.run(args, cwd=cls.root, env=env, capture_output=True, input=data)
        if bool(result.returncode) != fail:
            raise AssertionError(f"{args}: {result.stdout!r} {result.stderr!r}")
        return result.stdout

    @classmethod
    def sign_apk(cls, source, target):
        cls.cmd(SIGN, "test.p12", source, target, data=PASSWORD)

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for name in ("private", "public"):
            (cls.root / name).mkdir(mode=0o700)
        cls.addClassCleanup(cls.cmd, "gpgconf", "--kill", "gpg-agent")
        cls.addClassCleanup(cls.cmd, "gpgconf", "--kill", "gpg-agent", public=True)
        cls.cmd(
            "gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-generate-key", "Release test <test@example.invalid>", "ed25519", "sign", "1d",
        )
        keys = cls.cmd("gpg", "--with-colons", "--list-keys").decode().splitlines()
        cls.fpr = next(line.split(":")[9] for line in keys if line.startswith("fpr:"))
        cls.cmd("gpg", "--batch", "--import", data=cls.cmd("gpg", "--export"), public=True)

        sdk = Path(os.environ["ANDROID_HOME"])
        cls.build = cls.root / "verified build"
        cls.build.mkdir()
        (cls.root / "AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="dev.passhkey.test"><uses-sdk android:minSdkVersion="31"/>'
            '<application/></manifest>'
        )
        apk = cls.build / "passhkey-unsigned.apk"
        cls.cmd(
            "aapt2", "link", "-I", sdk / "platforms/android-37.0/android.jar",
            "--manifest", "AndroidManifest.xml", "-o", apk,
        )
        # Generate under a disposable source root, never in the release checkout.
        scripts = cls.root / "scripts"
        scripts.mkdir()
        cls.generate = shutil.copy2(GENERATE, scripts)
        cls.pins = cls.root / "crates/passhkey/src/import_key/roots/apk-signing.sha256"
        cls.pins.parent.mkdir(parents=True)
        cls.pins.touch()
        cls.cmd(cls.generate, "test.p12", data=b"short\n", fail=True)
        pins = cls.cmd(cls.generate, "test.p12", data=PASSWORD).decode()
        values = dict(line.split("=") for line in pins.splitlines())
        cls.cert = values["CERT_SHA256"]
        cls.pqc_cert = values["PQC_CERT_SHA256"]
        cls.sign_apk(apk, "signed.apk")
        binary = cls.build / "passhkey"
        binary.write_bytes(b"test binary")
        (cls.build / "SHA256SUMS").write_bytes(subprocess.check_output(
            ["sha256sum", binary.name, apk.name], cwd=cls.build,
        ))
        cls.assets = cls.root / "release assets"
        cls.package(cls.build, cls.assets, "signed.apk")

    @classmethod
    def package(cls, build, output, signed, **kwargs):
        cls.cmd(sys.executable, SCRIPT, "package", build, output, "--signed-apk", signed,
                "--signer", cls.fpr, "--cert-sha256", cls.cert,
                "--pqc-cert-sha256", cls.pqc_cert, **kwargs)

    def verify(self, directory, signer=None, cert=None, pqc_cert=None, **kwargs):
        self.cmd(sys.executable, SCRIPT, "verify", directory, "--signer", signer or self.fpr,
                 "--cert-sha256", cert or self.cert, "--pqc-cert-sha256", pqc_cert or self.pqc_cert,
                 public=True, **kwargs)

    def test_hybrid_and_older_android(self):
        self.assertEqual((self.root / "test.p12").stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(self.cert, self.pqc_cert)
        for sdk, scheme, pin in ((31, "v3", self.cert), (37, "v3.2", self.pqc_cert)):
            report = self.cmd("apksigner", "verify", "-Werr", "--print-certs", "--verbose",
                              "--min-sdk-version", str(sdk), "--max-sdk-version", str(sdk),
                              "signed.apk").decode()
            self.assertIn(f"Verified using {scheme} scheme (APK Signature Scheme {scheme}): true",
                          report)
            self.assertIn(f"certificate SHA-256 digest: {pin}", report)

    def test_replace_destination_and_sign_in_place(self):
        apk = self.build / "passhkey-unsigned.apk"
        output = self.root / "replace.apk"
        output.write_bytes(b"old output")
        self.sign_apk(apk, output)
        self.cmd("apksigner", "verify", "-Werr", output)

        inplace = shutil.copyfile(apk, self.root / "in-place.apk")
        self.cmd(SIGN, "test.p12", inplace, inplace, data=b"wrong password\n", fail=True)
        self.assertEqual(inplace.read_bytes(), apk.read_bytes())
        self.sign_apk(inplace, inplace)
        self.cmd("apksigner", "verify", "-Werr", inplace)

    def test_signing_failures_do_not_publish_or_overwrite(self):
        apk = self.build / "passhkey-unsigned.apk"
        self.cmd(self.generate, "test.p12", data=PASSWORD, fail=True)
        self.cmd(self.generate, "replacement.p12", data=PASSWORD, fail=True)
        self.assertFalse((self.root / "replacement.p12").exists())
        self.assertEqual(self.pins.read_bytes(), bytes.fromhex(self.cert + self.pqc_cert))
        self.cmd(SIGN, "test.p12", apk, "test.p12", data=PASSWORD, fail=True)
        self.cmd(SIGN, "test.p12", apk, "bad.apk", data=b"wrong password\n", fail=True)
        self.assertFalse((self.root / "bad.apk").exists())

    def test_verify_with_public_key_only(self):
        self.verify(self.assets)
        self.assertTrue(os.access(self.assets / "passhkey", os.X_OK))
        subprocess.run(["sha256sum", "--strict", "--check", "SHA256SUMS"], cwd=self.assets,
                       check=True, capture_output=True)
        self.verify(self.assets, signer="1" * 40, fail=True)
        self.verify(self.assets, cert="2" * 64, fail=True)
        self.verify(self.assets, pqc_cert="3" * 64, fail=True)

    def test_require_each_detached_signature(self):
        copy = shutil.copytree(self.assets, self.root / "tampered")
        for signature in copy.glob("*.asc"):
            with self.subTest(name=signature.name):
                original = signature.read_bytes()
                signature.write_bytes(b"invalid")
                self.verify(copy, fail=True)
                signature.write_bytes(original)
        (copy / "passhkey").write_bytes(b"other binary")
        self.verify(copy, fail=True)

    def test_reject_unsigned_and_validly_signed_different_payload(self):
        apk = self.build / "passhkey-unsigned.apk"
        other = shutil.copyfile(apk, self.root / "other.apk")
        with zipfile.ZipFile(other, "a") as archive:
            archive.writestr("META-INF/other", b"different")
        self.sign_apk(other, "other-signed.apk")
        output = self.root / "bad-apk"
        for signed in (apk, "other-signed.apk"):
            self.package(self.build, output, signed, fail=True)
            self.assertFalse(output.exists())

    def test_reject_classical_only_signature(self):
        self.cmd(
            Path(os.environ["PASSHKEY_SIGNING_JAVA_HOME"]) / "bin/java",
            "-jar", os.environ["PASSHKEY_APKSIGNER_JAR"], "sign",
            "--ks", "test.p12", "--ks-key-alias", "p521", "--ks-pass", "stdin",
            "--v4-signing-enabled", "false", "--out", "classical.apk",
            self.build / "passhkey-unsigned.apk", data=PASSWORD,
        )
        self.cmd("apksigner", "verify", "-Werr", "classical.apk")
        output = self.root / "classical-only"
        self.package(self.build, output, "classical.apk", fail=True)
        self.assertFalse(output.exists())

    def test_reject_modified_verified_input(self):
        build = shutil.copytree(self.build, self.root / "modified")
        (build / "passhkey").write_bytes(b"other binary")
        output = self.root / "bad-checksum"
        self.package(build, output, "signed.apk", fail=True)
        self.assertFalse(output.exists())

    def test_no_partial_output_or_overwrite(self):
        output = self.root / "no-key"
        self.package(self.build, output, "signed.apk", public=True, fail=True)
        self.assertFalse(output.exists())
        output.mkdir()
        self.package(self.build, output, "signed.apk", fail=True)
        self.assertEqual(list(output.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
