#!/usr/bin/env python3
"""Unit tests for verify_android_manifest.py."""

from __future__ import annotations

import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_android_manifest as verifier


def make_manifest(
    *,
    package: str = "dev.jmgao.passhkey",
    min_sdk: str | None = "31",
    app_attrs: str = (
        'android:allowBackup="false" '
        'android:fullBackupContent="false" '
        'android:dataExtractionRules="@xml/passhkey_data_extraction_rules" '
        'android:usesCleartextTraffic="false"'
    ),
    main_activity: str = '<activity android:name=".MainActivity" android:exported="true" />',
    pair_link: str = (
        '<activity android:name="dev.passhkey.plugin.PairLinkActivity" '
        'android:exported="true" android:taskAffinity="" android:excludeFromRecents="true" />'
    ),
    sign_approval: str = (
        '<activity android:name="dev.passhkey.plugin.SignApprovalActivity" '
        'android:exported="false" android:launchMode="singleInstance" android:taskAffinity="" />'
    ),
    cert_approval: str = (
        '<activity android:name="dev.passhkey.plugin.CertificateApprovalActivity" '
        'android:exported="false" android:launchMode="singleInstance" android:taskAffinity="" />'
    ),
    iid_receiver: str = (
        '<receiver android:name="com.google.firebase.iid.FirebaseInstanceIdReceiver" '
        'android:exported="true" android:enabled="false" />'
    ),
    extra_components: str = "",
) -> str:
    uses_sdk = (
        f'<uses-sdk android:minSdkVersion="{min_sdk}" />' if min_sdk is not None else ""
    )
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
    {uses_sdk}
    <application {app_attrs}>
        {main_activity}
        {pair_link}
        {sign_approval}
        {cert_approval}
        {iid_receiver}
        <service android:name="dev.passhkey.plugin.BleGattService" android:exported="false" />
        <service android:name="dev.passhkey.plugin.PasshkeyMessagingService" android:exported="false" />
        {extra_components}
    </application>
</manifest>
"""


class VerifyAndroidManifestTest(unittest.TestCase):
    def assert_fails_with(self, xml: str, needle: str) -> None:
        errors = verifier.verify_manifest_xml(xml)
        self.assertTrue(
            any(needle in err for err in errors),
            f"expected error containing {needle!r}, got {errors!r}",
        )

    def test_valid_release_manifest_passes(self) -> None:
        self.assertEqual(verifier.verify_manifest_xml(make_manifest()), [])

    def test_main_activity_explicit_empty_or_package_affinity_passes(self) -> None:
        for affinity in ("", "dev.jmgao.passhkey"):
            xml = make_manifest(
                main_activity=(
                    '<activity android:name="dev.jmgao.passhkey.MainActivity" '
                    f'android:exported="true" android:taskAffinity="{affinity}" />'
                )
            )
            self.assertEqual(verifier.verify_manifest_xml(xml), [])

    def test_main_activity_unexpected_affinity_fails(self) -> None:
        xml = make_manifest(
            main_activity=(
                '<activity android:name=".MainActivity" '
                'android:exported="true" android:taskAffinity="com.other.task" />'
            )
        )
        self.assert_fails_with(xml, "unexpected taskAffinity")

        inherited = make_manifest(
            app_attrs=(
                'android:allowBackup="false" '
                'android:fullBackupContent="false" '
                'android:dataExtractionRules="@xml/passhkey_data_extraction_rules" '
                'android:usesCleartextTraffic="false" '
                'android:taskAffinity="com.other.task"'
            )
        )
        self.assert_fails_with(inherited, "unexpected taskAffinity")

    def test_min_sdk_checks(self) -> None:
        self.assert_fails_with(make_manifest(min_sdk="30"), "minSdkVersion")
        self.assert_fails_with(make_manifest(min_sdk="S"), "minSdkVersion")
        self.assert_fails_with(make_manifest(min_sdk=None), "missing <uses-sdk>")
        self.assertEqual(verifier.verify_manifest_xml(make_manifest(min_sdk="35")), [])

    def test_application_security_attributes(self) -> None:
        base = (
            'android:allowBackup="false" '
            'android:fullBackupContent="false" '
            'android:dataExtractionRules="@xml/passhkey_data_extraction_rules" '
            'android:usesCleartextTraffic="false"'
        )
        self.assert_fails_with(
            make_manifest(app_attrs=base.replace('allowBackup="false"', 'allowBackup="true"')),
            "allowBackup",
        )
        self.assert_fails_with(
            make_manifest(app_attrs=base.replace('fullBackupContent="false"', 'fullBackupContent="true"')),
            "fullBackupContent",
        )
        self.assert_fails_with(
            make_manifest(app_attrs=base.replace("passhkey_data_extraction_rules", "other")),
            "dataExtractionRules",
        )
        self.assert_fails_with(
            make_manifest(app_attrs=base.replace('usesCleartextTraffic="false"', 'usesCleartextTraffic="true"')),
            "usesCleartextTraffic",
        )
        self.assert_fails_with(
            make_manifest(app_attrs=base.replace('android:usesCleartextTraffic="false"', "")),
            "usesCleartextTraffic",
        )
        self.assert_fails_with(
            make_manifest(app_attrs=base + ' android:debuggable="true"'),
            "debuggable",
        )

    def test_firebase_components(self) -> None:
        self.assert_fails_with(
            make_manifest(
                extra_components='<provider android:name="com.google.firebase.provider.FirebaseInitProvider" android:exported="false" />'
            ),
            "FirebaseInitProvider",
        )
        self.assert_fails_with(
            make_manifest(
                extra_components='<service android:name="com.google.firebase.messaging.FirebaseMessagingService" android:exported="false" />'
            ),
            "FirebaseMessagingService",
        )
        self.assert_fails_with(make_manifest(iid_receiver=""), "FirebaseInstanceIdReceiver")
        self.assert_fails_with(
            make_manifest(
                iid_receiver='<receiver android:name="com.google.firebase.iid.FirebaseInstanceIdReceiver" android:exported="true" android:enabled="true" />'
            ),
            "FirebaseInstanceIdReceiver",
        )
        self.assert_fails_with(
            make_manifest(
                iid_receiver='<receiver android:name="com.google.firebase.iid.FirebaseInstanceIdReceiver" android:exported="true" />'
            ),
            "FirebaseInstanceIdReceiver",
        )

    def test_pair_link_activity_hardening(self) -> None:
        self.assert_fails_with(
            make_manifest(
                pair_link='<activity android:name="dev.passhkey.plugin.PairLinkActivity" android:exported="true" android:excludeFromRecents="true" />'
            ),
            "taskAffinity",
        )
        self.assert_fails_with(
            make_manifest(
                pair_link='<activity android:name="dev.passhkey.plugin.PairLinkActivity" android:exported="true" android:taskAffinity="" />'
            ),
            "excludeFromRecents",
        )

    def test_approval_activities_hardening(self) -> None:
        self.assert_fails_with(
            make_manifest(
                sign_approval='<activity android:name="dev.passhkey.plugin.SignApprovalActivity" android:exported="true" android:launchMode="singleInstance" android:taskAffinity="" />'
            ),
            "SignApprovalActivity",
        )
        self.assert_fails_with(
            make_manifest(
                cert_approval='<activity android:name="dev.passhkey.plugin.CertificateApprovalActivity" android:exported="false" android:launchMode="standard" android:taskAffinity="" />'
            ),
            "CertificateApprovalActivity",
        )
        self.assert_fails_with(
            make_manifest(
                cert_approval='<activity android:name="dev.passhkey.plugin.CertificateApprovalActivity" android:exported="false" android:launchMode="singleInstance" />'
            ),
            "CertificateApprovalActivity",
        )

    def test_unexpected_exported_components_fail(self) -> None:
        cases = [
            '<receiver android:name="androidx.profileinstaller.ProfileInstallReceiver" android:exported="true" />',
            '<service android:name="com.example.LeakService" android:exported="true" />',
            '<provider android:name="com.example.LeakProvider" android:exported="true" />',
            '<activity-alias android:name=".Alias" android:exported="true" />',
            '<activity android:name="com.evil.MainActivity" android:exported="true" />',
            '<receiver android:name="com.example.Implicit"><intent-filter><action android:name="x" /></intent-filter></receiver>',
        ]
        for extra in cases:
            with self.subTest(extra=extra):
                self.assert_fails_with(make_manifest(extra_components=extra), "unexpected exported")

        # Disabled exported component is permitted.
        disabled = '<receiver android:name="com.example.Disabled" android:exported="true" android:enabled="false" />'
        self.assertEqual(verifier.verify_manifest_xml(make_manifest(extra_components=disabled)), [])

    def test_malformed_xml_and_cli_exit_codes(self) -> None:
        self.assert_fails_with("<manifest", "invalid XML")
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = Path(tmp) / "ok.xml"
            bad_path = Path(tmp) / "bad.xml"
            ok_path.write_text(make_manifest(), encoding="utf-8")
            bad_path.write_text(make_manifest(min_sdk="29"), encoding="utf-8")
            with mock.patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(verifier.main([str(ok_path)]), 0)
            with mock.patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(verifier.main([str(bad_path)]), 1)
                self.assertEqual(verifier.main([str(Path(tmp) / "missing.xml")]), 1)


if __name__ == "__main__":
    unittest.main()
