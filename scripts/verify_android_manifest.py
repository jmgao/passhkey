#!/usr/bin/env python3
"""Verify security invariants on a merged release AndroidManifest.xml."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

MIN_SDK_VERSION = 31
EXPECTED_DATA_EXTRACTION_RULES = "@xml/passhkey_data_extraction_rules"

FORBIDDEN_COMPONENTS = (
    "com.google.firebase.provider.FirebaseInitProvider",
    "com.google.firebase.messaging.FirebaseMessagingService",
)
FIREBASE_IID_RECEIVER = "com.google.firebase.iid.FirebaseInstanceIdReceiver"
PAIR_LINK_ACTIVITY = "dev.passhkey.plugin.PairLinkActivity"
APPROVAL_ACTIVITIES = (
    "dev.passhkey.plugin.SignApprovalActivity",
    "dev.passhkey.plugin.CertificateApprovalActivity",
)


def _attr(elem: ET.Element, name: str) -> str | None:
    return elem.attrib.get(f"{ANDROID_NS}{name}")


def _resolve_name(raw: str, package: str) -> str:
    if raw.startswith("."):
        return f"{package}{raw}"
    if "." not in raw:
        return f"{package}.{raw}"
    return raw


def _is_exported(elem: ET.Element) -> bool:
    exported = _attr(elem, "exported")
    if exported is not None:
        return exported == "true"
    # Fail closed if an intent-filter is present without an explicit android:exported.
    return elem.find("intent-filter") is not None


def verify_manifest_xml(xml_text: str) -> list[str]:
    """Return a list of security-invariant violations (empty when valid)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return [f"invalid XML: {exc}"]

    if root.tag != "manifest":
        return [f"expected root <manifest>, found <{root.tag}>"]

    errors: list[str] = []
    package = (root.attrib.get("package") or "").strip()
    if not package:
        errors.append("<manifest> is missing a non-empty package attribute")

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is None:
        errors.append("missing <uses-sdk> element")
    else:
        raw_min = _attr(uses_sdk, "minSdkVersion")
        try:
            min_sdk = int(raw_min) if raw_min is not None else None
        except ValueError:
            min_sdk = None
        if min_sdk is None or min_sdk < MIN_SDK_VERSION:
            errors.append(
                f"android:minSdkVersion must be >= {MIN_SDK_VERSION}, found {raw_min!r}"
            )

    apps = root.findall("application")
    if len(apps) != 1:
        errors.append(f"expected exactly 1 <application>, found {len(apps)}")
        return errors
    app = apps[0]

    required_app_attrs = {
        "allowBackup": "false",
        "fullBackupContent": "false",
        "dataExtractionRules": EXPECTED_DATA_EXTRACTION_RULES,
        "usesCleartextTraffic": "false",
    }
    for name, expected in required_app_attrs.items():
        actual = _attr(app, name)
        if actual != expected:
            errors.append(
                f"<application> android:{name} must be {expected!r}, found {actual!r}"
            )
    if _attr(app, "debuggable") == "true":
        errors.append("<application> android:debuggable must not be 'true' in release")

    app_affinity = _attr(app, "taskAffinity")
    main_activity_name = f"{package}.MainActivity" if package else ""
    allowed_exported = {PAIR_LINK_ACTIVITY}
    if main_activity_name:
        allowed_exported.add(main_activity_name)

    activities: dict[str, ET.Element] = {}
    receivers: dict[str, ET.Element] = {}
    seen_components: list[tuple[str, str, ET.Element]] = []

    for child in app:
        if child.tag not in COMPONENT_TAGS:
            continue
        raw_name = _attr(child, "name")
        if not raw_name:
            errors.append(f"<{child.tag}> is missing android:name")
            continue
        name = _resolve_name(raw_name, package) if package else raw_name
        seen_components.append((child.tag, name, child))
        if child.tag == "activity":
            activities[name] = child
        elif child.tag == "receiver":
            receivers[name] = child

    for tag, name, elem in seen_components:
        if name in FORBIDDEN_COMPONENTS:
            errors.append(f"forbidden <{tag}> present: {name}")
        enabled = _attr(elem, "enabled") != "false"
        if enabled and _is_exported(elem):
            if tag != "activity" or name not in allowed_exported:
                errors.append(f"unexpected exported enabled <{tag}>: {name}")

    iid_receiver = receivers.get(FIREBASE_IID_RECEIVER)
    if iid_receiver is None:
        errors.append(f"missing <receiver> {FIREBASE_IID_RECEIVER}")
    elif _attr(iid_receiver, "enabled") != "false":
        errors.append(
            f"{FIREBASE_IID_RECEIVER} must have android:enabled='false', "
            f"found {_attr(iid_receiver, 'enabled')!r}"
        )

    pair_link = activities.get(PAIR_LINK_ACTIVITY)
    if pair_link is None:
        errors.append(f"missing <activity> {PAIR_LINK_ACTIVITY}")
    else:
        if _attr(pair_link, "taskAffinity") != "":
            errors.append(
                f"{PAIR_LINK_ACTIVITY} must set android:taskAffinity='', "
                f"found {_attr(pair_link, 'taskAffinity')!r}"
            )
        if _attr(pair_link, "excludeFromRecents") != "true":
            errors.append(
                f"{PAIR_LINK_ACTIVITY} must set android:excludeFromRecents='true', "
                f"found {_attr(pair_link, 'excludeFromRecents')!r}"
            )

    for act_name in APPROVAL_ACTIVITIES:
        act = activities.get(act_name)
        if act is None:
            errors.append(f"missing <activity> {act_name}")
            continue
        if _attr(act, "exported") != "false":
            errors.append(
                f"{act_name} must set android:exported='false', "
                f"found {_attr(act, 'exported')!r}"
            )
        if _attr(act, "launchMode") != "singleInstance":
            errors.append(
                f"{act_name} must set android:launchMode='singleInstance', "
                f"found {_attr(act, 'launchMode')!r}"
            )
        if _attr(act, "taskAffinity") != "":
            errors.append(
                f"{act_name} must set android:taskAffinity='', "
                f"found {_attr(act, 'taskAffinity')!r}"
            )

    if main_activity_name:
        main_act = activities.get(main_activity_name)
        if main_act is None:
            errors.append(f"missing <activity> {main_activity_name}")
        else:
            # Omitted activity taskAffinity inherits <application>, which defaults to package.
            explicit = _attr(main_act, "taskAffinity")
            effective = explicit if explicit is not None else (
                app_affinity if app_affinity is not None else package
            )
            if effective not in ("", package):
                errors.append(
                    f"{main_activity_name} has unexpected taskAffinity {effective!r} "
                    f"(expected '' or {package!r})"
                )

    return errors


def verify_manifest_file(path: Path) -> list[str]:
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"could not read {path}: {exc}"]
    return verify_manifest_xml(content)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify security invariants on a merged release AndroidManifest.xml."
    )
    parser.add_argument("manifest", type=Path, help="Path to merged AndroidManifest.xml")
    args = parser.parse_args(argv)

    errors = verify_manifest_file(args.manifest)
    if errors:
        print(f"FAIL: {args.manifest} ({len(errors)} violation(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"OK: {args.manifest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
