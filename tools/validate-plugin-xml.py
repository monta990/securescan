#!/usr/bin/env python3
"""Validate SecureScan Marketplace metadata against the local release tree."""
from __future__ import annotations

from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    setup = (ROOT / "setup.php").read_text(encoding="utf-8")
    match = re.search(r"PLUGIN_SECURESCAN_VERSION'\s*,\s*'([0-9]+\.[0-9]+\.[0-9]+)'", setup)
    if not match:
        fail("Unable to read semantic version from setup.php")
    version = match.group(1)

    try:
        tree = ET.parse(ROOT / "plugin.xml")
    except (ET.ParseError, OSError) as exc:
        fail(f"plugin.xml is not valid XML: {exc}")
    node = tree.getroot()
    if node.tag != "root":
        fail("plugin.xml root element must be <root>")

    version_nodes = node.findall("./versions/version")
    if len(version_nodes) != 1:
        fail("plugin.xml must contain exactly one current version entry")
    version_node = version_nodes[0]
    if (version_node.findtext("num") or "").strip() != version:
        fail(f"setup.php version {version} does not match plugin.xml")

    compatibility_nodes = version_node.findall("compatibility")
    if len(compatibility_nodes) != 2 or any(not (item.text or "").strip() for item in compatibility_nodes):
        fail("the current version must declare both non-empty compatibility bounds")

    url = (version_node.findtext("download_url") or "").strip()
    expected_url = f"https://github.com/monta990/securescan/releases/download/{version}/securescan-{version}.zip"
    if url != expected_url:
        fail(f"download_url must be {expected_url}")

    locales = [(item.text or "").strip() for item in node.findall("./langs/lang")]
    if not locales or any(not locale for locale in locales) or len(locales) != len(set(locales)):
        fail("plugin.xml locale declarations are empty or duplicated")
    for locale in locales:
        for extension in ("po", "mo"):
            path = ROOT / "locales" / f"{locale}.{extension}"
            if not path.is_file():
                fail(f"declared locale {locale} is missing {path.name}")

    print(f"Validated SecureScan {version}: metadata, download URL and {len(locales)} locale catalogs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
