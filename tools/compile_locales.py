#!/usr/bin/env python3
"""Validate and compile the checked-in SecureScan gettext catalogs."""
from __future__ import annotations

from pathlib import Path
import sys

from babel.messages import mofile, pofile

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ROOT / "locales"
EXPECTED = ("en_GB", "es_MX", "fr_FR", "pt_BR")


def load_catalog(path: Path):
    with path.open("rb") as stream:
        return pofile.read_po(stream, abort_invalid=True)


def main() -> int:
    catalogs = {locale: load_catalog(LOCALES / f"{locale}.po") for locale in EXPECTED}
    reference = catalogs["en_GB"]
    reference_ids = {message.id for message in reference if message.id}
    failures: list[str] = []

    for locale, catalog in catalogs.items():
        ids = {message.id for message in catalog if message.id}
        missing = sorted(reference_ids - ids)
        extra = sorted(ids - reference_ids)
        if missing or extra:
            failures.append(f"{locale}: catalog mismatch; missing={missing}, extra={extra}")
        for message in catalog:
            if message.id and not message.string:
                failures.append(f"{locale}: untranslated msgid {message.id!r}")
        catalog.project = "SecureScan"
        catalog.version = "2.0.1"
        with (LOCALES / f"{locale}.mo").open("wb") as stream:
            mofile.write_mo(stream, catalog, use_fuzzy=False)
        print(f"Compiled {locale}.mo ({len(catalog)} messages)")

    # Keep the POT synchronized with the English source catalog.
    with (LOCALES / "securescan.pot").open("wb") as stream:
        pofile.write_po(stream, reference, omit_header=False, include_previous=False)

    if failures:
        for failure in failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        return 1
    print("Locale catalogs are synchronized and compiled.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
