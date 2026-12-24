"""Record what saic-python-client-ng sends and answers for every fixed case.

    python parity/generate.py CHECKOUT             # rewrite the vector files
    python parity/generate.py CHECKOUT --check     # fail if a file is out of date
    python parity/generate.py CHECKOUT crypto      # only the named groups

CHECKOUT is a clone of ``parity/UPSTREAM_REPO`` at ``parity/UPSTREAM_COMMIT``. The script needs
Python 3.12 or later with ``httpx``, ``tenacity`` and either ``pycryptodome`` or
``cryptography``. It runs offline: the vendor's OAuth credential is replaced with an invented
one before the reference's code runs, and its network calls end in this script.

Each run then reads the vendor's credential from the checkout's source and fails if any file or
commit message of this repository holds it.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import cases  # noqa: E402
import oracle  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VECTORS = ROOT / "crates" / "opensaic-protocol" / "tests" / "vectors"
REPO = (HERE / "UPSTREAM_REPO").read_text(encoding="utf-8").strip()
COMMIT = (HERE / "UPSTREAM_COMMIT").read_text(encoding="utf-8").strip()


def head(checkout: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    return result.stdout.strip()


def document(name: str, recorded: list[dict[str, Any]]) -> str:
    head = {"group": name, "reference": f"{REPO} @ {COMMIT}", "inputs": INPUTS}
    lines = [json.dumps(case, ensure_ascii=True, sort_keys=False) for case in recorded]
    text = json.dumps(head, indent=1, ensure_ascii=True)
    body = ",\n  ".join(lines)
    return f'{text[:-2]},\n "cases": [\n  {body}\n ]\n}}\n'


INPUTS = {
    "client_id": oracle.CLIENT_ID,
    "client_secret": oracle.CLIENT_SECRET,
    "vin": oracle.VIN,
    "email": oracle.EMAIL,
    "phone": oracle.PHONE,
    "country_code": oracle.COUNTRY_CODE,
    "password": oracle.PASSWORD,
    "token": oracle.TOKEN,
    "timestamp_ms": oracle.NOW_MS,
}


def scan(checkout: Path) -> list[str]:
    """Where this repository holds the vendor's credential, as text, hex or base64."""
    secrets = oracle.real_secrets(checkout)
    needles: dict[bytes, str] = {}
    hex_needles: dict[bytes, str] = {}
    for name, raw in secrets.items():
        forms = {raw}
        hex_needles[raw.hex().encode()] = name
        # Base64 in each of the three places a key can start inside a longer text.
        for shift in range(3):
            encoded = base64.b64encode(b"\0" * shift + raw)
            forms.add(encoded[(shift * 8 + 5) // 6 : (shift + len(raw)) * 8 // 6])
        needles.update(dict.fromkeys(forms, name))
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard", "-z"],
        capture_output=True,
        check=True,
    ).stdout
    paths = [ROOT / f.decode() for f in listed.split(b"\0") if f]
    texts = {p.relative_to(ROOT).as_posix(): p.read_bytes() for p in paths if p.is_file()}
    # A repository with no commit yet has no log; that is not a failure.
    texts["the commit messages"] = subprocess.run(
        ["git", "-C", str(ROOT), "log", "--all", "--format=%B"], capture_output=True
    ).stdout
    found = [
        f"{where}: {name}"
        for where, data in texts.items()
        for needle, name in needles.items()
        if needle in data or needle in where.encode()
    ]
    found.extend(
        f"{where}: {name}"
        for where, data in texts.items()
        for needle, name in hex_needles.items()
        if needle in data.lower() or needle in where.lower().encode()
    )
    print(f"scanned {len(texts) - 1} files for {len(secrets)} vendor values: {len(found)} found")
    return sorted(set(found))


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("checkout", type=Path)
    parser.add_argument("groups", nargs="*", help="groups to record (default: all)")
    parser.add_argument("--check", action="store_true", help="write nothing")
    args = parser.parse_args()

    if head(args.checkout) != COMMIT:
        parser.error(f"{args.checkout} is not {REPO} at {COMMIT}")
    known = [*cases.GROUPS]
    if unknown := sorted(set(args.groups) - set(known)):
        parser.error(f"unknown groups: {', '.join(unknown)}")

    logging.disable(logging.CRITICAL)
    harness = oracle.Harness(args.checkout)
    stale = []
    for name in args.groups or known:
        recorded = cases.GROUPS[name](harness)
        text = document(name, recorded)
        path = VECTORS / f"{name}.json"
        fresh = path.exists() and path.read_text(encoding="utf-8") == text
        print(f"{name}: {len(recorded)} cases{'' if fresh else ', changed'}")
        if not fresh:
            stale.append(name)
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")

    if leaks := scan(args.checkout):
        print("the vendor credential is in this repository:", *leaks, sep="\n  ", file=sys.stderr)
        return 1
    if args.check and stale:
        print(f"out of date: {', '.join(stale)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
