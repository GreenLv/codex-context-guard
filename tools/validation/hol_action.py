"""Resolve scanner metadata from the exact upstream Action revision."""

from __future__ import annotations

import re
import subprocess
import sys
from http.client import HTTPException
from urllib.request import urlopen

from .hol_evidence import VERSION as SCANNER_VERSION

UPSTREAM_ACTION = "hashgraph-online/ai-plugin-scanner-action"
HOL_WORKFLOW = "hol-plugin-scanner.yml"
HOL_PATH = f".github/workflows/{HOL_WORKFLOW}"
SHA_PATTERN = r"[0-9a-f]{40}"
ACTION_VERSION = r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
PIN = re.compile(
    rf"(?m)^( +uses: {re.escape(UPSTREAM_ACTION)}@)({SHA_PATTERN})( # v){ACTION_VERSION}$".encode()
)
MAX_VERSION_BYTES = 64


class MetadataError(ValueError):
    """The pinned Action's scanner version could not be established."""


def scanner_version(workflow: bytes) -> str:
    pins = tuple(PIN.finditer(workflow))
    if len(pins) != 1:
        raise MetadataError("HOL workflow must have one full Action pin")
    sha = pins[0][2].decode("ascii")
    url = f"https://raw.githubusercontent.com/{UPSTREAM_ACTION}/{sha}/scanner-version.txt"
    try:
        with urlopen(url, timeout=15) as response:
            if response.status != 200 or response.geturl() != url:
                raise MetadataError("unexpected upstream metadata response")
            raw = response.read(MAX_VERSION_BYTES + 1)
        version = raw.decode("ascii").removesuffix("\n").removesuffix("\r")
    except (OSError, HTTPException, UnicodeError) as exc:
        raise MetadataError("could not read upstream scanner metadata") from exc
    if len(raw) > MAX_VERSION_BYTES or SCANNER_VERSION.fullmatch(version) is None:
        raise MetadataError("invalid upstream scanner version")
    return version


def main() -> int:
    try:
        workflow = subprocess.run(
            ["git", "show", f"HEAD:{HOL_PATH}"], capture_output=True, check=True, timeout=15,
        ).stdout
        version = scanner_version(workflow)
    except (OSError, subprocess.SubprocessError):
        print("hol_action: could not read the checked-out HOL workflow", file=sys.stderr)
        return 1
    except MetadataError as exc:
        print(f"hol_action: {exc}", file=sys.stderr)
        return 1
    print(f"version={version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
