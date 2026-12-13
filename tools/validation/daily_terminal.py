"""Hand off a prepared batch to an independent native terminal, on request."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from tools.validation import daily_upgrade as daily


def arguments(args, plan_path):
    # Regenerate a closed argument list. Never relay --open-terminal or
    # interpolate a CLI, program or working directory supplied by a receipt.
    words = ["--plan", str(plan_path), "--output", str(args.output), "--one-exit",
             "--wait-minutes", str(args.wait_minutes)]
    if args.review_minutes is not None:
        words.extend(["--review-minutes", str(args.review_minutes)])
    if args.no_reopen:
        words.append("--no-reopen")
    return words


def _script(words, *, windows):
    tool = daily.ROOT / "tools/validation/run_daily_upgrade"
    if windows:
        # ASCII JSON keeps the PowerShell 5.1 script encoding-independent.
        # Both PowerShell's FileSystem location and native cwd are explicit.
        data = json.dumps({"entry": str(tool.with_suffix(".ps1")), "python": sys.executable,
                           "root": str(daily.ROOT), "words": words}, ensure_ascii=True)
        return ("$ErrorActionPreference = 'Stop'\n"
                "$request = ConvertFrom-Json -InputObject '" + data.replace("'", "''") + "'\n"
                "Set-Location -LiteralPath $request.root\n"
                "[System.Environment]::CurrentDirectory = $request.root\n"
                "& $request.entry -Python $request.python -Target daily "
                "-Arguments ([string[]]$request.words)\n"
                "Write-Host ('Upgrade exit code ' + $global:LASTEXITCODE)\n")
    return ("#!/bin/sh\nset -eu\numask 077\ncd " + shlex.quote(str(daily.ROOT)) + "\nexec "
            + shlex.join([str(tool.with_suffix(".sh")), "--python", sys.executable, "daily", *words])
            + "\n")


def stage(output: Path, words: list[str]):
    """Write an exclusive local launcher only inside an established private batch."""
    daily.require(os.name == "nt" or sys.platform == "darwin",
                  "start --one-exit in an external terminal on this platform")
    daily.base._no_link_ancestors(output)
    daily.base._private_directory(output)
    windows = os.name == "nt"
    content = _script(words, windows=windows).encode("utf-8")
    suffix = "ps1" if windows else "command"
    for index in range(1, 101):
        path = output / f"one-exit-{index}.{suffix}"
        try:
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_BINARY", 0),
                         0o700)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        expected = hashlib.sha256(content).hexdigest()
        daily.require(daily.base.sha(path) == expected, "written terminal launcher differs from request")
        return path, expected
    raise daily.UpgradeError("too many retained terminal launchers")


def launch(request, tools):
    path, digest = request
    daily.require(daily.base.sha(path) == digest, "terminal launcher changed")
    if os.name == "nt":
        shell = tools["powershell"]
        daily.require(daily._sha_loose(Path(shell["path"])) == shell["sha256"],
                      "prepared PowerShell changed")
        arguments = subprocess.list2cmdline(["-NoProfile", "-NoExit", "-File", str(path)])
        os.startfile(shell["path"], arguments=arguments, cwd=str(daily.ROOT))
    else:
        subprocess.run(["/usr/bin/open", "-a", "/System/Applications/Utilities/Terminal.app",
                        str(path)], capture_output=True, check=True, timeout=20,
                       env=daily._scrubbed_env())
