"""Supervise one optional, stopped-host daily upgrade in an external terminal.

All installation decisions still belong to daily_upgrade. The supervisor
owns readiness, the quiet window, a private backup, and the operator display.
It never sends a quit, edits trust, starts a model turn or installs a service.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from tools.validation import daily_backup as backup
from tools.validation import daily_exit_host as host
from tools.validation import daily_terminal as terminal
from tools.validation import daily_upgrade as daily

base = daily.base
require = daily.require
MARKER = "one-exit.json"
BACKUP_STAGE = "one_exit_backup"
POLL_SECONDS = 2


def _show(english, chinese):
    message = english + " / " + chinese
    try:
        message.encode(sys.stdout.encoding or "utf-8")
    except UnicodeEncodeError:
        message = english
    print(message, flush=True)


def _plan(path):
    try:
        return daily._load_plan(path)
    except FileNotFoundError as exc:
        raise daily.UpgradeError(
            "a pinned path disappeared. Check the Desktop package, CLI, workspace and release. "
            "For a moved Desktop, review its new path and use a fresh plan and batch. "
            "An installed target needs verification only") from exc


def _old_install(plan, prepared, *, recovering):
    old = prepared["subject"]["installed_before"]
    version = old["version"]
    require(old["registered"] and old["installed"] and old["enabled"] is True
            and isinstance(version, str) and daily.VERSION_PATTERN.fullmatch(version),
            "one-exit needs an enabled stable installation with a retained release")
    require(tuple(map(int, version.split("."))) < tuple(map(int, plan["target_version"].split("."))),
            "one-exit requires a newer target")
    root = base._absolute_real(old["market_root"], "retained marketplace release")
    home = daily._daily_home()
    require(not root.is_relative_to(home), "the retained release must be outside the daily HOME")
    artifact = daily._verify_artifact(plan, str(root), version)
    slot = home / "plugins" / "cache" / daily.MARKET / daily.PLUGIN_NAME / version
    daily._checked_cache_ancestors(slot)
    if not recovering:
        require(daily._cache_candidates(home, version) == [slot]
                and not os.path.lexists(slot.parent / plan["target_version"]),
                "old cache missing, ambiguous or target slot already exists")
        daily.compare_artifact(root, slot)
    return {"old_artifact": artifact, "installed_slot": str(slot)}


def _prior_backup(output, journal, prepared_sha):
    """Only the backup bound before the first official intent is authoritative."""
    reference = None
    for event in journal:
        if event["event"] == "note" and event["stage"] == BACKUP_STAGE:
            reference = event["message"]
        if event["event"] == "intent":
            require(isinstance(reference, dict)
                    and re.fullmatch(r"guard-data-[1-9]\d{0,3}\.json", reference.get("receipt", "")),
                    "interrupted apply lacks its supervised backup")
            path = output / reference["receipt"]
            record, digest = base._read_json_with_sha(path)
            require(reference["sha256"] == digest and record["prepared_sha256"] == prepared_sha
                    and record["schema"] == "cg-daily-backup/v1"
                    and record["archive"] == path.with_suffix(".zip").name,
                    "backup receipt differs from the interrupted apply")
            return record
    return None


def check_installed_data(output, prepared_sha, applied, apply_sha, *, data=None, expected=None):
    """Only the supervisor may establish a missing check. Later live writes are expected."""
    path = output / "one-exit-data.json"
    require(applied.get("one_exit_sha256") == base.sha(output / MARKER)
            and applied.get("prepared_sha256") == prepared_sha and applied.get("status") == "applied",
            "supervised installation does not match its batch")
    journal = daily._read_journal(output / daily.JOURNAL_NAME)
    require(journal[0]["prepared_sha256"] == prepared_sha
            and journal[0]["subject_sha256"] == applied["subject_sha256"],
            "supervised installation does not match its journal")
    record = _prior_backup(output, journal, prepared_sha)
    require(record is not None and (expected is None or expected == record),
            "supervised installation has no matching backup")
    fact = {"schema": "cg-daily-data-check/v1", "prepared_sha256": prepared_sha,
            "apply_sha256": apply_sha, "backup_sha256": base.digest(record),
            "tree_sha256": record["tree_sha256"]}
    if os.path.lexists(path):
        require(base._read_json(path) == fact, "the data check belongs to a different upgrade")
        return
    require(data is not None, "finish the data check with --one-exit before verification")
    backup.require_unchanged(data, output, record)
    base._write_durable_new(path, fact)


def _review_signal(home):
    """Watch metadata only. A change triggers verification, never a trust verdict."""
    try:
        return base._stat_identity((home / "config.toml").lstat())
    except OSError:
        return None


def _verdict(plan, result):
    """Reopen only for a complete new-source readback or normal trust review."""
    status = result["status"]
    if status not in ("passed", "hook_trust_pending"):
        return status
    after = result["installed_after"]
    slot = (daily._daily_home() / "plugins/cache" / daily.MARKET
            / daily.PLUGIN_NAME / plan["target_version"])
    daily._checked_cache_ancestors(slot)
    require(after["registered"] and after["installed"] and after["version"] == plan["target_version"]
            and daily._same_path(after["market_root"], plan["artifact_dir"])
            and daily._same_path(after["cache_path"], slot)
            and result["artifact_parity"] == "passed" and result["fresh_client_loaded"] == "new",
            "verification does not match the target installation and source")
    fresh, stale, routable = daily._route_ccg_hooks(
        result["fresh_client_hooks"], daily._daily_home(), Path(after["cache_path"]))
    require(routable and not stale and len(fresh) == len(daily.EVENTS)
            and {row["eventName"] for row in fresh} == daily.EVENTS
            and all(row["source"] == "plugin" for row in fresh),
            "incomplete or mixed Hook inventory")
    if after["enabled"] is not True or any(row["enabled"] is not True for row in fresh):
        return "disabled"
    trust = {row["trustStatus"] for row in fresh}
    if not trust.issubset({"trusted", "modified", "untrusted"}):
        return "unknown_trust"
    require((status == "passed") == (trust == {"trusted"}), "inconsistent Hook verification")
    return status


class Supervisor:
    def __init__(self, args, argv, path):
        self.args, self.argv, self.path = args, argv, path
        self.output = args.output
        self.stage = "readiness"
        self.home = daily._daily_home()
        self.owned = False
        self.reopen_target = None
        self.reopen_state = "not_requested"
        self.backup = None
        self.started = False
        self.applied = False
        self.verification = None
        self.verify_receipt = None
        self.handoff = None

    def _bind(self):
        """Reconcile live identities before asking for downtime and again afterwards."""
        require(_plan(self.path) == self.plan, "plan changed, review a fresh batch")
        receipt = daily._resolve_prepare_receipt(self.output, strict=True)
        require(receipt, "missing prepare receipt")
        prepared, digest = daily._read_bound_result(receipt, stage="prepare", mode=daily.COLD_MODE)
        live = daily._preflight_checks(self.plan)
        before = daily._binding_view(prepared["subject"])
        current = daily._binding_view(live)
        changed = sorted(k for k in before.keys() | current.keys() if before.get(k) != current.get(k))
        journal_path = self.output / daily.JOURNAL_NAME
        journal = daily._read_journal(journal_path) if journal_path.exists() else []
        self.started = any(event["event"] == "intent" for event in journal)
        if not self.started and not self.applied:
            require(prepared["subject"]["installed_before"] == live["installed_before"],
                    "the previous installation changed outside this batch")
        if changed == ["desktop_executable"] and not journal and not self.applied:
            require(before["desktop_executable"]["sha256"] != current["desktop_executable"]["sha256"],
                    "Desktop publisher verification changed without a host update")
            with contextlib.redirect_stdout(io.StringIO()):
                daily.rebind(self.plan, self.output, receipt)
            _show("Signed Desktop update verified at its original path. Continuing.",
                  "已核验原路径上的桌面程序更新和发布者，继续执行。")
            receipt = daily._resolve_prepare_receipt(self.output, strict=True)
            prepared, digest = daily._read_bound_result(receipt, stage="prepare", mode=daily.COLD_MODE)
            live = prepared["subject"]
        else:
            require(not changed, "prepared inputs changed: " + ", ".join(changed)
                    + ". Check the original checkout, Python and working directory before quitting")
        self.receipt, self.prepared, self.prepared_sha = receipt, prepared, digest
        self.live = live
        self.tools = live["host_tools"]
        if not self.applied and prepared["status"] != "already_current":
            require(prepared["status"] == "prepared", "unexpected preparation status")
            self.old = _old_install(self.plan, prepared, recovering=self.started)
            self.backup = _prior_backup(self.output, journal, digest)
            self._mark()

    def _mark(self):
        marker = self.output / MARKER
        binding = {"schema": "cg-daily-one-exit/v1",
                   "original_prepare_sha256": base.sha(self.output / daily.PREPARE_NAME),
                   "plan_sha256": base.digest(self.plan), "old": self.old}
        # Bind the complete registration across restarts, even if a previous
        # run stopped between marketplace commands. Never store live PIDs.
        self.registration = host.registered_app(Path(self.plan["desktop_executable"]))
        if self.registration is not None:
            binding["store_registration_sha256"] = base.digest(
                [self.registration.package, self.registration.entries])
        if os.path.lexists(marker):
            saved = base._read_json(marker)
            require(saved.get("store_registration_sha256") == binding.get("store_registration_sha256"),
                    "Desktop registration changed since this batch began")
            require(saved == binding, "supervised batch inputs changed")
        else:
            require(not self.started, "cannot adopt an interrupted manual apply")
            base._write_durable_new(marker, binding)

    def _activity(self, *, waiting=False):
        # Only a changing identity gets a short retry. A failed query or
        # uncertain cleanup must never be interpreted as an idle runtime.
        def observe():
            return daily._runtime_activity(
                self.home, self.old["old_artifact"]["version"], self.tools,
                compatibility=self.old, allow_absent=self.started)

        def transient(state):
            return (state["status"] == "unknown" and state.get("reason") == "candidate_ambiguous"
                    and not state.get("query_cleanup") and state.get("candidates")
                    and all(row["category"] == "ambiguous_identity_changed"
                            for row in state["candidates"]))

        observed = observe() if waiting else host.recheck(observe, transient)
        require(observed.get("query_cleanup") != "unconfirmed",
                "cannot confirm cleanup of the old Hook activity query")
        require(observed["status"] in ("active", "clear") or (waiting and transient(observed)),
                "cannot establish old Hook activity, check native process visibility")
        return observed["status"]

    def _require_stopped(self):
        status = host.clients(self.plan, self.tools)
        require(status != "running", "Desktop or CLI returned during the switch, resume with --one-exit")
        require(status == "absent", "Desktop or CLI visibility still unknown. Keep the batch and retry --one-exit")

    def _wait(self):
        self._activity()
        desktop = host.desktop_state(self.plan["desktop_executable"], self.plan["sandbox_markers"], self.tools)
        status = host.clients(self.plan, self.tools)
        require(status in ("running", "absent") and desktop["status"] in ("running", "absent"),
                "Desktop or CLI visibility unknown, check the pinned executables before quitting")
        if desktop["status"] == "running" and not self.args.no_reopen:
            self.reopen_target = host.activation(self.live)
            kind, name = self.reopen_target
            require((name.registration if kind == "appx" else None) == self.registration,
                    "Desktop registration changed before shutdown")
        self.stage = "wait"
        if status == "running" or desktop["status"] == "running":
            _show("Ready. Quit Desktop and separate Codex CLI sessions normally once. "
                  "Keep this terminal open and do not reopen Codex yet.",
                  "准备完成。请正常退出桌面程序和独立的 Codex 命令行，保留本窗口，暂时不要重开。")
        deadline = daily._now() + self.args.wait_minutes * 60
        while daily._now() < deadline:
            if host.clients(self.plan, self.tools) == "absent" and self._activity(waiting=True) == "clear":
                return
            daily._sleep(min(POLL_SECONDS, max(0, deadline - daily._now())))
        raise daily.HostPending("still waiting for Desktop, CLI or old Hooks. Resume with --one-exit")

    def _before_change(self, journal):
        """Recheck immediately before each official write, including journal recovery."""
        if not self.checked:
            self.stage = "backup"
            if self.started:
                backup.require_unchanged(self.data, self.output, self.backup)
            else:
                backup.confirm(self.data, self.output, self.backup)
            require(self._activity() == "clear", "old Hooks resumed before the switch")
            receipt = (self.output / self.backup["archive"]).with_suffix(".json")
            record, digest = base._read_json_with_sha(receipt)
            require(record == self.backup, "backup receipt changed")
            journal.note(BACKUP_STAGE, {"receipt": receipt.name, "sha256": digest})
            self.checked = True
            self.stage = "apply"
            _show("Backup verified. Applying the official upgrade. Keep Codex closed.",
                  "备份已核验，正在通过官方市场升级，请保持关闭。")
        require(host.registered_app(Path(self.plan["desktop_executable"])) == self.registration,
                "Desktop registration changed before the switch, review the installed package")
        self._require_stopped()
        self.started = True

    def _swap(self):
        if self.started:
            backup.require_unchanged(self.data, self.output, self.backup)
        else:
            backup.check_space(self.data, self.output)
        self._wait()
        self.stage = "stopped_checks"
        self._bind()
        if self.reopen_target is not None:
            require(host.activation(self.live, previous=self.reopen_target) == self.reopen_target,
                    "Desktop activation changed")
        self._require_stopped()
        require(self._activity() == "clear", "old Hooks resumed before backup")
        self.stage = "backup"
        _show("Clients stopped. Checking private plugin data. Keep Codex closed.",
              "客户端已退出，正在核对插件数据备份，请保持关闭。")
        if self.backup is None:
            self.backup = backup.capture(self.data, self.output, self.prepared_sha)
        self.stage = "apply"
        self.checked = False
        daily.apply(self.plan, self.output, self.receipt, before_change=self._before_change)
        self.applied = True

    def _check_data(self):
        self.stage = "data_check"
        applied, digest = daily._read_bound_result(self.output / daily.APPLY_NAME,
                                                  stage="apply", mode=daily.COLD_MODE)
        if self.backup is not None or "one_exit_sha256" in applied or os.path.lexists(self.output / MARKER):
            check_installed_data(self.output, self.prepared_sha, applied, digest,
                                 data=self.data, expected=self.backup)

    def _verify(self):
        self.stage = "verify"
        self.verification = None
        self.verify_receipt = None
        require(_plan(self.path) == self.plan, "plan changed before verification")
        target = daily._next_verify_receipt(self.output)
        with contextlib.redirect_stdout(io.StringIO()):
            observed = daily.verify(self.plan, self.output, self.receipt, target)
        result, digest = daily._read_bound_result(target, stage="verify", mode=daily.COLD_MODE)
        require(result == observed and result["prepared_sha256"] == self.prepared_sha
                and result["subject_sha256"] == base.digest(daily._binding_view(self.live)),
                "verification receipt changed or belongs to another batch")
        self.verify_receipt = {"name": target.name, "sha256": digest}
        self.verification = _verdict(self.plan, result)
        return self.verification

    def _review(self, signal):
        minutes = 10 if self.args.review_minutes is None else self.args.review_minutes
        deadline = daily._now() + minutes * 60
        delay = 15
        # Metadata is only a wakeup hint. Bounded fallback covers clients
        # storing trust elsewhere. Each verdict uses a fresh official probe.
        attempts = 0
        while daily._now() < deadline:
            due = min(deadline, daily._now() + delay)
            while (remaining := due - daily._now()) > 0:
                daily._sleep(min(POLL_SECONDS, remaining))
                if attempts < 8 and _review_signal(self.home) != signal:
                    break
            signal = _review_signal(self.home)
            attempts += 1
            if self._verify() != "hook_trust_pending":
                return
            delay = min(120, delay * 2)

    def _finish(self):
        version = self.plan["target_version"]
        signal = _review_signal(self.home)
        verdict = self._verify()
        if verdict in ("passed", "hook_trust_pending"):
            if self.reopen_target is not None:
                self.stage = "reopen"
                try:
                    self.reopen_state = host.reopen(self.live, self.reopen_target)
                except (OSError, subprocess.SubprocessError):
                    self.reopen_state = "manual"
                    _show("Automatic open failed. Open the verified Desktop manually.",
                          "未能自动打开，请手动打开已核验的桌面程序。")
                if self.reopen_state == "requested":
                    _show("Desktop launch requested.", "已请求重新打开桌面程序。")
            if verdict == "hook_trust_pending":
                _show(f"{daily.ENTRY} {version} installed and files verified. Safe to open. "
                      "Review only its nine Hooks in Settings > Hooks or /hooks. No reinstall.",
                      f"已安装 {version}，文件一致，可以打开。请在设置 → Hooks 仅审核上述插件的九项，"
                      "无需重装或再次退出。")
                print(f"~/.codex/plugins/cache/{daily.MARKET}/{daily.PLUGIN_NAME}/{version}/hooks/hooks.json",
                      flush=True)
                if self.args.review_minutes != 0:
                    _show("Waiting for official review. Verification will resume automatically.",
                          "等待官方界面审核，完成后将自动复核。")
                self._review(signal)
        if self.verification == "passed":
            _show(f"Verified {version}. Nine trusted Hooks in a fresh client. Safe to open.",
                  f"{version} 已核验，新客户端的九项 Hook 均已信任。可以正常使用。")
            return 0
        if self.verification == "hook_trust_pending":
            _show("Review pending. Rerun the same command for verification only.",
                  "仍待审核。审核后再次执行原命令只会复核，无需退出。")
        else:
            _show(f"Verification pending ({self.verification}). Check the latest verify receipt. "
                  "No automatic reopen or reinstall.",
                  f"验证待处理（{self.verification}），请核对本次验证回执。不会自动重开或重装。")
        return 1

    def execute(self):
        self.plan = _plan(self.path)
        require(self.plan["mode"] == daily.COLD_MODE, "--one-exit needs a stopped-host v1 plan")
        self.data = backup.source(self.home, self.plan["data_dir"])
        require(self.output.resolve() == self.output and not any(
            self.output.is_relative_to(root) for root in
            (daily.ROOT, self.home, Path(self.plan["artifact_dir"]))),
            "use a canonical private output outside the checkout, daily HOME and release")
        base._no_link_ancestors(self.output)
        base._reject_credential_path(self.output)
        require(not any(os.path.lexists(parent / ".git")
                        for parent in (self.output, *self.output.parents)),
                "keep private backup output outside Git checkouts")
        if not self.output.exists():
            with contextlib.redirect_stdout(io.StringIO()):
                daily.prepare(self.plan, self.output)
        base._private_directory(self.output)
        base._writable_directory(self.output)
        self.applied = (self.output / daily.APPLY_NAME).is_file()
        self._bind()
        self.owned = True
        if not self.applied and self.prepared["status"] != "already_current":
            if self.args.open_terminal:
                self.stage = "terminal"
                words = terminal.arguments(self.args, self.path)
                daily.preflight_commands(self.plan, self.path, subject=self.live, arguments=words)
                self.handoff = terminal.stage(self.output, words)
                return 1
            daily.preflight_commands(self.plan, self.path, subject=self.live, arguments=self.argv)
            self._swap()
        if self.applied:
            self._check_data()
        return self._finish()

    def record(self, code, error):
        summary = {"schema": "cg-one-exit-result/v1", "stage": self.stage, "exit_code": code,
                   "error": error, "applied": self.applied, "verification": self.verification,
                   "desktop": self.reopen_state, "verify_receipt": self.verify_receipt}
        if self.owned:
            summary.update(prepared_sha256=self.prepared_sha, target=self.plan["target_version"])
            base._write_durable_new(daily._numbered_receipt(self.output, "one-exit-result.json"), summary)
        print(json.dumps(summary, sort_keys=True), flush=True)


def _diagnostic(exc, stage):
    if isinstance(exc, (daily.UpgradeError, daily.HostPending)):
        return str(exc)[:240]
    if isinstance(exc, OSError):
        return f"{type(exc).__name__} ({exc.errno}). Check the pinned paths, access and free space"
    if isinstance(exc, KeyboardInterrupt):
        return "interrupted. Retain the batch and resume with the same command"
    if stage == "backup":
        return "could not verify the private data. Inspect the source and retained backup"
    if stage in ("readiness", "stopped_checks"):
        return "check the retained release, old installation parity, CLI and Desktop identity"
    if stage == "verify":
        return "check the official installation, file parity and fresh Hook readback"
    return type(exc).__name__


def run(args, argv, plan_path):
    supervisor = Supervisor(args, argv, plan_path)
    original = Path.cwd()
    try:
        # The same live interpreter owns every stage. The only working
        # directory adopted is the known source root, never a path from a receipt.
        os.chdir(daily.ROOT)
        with host.exclusive(supervisor.home):
            error = None
            try:
                code = supervisor.execute()
            except (KeyboardInterrupt, daily.HostPending, daily.CapabilityPending,
                    OSError, RuntimeError, ValueError, KeyError, TypeError,
                    zipfile.BadZipFile, subprocess.SubprocessError) as exc:
                code = 1 if isinstance(exc, (KeyboardInterrupt, daily.HostPending,
                                             daily.CapabilityPending)) else 2
                error = type(exc).__name__
                detail = _diagnostic(exc, supervisor.stage)
                print(f"one-exit stopped at {supervisor.stage}: {detail}", file=sys.stderr, flush=True)
                if supervisor.stage == "data_check":
                    _show("Keep Codex closed. Check the original data and backup. No automatic restore.",
                          "数据核对未通过，请保持关闭并检查原数据和备份。工具不会自动回写。")
                elif supervisor.applied:
                    _show("Apply recorded. Keep this batch. Recheck only, do not reinstall.",
                          "已有安装回执，请保留本批次并仅复核，无需重装。")
                elif supervisor.started:
                    _show("Keep Codex closed. Recover the original journal with --one-exit.",
                          "切换可能已经开始。请保持关闭，使用原批次和原命令续跑。")
                else:
                    _show("No switch started by this run. Keep the batch for diagnosis.",
                          "本轮尚未启动切换，请保留批次以便排查。")
            if supervisor.handoff is None:
                supervisor.record(code, error)
                return code
        # Release the parent lock before starting the child. The parent
        # cannot promise readiness or a completed upgrade on its behalf.
        try:
            terminal.launch(supervisor.handoff, supervisor.tools)
        except (OSError, subprocess.SubprocessError) as exc:
            raise daily.UpgradeError("cannot open a terminal. Do not quit. Run --one-exit "
                                     "in an independent terminal without --open-terminal") from exc
        _show("Terminal requested. Do not quit until the new window says Ready.",
              "已请求打开独立终端。请等新窗口显示准备完成再退出。")
        return 1
    finally:
        os.chdir(original)
