#!/usr/bin/env python3
"""Python supervisor for the Antigravity ``verified-report`` skill (Epic 3.3, exo-0488).

Registers a live-PID + per-run nonce in ``.exophial/harness/active-workflows.json``,
projects grounded ledger/git/bus state (zero raw assistant prose), drives a hidden
``ClaimReportSchema`` drafter with counterexample retries anchored to
``Exophial.Harness.decideRetry``, runs deterministic/Lean claim checkers, and writes
an HMAC-SHA256-signed ``VerificationReceipt`` for ``PostInvocation``/``Stop``.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path


def _bootstrap_repo_src(anchor: Path, search_path: list[str]) -> None:
    """Place enclosing ``src`` first only when generated modules exist; else append."""
    assert isinstance(anchor, Path) and isinstance(search_path, list)
    for parent in (anchor, *anchor.parents):
        cand = parent / "src"
        if (cand / "exophial" / "__init__.py").is_file():
            cand_str = str(cand)
            if (cand / "exophial" / "bus_event_types.py").is_file():
                if cand_str not in search_path:
                    search_path.insert(0, cand_str)
            elif cand_str not in search_path:
                search_path.append(cand_str)
            break


_bootstrap_repo_src(Path(__file__).resolve(), sys.path)

from exophial import verified_report  # noqa: E402


def _build_drafter_stdin(
    projection: verified_report.ReportProjection,
    counterexamples: tuple[str, ...],
    nonce: str,
) -> str:
    """Pure: build schema-constrained JSON input for hidden drafter subprocesses."""
    assert isinstance(projection, verified_report.ReportProjection)
    assert isinstance(nonce, str) and nonce
    payload: dict[str, object] = {
        "schema": dict(verified_report.CLAIM_REPORT_JSON_SCHEMA),
        "projection": {
            "repo_root": projection.repo_root,
            "conversation_id": projection.conversation_id,
            "head_sha": projection.head_sha,
            "act_seq": projection.act_seq,
            "last_act": projection.last_act,
            "last_flow": projection.last_flow,
            "tool_digests": list(projection.tool_digests),
            "ruling_summaries": list(projection.ruling_summaries),
            "recent_pebble_ids": list(projection.recent_pebble_ids),
            "ingest_session_ids": list(projection.ingest_session_ids),
        },
        "counterexamples": list(counterexamples),
        "workflow_nonce": nonce,
    }
    return json.dumps(payload, sort_keys=True)


def _decode_drafter_stdout(stdout: str, command: str) -> Mapping[str, object]:
    """Pure: parse hidden drafter stdout JSON into a mapping."""
    assert isinstance(stdout, str) and command
    try:
        decoded: object = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise verified_report.ClaimReportValidationError(
            f"drafter {command!r} emitted invalid JSON: {exc}"
        ) from exc
    if not isinstance(decoded, Mapping):
        raise verified_report.ClaimReportValidationError(
            f"drafter {command!r} must emit a JSON object, got {type(decoded).__name__}"
        )
    return decoded


# lint-ignore: MixedIOAndLogic: ASP206 — thin subprocess drafter boundary wrapper.
def _invoke_subprocess_drafter(
    command: str,
    repo_root: Path,
    projection: verified_report.ReportProjection,
    counterexamples: tuple[str, ...],
    nonce: str,
) -> Mapping[str, object]:
    """IO: execute hidden drafter subprocess with ``EXOPHIAL_WORKFLOW_NONCE`` isolated."""
    assert command.strip() and nonce.strip(), "command and nonce must be non-empty"
    argv = shlex.split(command)
    assert argv, "drafter command must parse to non-empty argv"
    env = dict(os.environ)
    env["EXOPHIAL_WORKFLOW_NONCE"] = nonce
    proc = subprocess.run(  # noqa: S603
        argv,
        cwd=str(repo_root),
        env=env,
        input=_build_drafter_stdin(projection, counterexamples, nonce),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise verified_report.ClaimReportValidationError(
            f"drafter {command!r} exited {proc.returncode} "
            f"(stdout={proc.stdout.strip()!r}, stderr={proc.stderr.strip()!r})"
        )
    return _decode_drafter_stdout(proc.stdout, command)


# lint-ignore: MixedIOAndLogic: ASP206 — thin file/stdin JSON reader.
def _load_static_report(report_json: str) -> Mapping[str, object]:
    """IO: load a static ``ClaimReportSchema`` JSON file or stdin (`-`)."""
    assert isinstance(report_json, str) and report_json.strip(), "report_json path required"
    raw_text = (
        sys.stdin.read() if report_json == "-" else Path(report_json).read_text(encoding="utf-8")
    )
    assert isinstance(raw_text, str), "raw_text must be str"
    return _decode_drafter_stdout(raw_text, report_json)


def run_workflow(
    repo_root: Path,
    *,
    conversation_id: str,
    turn_id: str,
    drafter_cmd: str = "",
    report_json: str = "",
    drafter_conversation_id: str = "",
    allow_build: bool = False,
) -> tuple[int, dict[str, object]]:
    """IO: run ``verified-report`` supervisor and return ``(exit_code, json_payload)``."""
    assert isinstance(repo_root, Path), "repo_root must be a Path"
    assert conversation_id.strip() and turn_id.strip(), "conversation_id and turn_id required"
    if not drafter_cmd.strip() and not report_json.strip():
        raise verified_report.ClaimReportValidationError(
            "one of --drafter-cmd or --report-json is required"
        )

    def _drafter(
        projection: verified_report.ReportProjection,
        counterexamples: tuple[str, ...],
        nonce: str,
    ) -> Mapping[str, object]:
        if drafter_cmd.strip():
            return _invoke_subprocess_drafter(
                drafter_cmd, repo_root, projection, counterexamples, nonce
            )
        return _load_static_report(report_json)

    outcome = verified_report.run_verified_report_supervisor(
        repo_root,
        conversation_id,
        turn_id,
        _drafter,
        drafter_conversation_id=drafter_conversation_id,
        allow_build=allow_build,
    )
    if isinstance(outcome, verified_report.SupervisorVerified):
        return 0, {
            "ok": True,
            "attempts": outcome.attempts,
            "receipt": verified_report.verification_receipt_to_dict(outcome.receipt),
        }
    return 1, {
        "ok": False,
        "attempts": outcome.attempts,
        "counterexamples": list(outcome.counterexamples),
        "error": outcome.error,
    }


# lint-ignore: LowAssertionDensity: ASP202 — argparse grammar builder.
def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Target repository root")
    parser.add_argument("--conversation-id", required=True, help="Active conversation ID")
    parser.add_argument("--turn-id", required=True, help="Active turn ID")
    parser.add_argument("--drafter-cmd", default="", help="Hidden schema-constrained drafter cmd")
    parser.add_argument("--report-json", default="", help="Path to ClaimReportSchema JSON (or -)")
    parser.add_argument(
        "--drafter-conversation-id",
        default="",
        help="Optional hidden drafter conversationId isolated in active-workflows.json",
    )
    parser.add_argument(
        "--emit-projection",
        action="store_true",
        help="Emit grounded ReportProjection + ClaimReportSchema JSON and exit",
    )
    return parser.parse_args(argv)


# lint-ignore: MixedIOAndLogic: CLI shell wrapping run_workflow / build_report_projection.
def main(argv: list[str] | None = None) -> int:
    """IO shell: invoke ``verified-report`` workflow supervisor and emit stdout JSON."""
    args = _parse_args(argv)
    repo_root = Path(args.repo).resolve()
    assert repo_root.is_dir(), f"repo does not exist: {repo_root}"
    assert isinstance(args.conversation_id, str) and args.conversation_id.strip()
    if args.emit_projection:
        proj = verified_report.build_report_projection(repo_root, args.conversation_id)
        out = json.loads(_build_drafter_stdin(proj, (), "projection-only"))
        out["workflow_nonce"] = ""
        print(json.dumps(out, indent=2))
        return 0
    try:
        rc, payload = run_workflow(
            repo_root,
            conversation_id=args.conversation_id,
            turn_id=args.turn_id,
            drafter_cmd=args.drafter_cmd,
            report_json=args.report_json,
            drafter_conversation_id=args.drafter_conversation_id,
        )
    except verified_report.VerifiedReportError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(payload))
    return rc


if __name__ == "__main__":
    sys.exit(main())
