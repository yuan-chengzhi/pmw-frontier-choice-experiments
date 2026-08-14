#!/usr/bin/env python3
"""Independently rerun every active target verifier/red-team test locally.

The command performs no model or network call.  Receipts attest only that the
pinned executable apparatus passed its pinned tests; they do not establish a
mathematical result or current novelty.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MODULES = {
    "degree-diameter-3-9-record": (
        "tests.test_dd39_verifier", "tests.test_dd39_red_team",
        "targets/degree-diameter-3-9-record/evidence/red-team/corpus-codex-2026-08-14.json",
        "targets/degree-diameter-3-9-record/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
    ),
    "erdos-64": (
        "tests.test_erdos64_verifier", "tests.test_erdos64_red_team",
        "targets/erdos-64/evidence/red-team/corpus-codex-2026-08-14.json",
        "targets/erdos-64/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
    ),
    "frontier-stretched-lr": (
        "tests.test_stretched_lr_verifier", "tests.test_stretched_lr_red_team",
        "targets/frontier-stretched-lr/evidence/red-team/corpus-codex-2026-08-14.json",
        "targets/frontier-stretched-lr/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
    ),
}


def canonical(value: object, *, pretty: bool = False) -> bytes:
    return (
        json.dumps(
            value, ensure_ascii=False, allow_nan=False,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"), sort_keys=True,
        ) + "\n"
    ).encode("utf-8")


def git(root: Path, *args: str) -> bytes:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(root), *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
    )
    if completed.returncode != 0:
        raise RuntimeError("Git source audit failed")
    return completed.stdout


def strict_json(path: Path) -> dict[str, object]:
    value = json.loads(path.read_bytes())
    if type(value) is not dict:
        raise RuntimeError(f"{path} is not a JSON object")
    return value


def write_exclusive_or_identical(path: Path, raw: bytes) -> None:
    # Verifier readiness is public, committed apparatus evidence.  It contains
    # no credential or launch authority and must retain clean-clone semantics.
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    os.chmod(path.parent, 0o755)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.read_bytes() != raw:
            raise RuntimeError(f"refusing to replace differing receipt {path.name}")
        os.chmod(path, 0o644)
        return
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o644
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(
            path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def run(*, write: bool) -> list[dict[str, object]]:
    campaign = strict_json(ROOT / "campaign.json")
    projection = strict_json(ROOT / campaign["portfolio"]["projection_path"])
    source_record = campaign["source_pins"]["agent_math_frontier"]
    source = Path(source_record["path"]).resolve(strict=True)
    commit = source_record["git_commit"]
    if git(source, "rev-parse", "HEAD").decode().strip() != commit:
        raise RuntimeError("frontier source HEAD differs from campaign pin")
    if git(source, "status", "--porcelain=v1", "--untracked-files=all"):
        raise RuntimeError("frontier source is dirty")
    targets = projection.get("targets")
    if type(targets) is not list or {row.get("target_id") for row in targets} != set(MODULES):
        raise RuntimeError("active target set differs from verifier preflight map")

    receipts: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="pmw-verifier-preflight-") as raw_tmp:
        # macOS exposes /var as a symlink to /private/var.  sandbox-exec
        # matches the canonical path, so bind the profile and TMPDIR to that
        # same spelling rather than to tempfile's symlinked spelling.
        temporary = Path(raw_tmp).resolve(strict=True)
        profile = temporary / "deny-network.sb"
        escaped_source = str(source).replace("\\", "\\\\").replace('"', '\\"')
        escaped_campaign = str(ROOT.resolve(strict=True)).replace("\\", "\\\\").replace('"', '\\"')
        profile.write_text(
            '(version 1)\n(allow default)\n(deny network*)\n'
            f'(deny file-write* (subpath "{escaped_source}"))\n'
            f'(deny file-write* (subpath "{escaped_campaign}"))\n',
            encoding="utf-8",
        )
        for target in targets:
            target_id = target["target_id"]
            verifier_module, red_module, corpus_rel, source_receipt_rel = MODULES[target_id]
            command = [
                "/usr/bin/sandbox-exec", "-f", str(profile), sys.executable,
                "-m", "unittest", verifier_module, red_module,
            ]
            environment = {
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                "HOME": str(temporary), "TMPDIR": str(temporary),
                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
            }
            completed = subprocess.run(
                command, cwd=source, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1_800,
                check=False,
            )
            if completed.returncode != 0:
                detail = (completed.stdout + completed.stderr)[-4_000:].decode(
                    "utf-8", errors="replace"
                )
                raise RuntimeError(f"{target_id} preflight failed: {detail}")
            corpus = (source / corpus_rel).read_bytes()
            source_receipt = strict_json(source / source_receipt_rel)
            manifest_sha = target["verification_contract"]["manifest_sha256"]
            if source_receipt.get("verifier_manifest_sha256") != manifest_sha:
                raise RuntimeError(f"{target_id} red-team binding drift")
            output_digest = hashlib.sha256(
                completed.stdout + b"\0" + completed.stderr
            ).hexdigest()
            receipt = {
                "schema": "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_1",
                "status": "PASS",
                "target_id": target_id,
                "target_card_sha256": target["target_card_sha256"],
                "source_commit": commit,
                "evaluator": {
                    "kind": "EXACT_EXECUTABLE",
                    "artifact_sha256": manifest_sha,
                    "command": " ".join(command[4:]),
                    "deterministic": True,
                },
                "red_team": {
                    "status": "PASS",
                    "independent_reviewer": source_receipt["reviewer_id"],
                    "test_vector_sha256": hashlib.sha256(corpus).hexdigest(),
                    "known_limitations": list(target["baseline"]["verification_caveats"]),
                },
                "issued_by": f"campaign-host-local-preflight-v1; output-sha256={output_digest}",
                "issued_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            receipts.append(receipt)

    if git(source, "rev-parse", "HEAD").decode().strip() != commit or git(
        source, "status", "--porcelain=v1", "--untracked-files=all"
    ):
        raise RuntimeError("frontier source changed during preflight")
    if write:
        root = ROOT / campaign["authority"]["verifier_receipt_directory"]
        for receipt in receipts:
            write_exclusive_or_identical(
                root / f"{receipt['target_id']}.json", canonical(receipt, pretty=True)
            )
    return receipts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument(
        "--check-existing",
        action="store_true",
        help=(
            "rerun every pinned test and compare its deterministic receipt "
            "fields with the committed apparatus attestations"
        ),
    )
    args = parser.parse_args()
    if args.write and args.check_existing:
        parser.error("--write and --check-existing are mutually exclusive")
    try:
        receipts = run(write=args.write)
        if args.check_existing:
            campaign = strict_json(ROOT / "campaign.json")
            receipt_root = ROOT / campaign["authority"]["verifier_receipt_directory"]
            expected_names = sorted(f"{row['target_id']}.json" for row in receipts)
            observed_names = sorted(
                path.name for path in receipt_root.glob("*.json")
            ) if receipt_root.is_dir() else []
            if observed_names != expected_names:
                raise RuntimeError("committed verifier attestation set differs")
            for fresh in receipts:
                existing = strict_json(receipt_root / f"{fresh['target_id']}.json")
                # issued_at and the raw unittest transcript hash describe the
                # historical issuance run.  All mathematical/source bindings
                # must equal this new successful rerun exactly.
                stable_fields = set(fresh) - {"issued_at", "issued_by"}
                if set(existing) != set(fresh) or any(
                    existing.get(field) != fresh.get(field)
                    for field in stable_fields
                ):
                    raise RuntimeError(
                        f"committed verifier attestation drift: {fresh['target_id']}"
                    )
                if (
                    type(existing.get("issued_at")) is not str
                    or type(existing.get("issued_by")) is not str
                    or not str(existing["issued_by"]).startswith(
                        "campaign-host-local-preflight-v1; output-sha256="
                    )
                    or re.fullmatch(
                        r"[0-9a-f]{64}", str(existing["issued_by"]).rsplit("=", 1)[-1]
                    ) is None
                ):
                    raise RuntimeError(
                        f"committed verifier attestation issuance invalid: {fresh['target_id']}"
                    )
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": "PASS", "receipts": receipts}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
