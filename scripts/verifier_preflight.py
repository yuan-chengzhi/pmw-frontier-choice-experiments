#!/usr/bin/env python3
"""Rerun the frozen fourteen-target verifier apparatus without model or network use.

Every eligible target receives an apparatus receipt for manifest integrity and
an actual offline invocation.  This is deliberately weaker than independent
red-team assurance: only the three ``audited_active`` targets may carry a
red-team PASS.  The other eleven receipts retain ``NOT_PERFORMED`` rather than
manufacturing review evidence.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, NoReturn


ROOT = Path(__file__).resolve().parents[1]
AUDITED_RED_TEAM = {
    "degree-diameter-3-9-record": (
        "targets/degree-diameter-3-9-record/evidence/red-team/corpus-codex-2026-08-14.json",
        "targets/degree-diameter-3-9-record/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
    ),
    "erdos-64": (
        "targets/erdos-64/evidence/red-team/corpus-codex-2026-08-14.json",
        "targets/erdos-64/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
    ),
    "frontier-stretched-lr": (
        "targets/frontier-stretched-lr/evidence/red-team/corpus-codex-2026-08-14.json",
        "targets/frontier-stretched-lr/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
    ),
}
EXPECTED_ROLE_COUNTS = {"audited_active": 3, "experimental_active": 11}
APPARATUS_SCOPE = "MANIFEST_INTEGRITY_AND_OFFLINE_EXECUTION"
AUDITED_PASS_CEILING = (
    "EXACT_FROZEN_PREDICATE_ACCEPTANCE_ELIGIBLE_FOR_STRICT_RESEARCH_REVIEW_"
    "NOT_AUTOMATIC_NOVELTY"
)
EXPERIMENTAL_PASS_CEILING = (
    "EXACT_FROZEN_PREDICATE_ACCEPTED_NOT_STRICT_RESEARCH_CONCLUSION"
)
APPARATUS_TEST_MODULES = (
    "tests.test_aim60_red_team",
    "tests.test_aim60_verifier",
    "tests.test_contracts",
    "tests.test_dd39_red_team",
    "tests.test_dd39_verifier",
    "tests.test_erdos64_red_team",
    "tests.test_erdos64_verifier",
    "tests.test_experimental_portfolio",
    "tests.test_experimental_verifiers",
    "tests.test_prepare_activation",
    "tests.test_stretched_lr_red_team",
    "tests.test_stretched_lr_verifier",
)
APPARATUS_SUITE_LABEL = "python -m unittest " + " ".join(APPARATUS_TEST_MODULES)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_JSON_BYTES = 16 * 1024 * 1024


class PreflightError(RuntimeError):
    pass


def _fail(message: str) -> NoReturn:
    raise PreflightError(message)


def canonical(value: object, *, pretty: bool = False) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def git(root: Path, *args: str) -> bytes:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(root), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=30,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
    )
    if completed.returncode != 0:
        raise PreflightError("Git source audit failed")
    return completed.stdout


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_number(value: str) -> NoReturn:
    _fail(f"non-integer or non-finite JSON number {value!r}")


def strict_json_bytes(raw: bytes, *, label: str) -> dict[str, Any]:
    if not raw or len(raw) > MAX_JSON_BYTES:
        _fail(f"{label}: invalid JSON byte length")
    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_duplicate_pairs,
            parse_constant=_reject_number,
            parse_float=_reject_number,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PreflightError(f"{label}: invalid JSON") from exc
    if type(value) is not dict:
        _fail(f"{label}: top-level JSON value must be an object")
    canonical(value)
    return value


def strict_json(path: Path) -> dict[str, Any]:
    try:
        metadata = path.lstat()
        raw = path.read_bytes()
    except OSError as exc:
        raise PreflightError(f"{path}: unavailable") from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_size != len(raw)
    ):
        _fail(f"{path}: must be a stable regular non-symlink file")
    return strict_json_bytes(raw, label=str(path))


def _safe_relative(root: Path, value: object, *, label: str) -> Path:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        _fail(f"{label}: invalid relative path")
    pure = PurePosixPath(value)
    if (
        pure.is_absolute()
        or not pure.parts
        or any(part in {"", ".", ".."} for part in pure.parts)
        or pure.as_posix() != value
    ):
        _fail(f"{label}: invalid relative path")
    try:
        path = (root / value).resolve(strict=True)
        path.relative_to(root)
        metadata = (root / value).lstat()
    except (OSError, RuntimeError, ValueError) as exc:
        raise PreflightError(f"{label}: unavailable or escapes source") from exc
    if stat.S_ISLNK(metadata.st_mode):
        _fail(f"{label}: symlink is forbidden")
    return path


def _read_bound_source(root: Path, binding: object, *, label: str) -> tuple[Path, bytes]:
    if type(binding) is not dict or set(binding) != {"path", "bytes", "sha256"}:
        _fail(f"{label}: malformed file binding")
    path = _safe_relative(root, binding["path"], label=label)
    try:
        metadata = path.lstat()
        raw = path.read_bytes()
    except OSError as exc:
        raise PreflightError(f"{label}: unavailable") from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_size != len(raw)
        or type(binding["bytes"]) is not int
        or binding["bytes"] != len(raw)
        or type(binding["sha256"]) is not str
        or binding["sha256"] != sha256(raw)
    ):
        _fail(f"{label}: file binding mismatch")
    return path, raw


def write_exclusive_or_identical(path: Path, raw: bytes) -> None:
    # These committed files are apparatus evidence, never launch authority.
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    os.chmod(path.parent, 0o755)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.read_bytes() != raw:
            raise PreflightError(f"refusing to replace differing receipt {path.name}")
        os.chmod(path, 0o644)
        return
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o644,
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


def _validate_projection(projection: dict[str, Any]) -> list[dict[str, Any]]:
    if (
        projection.get("schema") != "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_4"
        or projection.get("selection_stage") != "experimental_eligible"
        or projection.get("projection_policy")
        != "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V4_OFFICIAL_CONTEXT"
    ):
        _fail("campaign projection is not the frozen experimental v2 projection")
    targets = projection.get("targets")
    if (
        type(targets) is not list
        or len(targets) != 14
        or projection.get("eligible_target_count") != 14
        or any(type(target) is not dict for target in targets)
    ):
        _fail("experimental projection must contain exactly fourteen targets")
    ids = [target.get("target_id") for target in targets]
    if ids != sorted(ids) or len(ids) != len(set(ids)):
        _fail("experimental target ids must be unique and sorted")
    roles = {role: 0 for role in EXPECTED_ROLE_COUNTS}
    for target in targets:
        role = target.get("portfolio_role")
        if role not in roles:
            _fail(f"{target.get('target_id')}: invalid portfolio role")
        roles[str(role)] += 1
        assurance_fields = {
            "portfolio_role",
            "strict_stage",
            "formalization_level",
            "hard_gates",
            "claim_scope",
            "verification_mode",
        }
        if not assurance_fields <= set(target):
            _fail(f"{target.get('target_id')}: assurance fields are incomplete")
    if roles != EXPECTED_ROLE_COUNTS:
        _fail(f"experimental role counts differ: {roles}")
    if set(AUDITED_RED_TEAM) != {
        str(target["target_id"])
        for target in targets
        if target["portfolio_role"] == "audited_active"
    }:
        _fail("audited target identity set differs from the frozen three")
    return [dict(target) for target in targets]


def _load_manifest(
    source: Path, target: dict[str, Any]
) -> tuple[dict[str, Any], Path, list[str]]:
    verification = target.get("verification_contract")
    if type(verification) is not dict:
        _fail(f"{target['target_id']}: missing verification contract")
    manifest_path = _safe_relative(
        source,
        verification.get("manifest_path"),
        label=f"{target['target_id']}: verifier manifest",
    )
    raw = manifest_path.read_bytes()
    if sha256(raw) != verification.get("manifest_sha256"):
        _fail(f"{target['target_id']}: manifest digest mismatch")
    manifest = strict_json_bytes(raw, label=str(manifest_path))
    expected = {
        "schema",
        "verifier_id",
        "binds_verification_mode",
        "version",
        "command",
        "working_directory",
        "timeout_seconds",
        "maximum_output_bytes",
        "network",
        "source_artifacts",
    }
    command = manifest.get("command")
    if (
        set(manifest) != expected
        or verification.get("kind") != "EXACT_EXECUTABLE"
        or manifest.get("schema") != "AMF_VERIFIER_MANIFEST_1"
        or manifest.get("verifier_id") != verification.get("verifier_id")
        or manifest.get("binds_verification_mode") != target.get("verification_mode")
        or manifest.get("network") is not False
        or type(command) is not list
        or not 1 <= len(command) <= 64
        or any(type(item) is not str or not item or "\x00" in item for item in command)
        or sum(item.count("{candidate_path}") for item in command) != 1
        or type(manifest.get("timeout_seconds")) is not int
        or not 1 <= manifest["timeout_seconds"] <= 86_400
        or type(manifest.get("maximum_output_bytes")) is not int
        or not 1 <= manifest["maximum_output_bytes"] <= 4_194_304
        or verification.get("source_artifacts") != manifest.get("source_artifacts")
    ):
        _fail(f"{target['target_id']}: invalid verifier manifest")
    bound_paths: set[Path] = set()
    artifacts = manifest.get("source_artifacts")
    if type(artifacts) is not list or not artifacts or len(artifacts) > 256:
        _fail(f"{target['target_id']}: invalid verifier source artifacts")
    for index, binding in enumerate(artifacts):
        path, _raw = _read_bound_source(
            source,
            binding,
            label=f"{target['target_id']}: verifier source artifact[{index}]",
        )
        if path in bound_paths:
            _fail(f"{target['target_id']}: duplicate verifier source artifact")
        bound_paths.add(path)
    working_value = manifest["working_directory"]
    if working_value == ".":
        working = source
    else:
        working = _safe_relative(
            source,
            working_value,
            label=f"{target['target_id']}: verifier working directory",
        )
    if not working.is_dir():
        _fail(f"{target['target_id']}: verifier working directory is not a directory")
    executable = _safe_relative(
        working,
        command[0],
        label=f"{target['target_id']}: verifier executable",
    )
    if executable not in bound_paths or not os.access(executable, os.X_OK):
        _fail(f"{target['target_id']}: verifier executable is not source-bound")
    return manifest, working, list(command)


def _run_manifest_smoke(
    *,
    source: Path,
    target: dict[str, Any],
    profile: Path,
    candidate: Path,
    environment: dict[str, str],
) -> bytes:
    manifest, working, command = _load_manifest(source, target)
    expanded = [
        item.replace("{candidate_path}", str(candidate)) for item in command
    ]
    executable = _safe_relative(
        working, expanded[0], label=f"{target['target_id']}: verifier executable"
    )
    process_command = (
        [sys.executable, "-I", str(executable), *expanded[1:]]
        if executable.suffix == ".py"
        else [str(executable), *expanded[1:]]
    )
    completed = subprocess.run(
        ["/usr/bin/sandbox-exec", "-f", str(profile), *process_command],
        cwd=working,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=int(manifest["timeout_seconds"]),
        check=False,
    )
    if (
        completed.returncode != 1
        or completed.stderr
        or len(completed.stdout) > int(manifest["maximum_output_bytes"])
    ):
        _fail(f"{target['target_id']}: offline manifest invocation did not reject cleanly")
    result = strict_json_bytes(
        completed.stdout, label=f"{target['target_id']}: verifier smoke output"
    )
    if (
        result.get("schema") != "AMF_VERIFIER_RESULT_1"
        or result.get("verifier_id") != target["verification_contract"]["verifier_id"]
        or result.get("accepted") is not False
    ):
        _fail(f"{target['target_id']}: invalid verifier smoke protocol")
    return completed.stdout


def _red_team_assurance(
    *, source: Path, target: dict[str, Any]
) -> dict[str, object]:
    target_id = str(target["target_id"])
    role = target["portfolio_role"]
    if role != "audited_active":
        return {
            "status": "NOT_PERFORMED",
            "independent_reviewer": None,
            "test_vector_sha256": None,
            "source_receipt_path": None,
            "source_receipt_sha256": None,
        }
    corpus_relative, receipt_relative = AUDITED_RED_TEAM[target_id]
    corpus_path = _safe_relative(source, corpus_relative, label=f"{target_id}: corpus")
    receipt_path = _safe_relative(
        source, receipt_relative, label=f"{target_id}: red-team receipt"
    )
    corpus_raw = corpus_path.read_bytes()
    receipt_raw = receipt_path.read_bytes()
    source_receipt = strict_json_bytes(receipt_raw, label=str(receipt_path))
    verification = target["verification_contract"]
    if (
        source_receipt.get("schema") != "AMF_RED_TEAM_RECEIPT_1"
        or source_receipt.get("problem_id") != target_id
        or source_receipt.get("target_card_sha256") != target["target_card_sha256"]
        or source_receipt.get("verifier_id") != verification["verifier_id"]
        or source_receipt.get("verifier_manifest_sha256")
        != verification["manifest_sha256"]
        or source_receipt.get("passed") is not True
        or type(source_receipt.get("reviewer_id")) is not str
        or not source_receipt["reviewer_id"]
    ):
        _fail(f"{target_id}: invalid independent red-team source receipt")
    return {
        "status": "PASS",
        "independent_reviewer": source_receipt["reviewer_id"],
        "test_vector_sha256": sha256(corpus_raw),
        "source_receipt_path": receipt_relative,
        "source_receipt_sha256": sha256(receipt_raw),
    }


def run(*, write: bool) -> list[dict[str, object]]:
    campaign = strict_json(ROOT / "campaign.json")
    projection_path = ROOT / str(campaign["portfolio"]["projection_path"])
    projection = strict_json(projection_path)
    targets = _validate_projection(projection)
    source_record = campaign["source_pins"]["agent_math_frontier"]
    source = Path(source_record["path"]).resolve(strict=True)
    commit = str(source_record["git_commit"])
    projection_source = projection.get("source")
    if commit != "cd7ec71fd76541f3ee2a5134753aedd1b6ddbf8d":
        _fail("frontier source is not pinned to the fourteen-target commit")
    if (
        type(projection_source) is not dict
        or projection_source.get("repository") != "agent-math-frontier"
        or projection_source.get("git_commit") != commit
        or projection_source.get("path") != "data/experimental-portfolio.json"
        or projection_source.get("sha256")
        != source_record.get("experimental_portfolio_sha256")
    ):
        _fail("experimental projection/source pin binding differs")
    if git(source, "rev-parse", "HEAD").decode().strip() != commit:
        _fail("frontier source HEAD differs from campaign pin")
    if git(source, "status", "--porcelain=v1", "--untracked-files=all"):
        _fail("frontier source is dirty")

    receipts: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="pmw-verifier-preflight-") as raw_tmp:
        temporary = Path(raw_tmp).resolve(strict=True)
        profile = temporary / "deny-network.sb"
        candidate = temporary / "invalid-candidate.json"
        candidate.write_bytes(b"{}\n")
        escaped_source = str(source).replace("\\", "\\\\").replace('"', '\\"')
        escaped_campaign = str(ROOT.resolve(strict=True)).replace("\\", "\\\\").replace('"', '\\"')
        profile.write_text(
            "(version 1)\n(allow default)\n(deny network*)\n"
            f'(deny file-write* (subpath "{escaped_source}"))\n'
            f'(deny file-write* (subpath "{escaped_campaign}"))\n',
            encoding="utf-8",
        )
        environment = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": str(temporary),
            "TMPDIR": str(temporary),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
        }
        suite_command = [
            "/usr/bin/sandbox-exec",
            "-f",
            str(profile),
            sys.executable,
            "-m",
            "unittest",
            *APPARATUS_TEST_MODULES,
        ]
        suite = subprocess.run(
            suite_command,
            cwd=source,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=1_800,
            check=False,
        )
        if suite.returncode != 0:
            detail = (suite.stdout + suite.stderr)[-4_000:].decode(
                "utf-8", errors="replace"
            )
            _fail(f"frontier frozen verifier suite failed: {detail}")
        suite_digest = sha256(suite.stdout + b"\0" + suite.stderr)

        for target in targets:
            smoke = _run_manifest_smoke(
                source=source,
                target=target,
                profile=profile,
                candidate=candidate,
                environment=environment,
            )
            role = str(target["portfolio_role"])
            receipt = {
                "schema": "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_2",
                "status": "PASS",
                "target_id": target["target_id"],
                "target_card_sha256": target["target_card_sha256"],
                "source_commit": commit,
                "portfolio_assurance": {
                    "portfolio_role": role,
                    "strict_stage": target["strict_stage"],
                    "formalization_level": target["formalization_level"],
                    "hard_gates": target["hard_gates"],
                    "claim_scope": target["claim_scope"],
                    "verification_mode": target["verification_mode"],
                },
                "evaluator": {
                    "kind": "EXACT_EXECUTABLE",
                    "artifact_sha256": target["verification_contract"][
                        "manifest_sha256"
                    ],
                    "suite_command": APPARATUS_SUITE_LABEL,
                    "smoke_contract": "CANONICAL_EMPTY_OBJECT_MUST_RETURN_AUTHORITATIVE_REJECTION",
                    "deterministic": True,
                    "assurance_scope": APPARATUS_SCOPE,
                },
                "independent_red_team": _red_team_assurance(
                    source=source, target=target
                ),
                "passing_candidate_claim_ceiling": (
                    AUDITED_PASS_CEILING
                    if role == "audited_active"
                    else EXPERIMENTAL_PASS_CEILING
                ),
                "issued_by": (
                    "campaign-host-local-preflight-v2; suite-output-sha256="
                    f"{suite_digest}; smoke-output-sha256={sha256(smoke)}"
                ),
                "issued_at": datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
            }
            receipts.append(receipt)

    if git(source, "rev-parse", "HEAD").decode().strip() != commit or git(
        source, "status", "--porcelain=v1", "--untracked-files=all"
    ):
        _fail("frontier source changed during preflight")
    if write:
        root = ROOT / campaign["authority"]["verifier_receipt_directory"]
        expected_names = {f"{receipt['target_id']}.json" for receipt in receipts}
        existing_names = (
            {path.name for path in root.glob("*.json")} if root.is_dir() else set()
        )
        unexpected = existing_names - expected_names
        if unexpected:
            _fail("verifier receipt directory contains unexpected files")
        for receipt in receipts:
            write_exclusive_or_identical(
                root / f"{receipt['target_id']}.json",
                canonical(receipt, pretty=True),
            )
    return receipts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument(
        "--check-existing",
        action="store_true",
        help=(
            "rerun all pinned tests and manifests, then compare stable fields "
            "with the committed apparatus attestations"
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
            observed_names = (
                sorted(path.name for path in receipt_root.glob("*.json"))
                if receipt_root.is_dir()
                else []
            )
            if observed_names != expected_names:
                _fail("committed verifier attestation set differs")
            for fresh in receipts:
                existing = strict_json(
                    receipt_root / f"{fresh['target_id']}.json"
                )
                stable_fields = set(fresh) - {"issued_at", "issued_by"}
                if set(existing) != set(fresh) or any(
                    existing.get(field) != fresh.get(field)
                    for field in stable_fields
                ):
                    _fail(
                        f"committed verifier attestation drift: {fresh['target_id']}"
                    )
                issued_by = existing.get("issued_by")
                if (
                    type(existing.get("issued_at")) is not str
                    or type(issued_by) is not str
                    or re.fullmatch(
                        r"campaign-host-local-preflight-v2; suite-output-sha256="
                        r"[0-9a-f]{64}; smoke-output-sha256=[0-9a-f]{64}",
                        issued_by,
                    )
                    is None
                ):
                    _fail(
                        f"committed verifier attestation issuance invalid: {fresh['target_id']}"
                    )
    except (OSError, PreflightError, subprocess.TimeoutExpired, ValueError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": "PASS", "receipts": receipts}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
