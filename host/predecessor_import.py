"""Owner-authorized predecessor-world evidence import.

M03 continues the M02 world by owner decision
(docs/DECISION-2026-08-15-V8-OVERNIGHT-WAVES.md).  The mechanism is seeding,
not repository reuse: the successor world is created fresh with its own
capabilities, and the host then admits one wrapper record per predecessor
admission and per preserved predecessor artifact, all read at the exact
world snapshot bound in the archived predecessor settlement.  Wrappers keep
the predecessor campaign and life identities visible, so predecessor
evidence can never masquerade as this wave's typed protocol state.  The S0
phase gate already hides the shared world until a life commits its route,
so sealed selection stays uncontaminated by the imported content.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from host.portfolio_world import WORLD_REF, GitWorldBroker

PREDECESSOR_CAMPAIGN_ID = (
    "pmw-live-pi-frontier-choice-14-m02-v7-official-context-2026-08-15"
)
PREDECESSOR_SETTLEMENT_PATH = ".launch/settlements/M02.json"
PREDECESSOR_SETTLEMENT_SHA256 = (
    "11e1383ed0fd0a191d45a4c792ff405a60e27b03fa77b59c2b2c163d25dbf1c4"
)
PREDECESSOR_WORLD_REPO = "runs/M02/world/world.git"
PREDECESSOR_ARTIFACT_RECEIPTS = "runs/M02/artifacts/receipts"
PREDECESSOR_ARTIFACT_OBJECTS = "runs/M02/artifacts/objects/sha256"
# The receipt directory is not content-addressed as a set, so the exact
# archived receipt population is pinned here the same way the settlement is.
PREDECESSOR_ARTIFACT_RECEIPT_SET_SHA256 = (
    "9ce1de029733e68bbf982569a862c4037315830096b725daee8115e41152ca05"
)

RECORD_SCHEMA = "PMW_FRONTIER_PREDECESSOR_RECORD_1"
ARTIFACT_SCHEMA = "PMW_FRONTIER_PREDECESSOR_ARTIFACT_1"
INDEX_SCHEMA = "PMW_FRONTIER_PREDECESSOR_IMPORT_INDEX_1"
EVIDENCE_CEILING = (
    "PREDECESSOR_WAVE_EVIDENCE_NOT_THIS_WAVE_TYPED_PROTOCOL_STATE"
)
# The admission policy caps canonical record content at 65,536 bytes; leave
# margin for the wrapper envelope so an import can never be rejected late.
MAXIMUM_WRAPPED_CONTENT_BYTES = 60_000


class PredecessorImportError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail[:2_000]
        super().__init__(f"{code}: {self.detail}" if self.detail else code)


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _load_strict_json(path: Path, *, label: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PredecessorImportError(
            "PREDECESSOR_EVIDENCE_UNAVAILABLE", f"{label}: {exc!r}"
        ) from exc
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PredecessorImportError(
            "PREDECESSOR_EVIDENCE_INVALID", f"{label}: {exc!r}"
        ) from exc
    if type(value) is not dict:
        raise PredecessorImportError(
            "PREDECESSOR_EVIDENCE_INVALID", f"{label}: not an object"
        )
    return value


def load_predecessor_import(root: Path) -> dict[str, Any]:
    """Build the deterministic seeding list from the archived M02 evidence.

    Returns ``{"records": [...], "index": {...}}`` where ``records`` ends
    with the index record.  Reads only archived files; admits nothing.
    """

    root = Path(root).resolve()
    settlement_path = root / PREDECESSOR_SETTLEMENT_PATH
    try:
        settlement_raw = settlement_path.read_bytes()
    except OSError as exc:
        raise PredecessorImportError(
            "PREDECESSOR_SETTLEMENT_UNAVAILABLE", repr(exc)
        ) from exc
    if _sha256_bytes(settlement_raw) != PREDECESSOR_SETTLEMENT_SHA256:
        raise PredecessorImportError("PREDECESSOR_SETTLEMENT_DRIFT")
    settlement = json.loads(settlement_raw.decode("utf-8"))
    if (
        settlement.get("campaign_id") != PREDECESSOR_CAMPAIGN_ID
        or settlement.get("status") != "SETTLED"
    ):
        raise PredecessorImportError("PREDECESSOR_SETTLEMENT_INVALID")
    snapshot_ref = settlement.get("world_snapshot_ref")
    if type(snapshot_ref) is not str or not snapshot_ref.startswith(
        "snapshot/sha256/"
    ):
        raise PredecessorImportError("PREDECESSOR_SNAPSHOT_UNBOUND")
    wave = settlement.get("wave_receipt")
    if type(wave) is not dict:
        raise PredecessorImportError("PREDECESSOR_WAVE_UNBOUND")
    wave_path = root / str(wave.get("path"))
    try:
        wave_raw = wave_path.read_bytes()
    except OSError as exc:
        raise PredecessorImportError(
            "PREDECESSOR_WAVE_UNAVAILABLE", repr(exc)
        ) from exc
    if _sha256_bytes(wave_raw) != wave.get("sha256"):
        raise PredecessorImportError("PREDECESSOR_WAVE_DRIFT")

    broker = GitWorldBroker(root / PREDECESSOR_WORLD_REPO, world_ref=WORLD_REF)
    try:
        rows = broker.derive_view_rows(snapshot_ref=snapshot_ref)
    except Exception as exc:  # archived-world read is all-or-nothing
        raise PredecessorImportError(
            "PREDECESSOR_WORLD_UNREADABLE", repr(exc)
        ) from exc

    records: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    admission_count = 0
    # Artifact payload hash -> the target its submission record was bound
    # to, so imported artifact bytes can be rooted (and thus cited) inside
    # the same target subgraph.  Ambiguous bindings stay global.
    artifact_target_by_sha: dict[str, str | None] = {}
    for row in rows:
        admission = row.get("admission") if type(row) is dict else None
        encoded = row.get("content_b64") if type(row) is dict else None
        if type(admission) is not dict or type(encoded) is not str:
            continue
        try:
            body = base64.b64decode(encoded, validate=True)
            content = json.loads(body.decode("utf-8", errors="strict"))
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            continue
        if (
            type(content) is not dict
            or content.get("schema") != "PMW_FRONTIER_ARTIFACT_SUBMISSION_1"
        ):
            continue
        receipt = content.get("artifact_receipt")
        target_id = content.get("target_id")
        ref = (
            receipt.get("artifact_ref") if type(receipt) is dict else None
        )
        if type(ref) is not str or not ref.startswith("artifact/sha256/"):
            continue
        sha = ref.rsplit("/", 1)[-1]
        if sha in artifact_target_by_sha and (
            artifact_target_by_sha[sha] != target_id
        ):
            artifact_target_by_sha[sha] = None
        else:
            artifact_target_by_sha[sha] = (
                target_id if type(target_id) is str else None
            )
    for row in rows:
        if type(row) is not dict or set(row) != {
            "admission", "content_b64", "lineages",
        }:
            raise PredecessorImportError("PREDECESSOR_VIEW_ROW_INVALID")
        admission = row["admission"]
        ref = str(admission.get("admission_ref"))
        encoded = row["content_b64"]
        try:
            body = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise PredecessorImportError(
                "PREDECESSOR_VIEW_ROW_INVALID", ref
            ) from exc
        try:
            content: object = json.loads(body.decode("utf-8", errors="strict"))
        except (UnicodeError, json.JSONDecodeError):
            content = body.decode("utf-8", errors="replace")
        if (
            type(content) is dict
            and content.get("schema") == "PMW_FRONTIER_TARGET_CARD_1"
        ):
            # The successor seeds its own identical frozen cards; importing
            # the predecessor copies would duplicate authority.
            skipped.append({"ref": ref, "reason": "TARGET_CARD_RESEEDED"})
            continue
        target_id = None
        if type(content) is dict and type(content.get("target_id")) is str:
            target_id = content["target_id"]
        wrapper = {
            "schema": RECORD_SCHEMA,
            "predecessor_campaign_id": PREDECESSOR_CAMPAIGN_ID,
            "predecessor_admission_ref": ref,
            "predecessor_parent_refs": list(admission.get("parent_refs", [])),
            "predecessor_target_id": target_id,
            "evidence_ceiling": EVIDENCE_CEILING,
            "original": content,
        }
        if len(_canonical(wrapper)) > MAXIMUM_WRAPPED_CONTENT_BYTES:
            skipped.append({"ref": ref, "reason": "CONTENT_OVER_WRAP_BUDGET"})
            continue
        records.append(wrapper)
        admission_count += 1

    artifact_count = 0
    receipts_root = root / PREDECESSOR_ARTIFACT_RECEIPTS
    objects_root = root / PREDECESSOR_ARTIFACT_OBJECTS
    receipt_paths = sorted(receipts_root.glob("*.json"))
    receipt_set = [
        {
            "file": path.name,
            "sha256": _sha256_bytes(path.read_bytes()),
        }
        for path in receipt_paths
    ]
    if (
        _sha256_bytes(_canonical(receipt_set))
        != PREDECESSOR_ARTIFACT_RECEIPT_SET_SHA256
    ):
        raise PredecessorImportError("PREDECESSOR_ARTIFACT_SET_DRIFT")
    for receipt_path in receipt_paths:
        receipt = _load_strict_json(receipt_path, label=receipt_path.name)
        sha256 = str(receipt.get("sha256"))
        object_path = objects_root / sha256
        try:
            payload = object_path.read_bytes()
        except OSError as exc:
            raise PredecessorImportError(
                "PREDECESSOR_ARTIFACT_UNAVAILABLE", sha256
            ) from exc
        if _sha256_bytes(payload) != sha256:
            raise PredecessorImportError("PREDECESSOR_ARTIFACT_DRIFT", sha256)
        try:
            content_utf8: str | None = payload.decode("utf-8", errors="strict")
            content_b64 = None
        except UnicodeError:
            content_utf8 = None
            content_b64 = base64.b64encode(payload).decode("ascii")
        wrapper = {
            "schema": ARTIFACT_SCHEMA,
            "predecessor_campaign_id": PREDECESSOR_CAMPAIGN_ID,
            "predecessor_life_id": receipt.get("life_id"),
            "predecessor_artifact_ref": receipt.get("artifact_ref"),
            "predecessor_receipt_ref": receipt.get("receipt_ref"),
            "submission_kind": receipt.get("submission_kind"),
            "claim_kind": receipt.get("claim_kind"),
            "statement": receipt.get("statement"),
            "sha256": sha256,
            "byte_count": len(payload),
            "content_utf8": content_utf8,
            "content_b64": content_b64,
            "predecessor_target_id": artifact_target_by_sha.get(sha256),
            "evidence_ceiling": EVIDENCE_CEILING,
        }
        if len(_canonical(wrapper)) > MAXIMUM_WRAPPED_CONTENT_BYTES:
            skipped.append({"ref": sha256, "reason": "ARTIFACT_OVER_WRAP_BUDGET"})
            continue
        records.append(wrapper)
        artifact_count += 1

    index = {
        "schema": INDEX_SCHEMA,
        "predecessor_campaign_id": PREDECESSOR_CAMPAIGN_ID,
        "predecessor_settlement_sha256": PREDECESSOR_SETTLEMENT_SHA256,
        "predecessor_world_snapshot_ref": snapshot_ref,
        "predecessor_wave_receipt_sha256": str(wave.get("sha256")),
        "imported_admission_count": admission_count,
        "imported_artifact_count": artifact_count,
        "skipped": sorted(skipped, key=lambda item: item["ref"]),
        "evidence_ceiling": EVIDENCE_CEILING,
        "authorization": "docs/DECISION-2026-08-15-V8-OVERNIGHT-WAVES.md",
    }
    records.append(index)
    return {"records": records, "index": index}
