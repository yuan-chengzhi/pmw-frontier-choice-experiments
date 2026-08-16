"""Owner-authorized predecessor-world evidence import.

Continuation treatments seed a fresh world with the mathematical situation
accumulated by earlier settled waves
(docs/DECISION-2026-08-15-V8-OVERNIGHT-WAVES.md).  The mechanism is seeding,
not repository reuse: the successor world is created fresh with its own
capabilities, and the host admits one record per predecessor admission and
per preserved predecessor artifact, all read at the exact world snapshot
bound in the archived predecessor settlement.

Records that are themselves predecessor wrappers from an earlier import are
passed through with a relay annotation instead of being re-wrapped, so a
chain of waves yields a flat, provenance-exact lineage (M02 -> M03 -> M04)
rather than nested envelopes.  Native records of the immediate predecessor
are wrapped with that wave's identity.  Wrapped provenance keeps original
campaign and life identities visible, so earlier-wave evidence can never
masquerade as the current wave's typed protocol state.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from host.portfolio_world import WORLD_REF, GitWorldBroker

RECORD_SCHEMA = "PMW_FRONTIER_PREDECESSOR_RECORD_1"
ARTIFACT_SCHEMA = "PMW_FRONTIER_PREDECESSOR_ARTIFACT_1"
INDEX_SCHEMA = "PMW_FRONTIER_PREDECESSOR_IMPORT_INDEX_1"
EVIDENCE_CEILING = (
    "PREDECESSOR_WAVE_EVIDENCE_NOT_THIS_WAVE_TYPED_PROTOCOL_STATE"
)
# The admission policy caps canonical record content at 65,536 bytes; leave
# margin for the wrapper envelope so an import can never be rejected late.
MAXIMUM_WRAPPED_CONTENT_BYTES = 64_000

# Frozen per-treatment predecessor pins.  Every value is a fact about an
# archived, immutable settlement; a drifted byte fails the import closed.
PREDECESSORS: dict[str, Mapping[str, str]] = {
    "M03": {
        "campaign_id": (
            "pmw-live-pi-frontier-choice-14-m02-v7-official-context-2026-08-15"
        ),
        "settlement_path": ".launch/settlements/M02.json",
        "settlement_sha256": (
            "11e1383ed0fd0a191d45a4c792ff405a60e27b03fa77b59c2b2c163d25dbf1c4"
        ),
        "world_repo": "runs/M02/world/world.git",
        "artifact_receipts": "runs/M02/artifacts/receipts",
        "artifact_objects": "runs/M02/artifacts/objects/sha256",
        "artifact_receipt_set_sha256": (
            "9ce1de029733e68bbf982569a862c4037315830096b725daee8115e41152ca05"
        ),
    },
    "M04": {
        "campaign_id": (
            "pmw-live-pi-frontier-choice-14-m03-v8-official-context-2026-08-15"
        ),
        "settlement_path": ".launch/settlements/M03.json",
        "settlement_sha256": (
            "38936c322c4f7b10903141637815efe08ea4d71ded5dc642c98098eded977d56"
        ),
        "world_repo": "runs/M03/world/world.git",
        "artifact_receipts": "runs/M03/artifacts/receipts",
        "artifact_objects": "runs/M03/artifacts/objects/sha256",
        "artifact_receipt_set_sha256": (
            "a94e43cd4b165f303dbf95d6f839ce7a5e094ad0f1f1645aa8ddc262ca024620"
        ),
    },
}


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


def load_predecessor_import(root: Path, treatment: str) -> dict[str, Any]:
    """Build the deterministic seeding list for one continuation treatment.

    Returns ``{"records": [...], "index": {...}}`` where ``records`` ends
    with the index record.  Reads only archived files; admits nothing.
    """

    pins = PREDECESSORS.get(treatment)
    if pins is None:
        raise PredecessorImportError("NO_PREDECESSOR_FOR_TREATMENT", treatment)
    root = Path(root).resolve()
    settlement_path = root / pins["settlement_path"]
    try:
        settlement_raw = settlement_path.read_bytes()
    except OSError as exc:
        raise PredecessorImportError(
            "PREDECESSOR_SETTLEMENT_UNAVAILABLE", repr(exc)
        ) from exc
    if _sha256_bytes(settlement_raw) != pins["settlement_sha256"]:
        raise PredecessorImportError("PREDECESSOR_SETTLEMENT_DRIFT")
    settlement = json.loads(settlement_raw.decode("utf-8"))
    if (
        settlement.get("campaign_id") != pins["campaign_id"]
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

    broker = GitWorldBroker(root / pins["world_repo"], world_ref=WORLD_REF)
    try:
        rows = broker.derive_view_rows(snapshot_ref=snapshot_ref)
    except Exception as exc:  # archived-world read is all-or-nothing
        raise PredecessorImportError(
            "PREDECESSOR_WORLD_UNREADABLE", repr(exc)
        ) from exc

    records: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    admission_count = 0
    relay_count = 0
    # Artifact payload hash -> the target its submission record was bound
    # to, so imported artifact bytes can be rooted (and thus cited) inside
    # the same target subgraph.  Ambiguous bindings stay global.
    artifact_target_by_sha: dict[str, str | None] = {}
    decoded_rows: list[tuple[str, list[str], object]] = []
    for row in rows:
        if type(row) is not dict or set(row) != {
            "admission", "content_b64", "lineages",
        }:
            raise PredecessorImportError("PREDECESSOR_VIEW_ROW_INVALID")
        admission = row["admission"]
        ref = str(admission.get("admission_ref"))
        try:
            body = base64.b64decode(row["content_b64"], validate=True)
        except (ValueError, TypeError) as exc:
            raise PredecessorImportError(
                "PREDECESSOR_VIEW_ROW_INVALID", ref
            ) from exc
        try:
            content: object = json.loads(body.decode("utf-8", errors="strict"))
        except (UnicodeError, json.JSONDecodeError):
            content = body.decode("utf-8", errors="replace")
        decoded_rows.append(
            (ref, list(admission.get("parent_refs", [])), content)
        )
        if (
            type(content) is dict
            and content.get("schema") == "PMW_FRONTIER_ARTIFACT_SUBMISSION_1"
        ):
            receipt = content.get("artifact_receipt")
            target_id = content.get("target_id")
            aref = (
                receipt.get("artifact_ref") if type(receipt) is dict else None
            )
            if type(aref) is str and aref.startswith("artifact/sha256/"):
                sha = aref.rsplit("/", 1)[-1]
                if sha in artifact_target_by_sha and (
                    artifact_target_by_sha[sha] != target_id
                ):
                    artifact_target_by_sha[sha] = None
                else:
                    artifact_target_by_sha[sha] = (
                        target_id if type(target_id) is str else None
                    )

    for ref, parent_refs, content in decoded_rows:
        if type(content) is dict and content.get("schema") == (
            "PMW_FRONTIER_TARGET_CARD_1"
        ):
            # The successor seeds its own identical frozen cards; importing
            # the predecessor copies would duplicate authority.
            skipped.append({"ref": ref, "reason": "TARGET_CARD_RESEEDED"})
            continue
        if type(content) is dict and str(content.get("schema", "")).startswith(
            "PMW_FRONTIER_PREDECESSOR_"
        ):
            # Already-wrapped earlier-wave evidence: pass it through with a
            # relay annotation instead of nesting envelopes, keeping the
            # multi-wave lineage flat and its original provenance intact.
            relayed = dict(content)
            chain = relayed.get("relay_campaign_ids")
            chain = list(chain) if type(chain) is list else []
            chain.append(pins["campaign_id"])
            relayed["relay_campaign_ids"] = chain
            if len(_canonical(relayed)) > MAXIMUM_WRAPPED_CONTENT_BYTES:
                skipped.append({"ref": ref, "reason": "CONTENT_OVER_WRAP_BUDGET"})
                continue
            records.append(relayed)
            relay_count += 1
            continue
        target_id = None
        if type(content) is dict and type(content.get("target_id")) is str:
            target_id = content["target_id"]
        wrapper = {
            "schema": RECORD_SCHEMA,
            "predecessor_campaign_id": pins["campaign_id"],
            "predecessor_admission_ref": ref,
            "predecessor_parent_refs": parent_refs,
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
    receipts_root = root / pins["artifact_receipts"]
    objects_root = root / pins["artifact_objects"]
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
        != pins["artifact_receipt_set_sha256"]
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
            "predecessor_campaign_id": pins["campaign_id"],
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
            skipped.append(
                {"ref": sha256, "reason": "ARTIFACT_OVER_WRAP_BUDGET"}
            )
            continue
        records.append(wrapper)
        artifact_count += 1

    index = {
        "schema": INDEX_SCHEMA,
        "predecessor_campaign_id": pins["campaign_id"],
        "predecessor_settlement_sha256": pins["settlement_sha256"],
        "predecessor_world_snapshot_ref": snapshot_ref,
        "predecessor_wave_receipt_sha256": str(wave.get("sha256")),
        "imported_admission_count": admission_count,
        "relayed_record_count": relay_count,
        "imported_artifact_count": artifact_count,
        "skipped": sorted(skipped, key=lambda item: item["ref"]),
        "evidence_ceiling": EVIDENCE_CEILING,
        "authorization": "docs/DECISION-2026-08-15-V8-OVERNIGHT-WAVES.md",
    }
    records.append(index)
    return {"records": records, "index": index}
