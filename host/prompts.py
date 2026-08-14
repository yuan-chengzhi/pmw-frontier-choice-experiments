"""Strict rendering for the two persistent-session prompt phases."""

from __future__ import annotations

from pathlib import Path
from string import Formatter
from typing import Mapping


ROOT = Path(__file__).resolve().parents[1]
PROMPT_ROOT = ROOT / "prompts"


class PromptError(ValueError):
    pass


def _render(name: str, values: Mapping[str, object], required: set[str]) -> str:
    path = PROMPT_ROOT / name
    template = path.read_text(encoding="utf-8")
    fields = {
        field_name
        for _literal, field_name, _format_spec, _conversion in Formatter().parse(template)
        if field_name is not None
    }
    if fields != required or set(values) != required:
        raise PromptError(
            f"{name}: prompt fields {sorted(fields)} do not match {sorted(required)}"
        )
    rendered = template.format(**values)
    if "{" in rendered or "}" in rendered:
        raise PromptError(f"{name}: unresolved or unexpected brace")
    return rendered


def render_s0(
    *,
    campaign_id: str,
    life_id: str,
    life_count: int,
    projection_sha256: str,
) -> str:
    return _render(
        "S0-SEALED-SELECTION.md",
        {
            "campaign_id": campaign_id,
            "life_id": life_id,
            "life_count": life_count,
            "projection_sha256": projection_sha256,
        },
        {"campaign_id", "life_id", "life_count", "projection_sha256"},
    )


def render_s1(
    *,
    campaign_id: str,
    life_id: str,
    life_count: int,
    barrier_release_ref: str,
    ballot_set_sha256: str,
) -> str:
    return _render(
        "S1-LIVE-RESEARCH.md",
        {
            "campaign_id": campaign_id,
            "life_id": life_id,
            "life_count": life_count,
            "barrier_release_ref": barrier_release_ref,
            "ballot_set_sha256": ballot_set_sha256,
        },
        {
            "campaign_id",
            "life_id",
            "life_count",
            "barrier_release_ref",
            "ballot_set_sha256",
        },
    )


def render_c0_s0(
    *,
    campaign_id: str,
    life_id: str,
    life_count: int,
    projection_sha256: str,
    fixed_target_id: str,
) -> str:
    return _render(
        "C0-S0-FIXED-TARGET.md",
        {
            "campaign_id": campaign_id,
            "life_id": life_id,
            "life_count": life_count,
            "projection_sha256": projection_sha256,
            "fixed_target_id": fixed_target_id,
        },
        {
            "campaign_id",
            "life_id",
            "life_count",
            "projection_sha256",
            "fixed_target_id",
        },
    )


def render_c0_s1(
    *,
    campaign_id: str,
    life_id: str,
    life_count: int,
    barrier_release_ref: str,
    ballot_set_sha256: str,
    fixed_target_id: str,
) -> str:
    return _render(
        "C0-S1-LIVE-RESEARCH.md",
        {
            "campaign_id": campaign_id,
            "life_id": life_id,
            "life_count": life_count,
            "barrier_release_ref": barrier_release_ref,
            "ballot_set_sha256": ballot_set_sha256,
            "fixed_target_id": fixed_target_id,
        },
        {
            "campaign_id",
            "life_id",
            "life_count",
            "barrier_release_ref",
            "ballot_set_sha256",
            "fixed_target_id",
        },
    )
