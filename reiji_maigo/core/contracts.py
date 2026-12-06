"""Immutable core data contracts for reiji-maigo."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

LOCKED_DOMAINS: tuple[str, ...] = ("proj", "infra", "research", "companion", "life")
_LOCKED_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)


def validate_domain(domain: str) -> str:
    """Validate that a memory domain belongs to LOCKED_DOMAINS."""
    if not isinstance(domain, str) or domain not in _LOCKED_DOMAIN_SET:
        allowed = ", ".join(LOCKED_DOMAINS)
        raise ValueError(f"Invalid domain {domain!r}; expected one of: {allowed}")
    return domain


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """Immutable provenance span pointing back to an episode turn range."""

    episode_id: str
    turn_start: int
    turn_end: int

    def __post_init__(self) -> None:
        if not isinstance(self.episode_id, str) or not self.episode_id.strip():
            raise ValueError("SourceSpan.episode_id must be a non-empty string")
        if isinstance(self.turn_start, bool) or not isinstance(self.turn_start, int):
            raise TypeError("SourceSpan.turn_start must be an int")
        if isinstance(self.turn_end, bool) or not isinstance(self.turn_end, int):
            raise TypeError("SourceSpan.turn_end must be an int")
        if self.turn_start < 0:
            raise ValueError("SourceSpan.turn_start must be >= 0")
        if self.turn_end < self.turn_start:
            raise ValueError("SourceSpan.turn_end must be >= turn_start")

    def to_dict(self) -> dict[str, Any]:
        return {
            "episode_id": self.episode_id,
            "turn_start": self.turn_start,
            "turn_end": self.turn_end,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourceSpan:
        if not isinstance(data, Mapping):
            raise TypeError("SourceSpan data must be a mapping")
        return cls(
            episode_id=data["episode_id"],
            turn_start=data["turn_start"],
            turn_end=data["turn_end"],
        )


@dataclass(frozen=True, slots=True)
class PoolEvent:
    """Immutable event record stored in the active short-term memory pool."""

    event_id: str
    title: str
    scope: str
    status: str
    steps: tuple[str, ...]
    checkpoint_summary: str
    spans: tuple[SourceSpan, ...]
    hit_count: int
    created_at: str
    last_touched_at: str
    dormant_nights: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, str) or not self.event_id.strip():
            raise ValueError("PoolEvent.event_id must be a non-empty string")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("PoolEvent.title must be a non-empty string")
        if not isinstance(self.scope, str) or not self.scope.strip():
            raise ValueError("PoolEvent.scope must be a non-empty string")
        if not isinstance(self.status, str) or not self.status.strip():
            raise ValueError("PoolEvent.status must be a non-empty string")
        if not isinstance(self.steps, tuple) or not all(isinstance(s, str) for s in self.steps):
            raise TypeError("PoolEvent.steps must be a tuple[str, ...]")
        if not isinstance(self.spans, tuple) or not all(isinstance(s, SourceSpan) for s in self.spans):
            raise TypeError("PoolEvent.spans must be a tuple[SourceSpan, ...]")
        if isinstance(self.hit_count, bool) or not isinstance(self.hit_count, int) or self.hit_count < 0:
            raise ValueError("PoolEvent.hit_count must be a non-negative int")
        if isinstance(self.dormant_nights, bool) or not isinstance(self.dormant_nights, int) or self.dormant_nights < 0:
            raise ValueError("PoolEvent.dormant_nights must be a non-negative int")
        for field in ("checkpoint_summary", "created_at", "last_touched_at"):
            if not isinstance(getattr(self, field), str):
                raise TypeError(f"PoolEvent.{field} must be a string")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "title": self.title,
            "scope": self.scope,
            "status": self.status,
            "steps": list(self.steps),
            "checkpoint_summary": self.checkpoint_summary,
            "spans": [span.to_dict() for span in self.spans],
            "hit_count": self.hit_count,
            "created_at": self.created_at,
            "last_touched_at": self.last_touched_at,
            "dormant_nights": self.dormant_nights,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PoolEvent:
        if not isinstance(data, Mapping):
            raise TypeError("PoolEvent data must be a mapping")
        raw_spans = data.get("spans")
        raw_spans = () if raw_spans is None else raw_spans
        if not isinstance(raw_spans, (list, tuple)):
            raise TypeError("PoolEvent.spans must be a list or tuple")
        spans = tuple(
            s if isinstance(s, SourceSpan) else SourceSpan.from_dict(s)
            for s in raw_spans
        )
        raw_steps = data.get("steps")
        raw_steps = () if raw_steps is None else raw_steps
        if not isinstance(raw_steps, (list, tuple)):
            raise TypeError("PoolEvent.steps must be a list or tuple")
        return cls(
            event_id=data["event_id"],
            title=data["title"],
            scope=data["scope"],
            status=data["status"],
            steps=tuple(raw_steps),
            checkpoint_summary=data.get("checkpoint_summary", ""),
            spans=spans,
            hit_count=data.get("hit_count", 0),
            created_at=data["created_at"],
            last_touched_at=data["last_touched_at"],
            dormant_nights=data.get("dormant_nights", 0),
        )


@dataclass(frozen=True, slots=True)
class MemoryCard:
    """Immutable bitemporal long-term memory card bound to a locked domain."""

    card_id: str
    domain: str
    card_type: str
    title: str
    state: dict[str, Any]
    lifecycle_status: str
    valid_from: str
    valid_to: str | None
    superseded_by: str | None
    tags: tuple[str, ...]
    spans: tuple[SourceSpan, ...]
    foresight_note: str = ""
    foresight_until: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.card_id, str) or not self.card_id.strip():
            raise ValueError("MemoryCard.card_id must be a non-empty string")
        validate_domain(self.domain)
        if not isinstance(self.card_type, str) or not self.card_type.strip():
            raise ValueError("MemoryCard.card_type must be a non-empty string")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("MemoryCard.title must be a non-empty string")
        if not isinstance(self.state, dict):
            raise TypeError("MemoryCard.state must be a dict[str, Any]")
        if not isinstance(self.lifecycle_status, str) or not self.lifecycle_status.strip():
            raise ValueError("MemoryCard.lifecycle_status must be a non-empty string")
        if not isinstance(self.valid_from, str) or not self.valid_from.strip():
            raise ValueError("MemoryCard.valid_from must be a non-empty string")
        if not isinstance(self.tags, tuple) or not all(isinstance(t, str) for t in self.tags):
            raise TypeError("MemoryCard.tags must be a tuple[str, ...]")
        if not isinstance(self.spans, tuple) or not all(isinstance(s, SourceSpan) for s in self.spans):
            raise TypeError("MemoryCard.spans must be a tuple[SourceSpan, ...]")
        if not isinstance(self.foresight_note, str):
            raise TypeError("MemoryCard.foresight_note must be a string")
        for field in ("valid_to", "superseded_by", "foresight_until"):
            value = getattr(self, field)
            if value is not None and not isinstance(value, str):
                raise TypeError(f"MemoryCard.{field} must be a string or None")

    def to_dict(self) -> dict[str, Any]:
        return {
            "card_id": self.card_id,
            "domain": self.domain,
            "card_type": self.card_type,
            "title": self.title,
            "state": dict(self.state),
            "lifecycle_status": self.lifecycle_status,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "superseded_by": self.superseded_by,
            "tags": list(self.tags),
            "spans": [span.to_dict() for span in self.spans],
            "foresight_note": self.foresight_note,
            "foresight_until": self.foresight_until,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MemoryCard:
        if not isinstance(data, Mapping):
            raise TypeError("MemoryCard data must be a mapping")
        raw_spans = data.get("spans")
        raw_spans = () if raw_spans is None else raw_spans
        if not isinstance(raw_spans, (list, tuple)):
            raise TypeError("MemoryCard.spans must be a list or tuple")
        spans = tuple(
            s if isinstance(s, SourceSpan) else SourceSpan.from_dict(s)
            for s in raw_spans
        )
        raw_tags = data.get("tags")
        raw_tags = () if raw_tags is None else raw_tags
        if not isinstance(raw_tags, (list, tuple)):
            raise TypeError("MemoryCard.tags must be a list or tuple")
        return cls(
            card_id=data["card_id"],
            domain=data["domain"],
            card_type=data["card_type"],
            title=data["title"],
            state={} if data.get("state") is None else data["state"],
            lifecycle_status=data["lifecycle_status"],
            valid_from=data["valid_from"],
            valid_to=data.get("valid_to"),
            superseded_by=data.get("superseded_by"),
            tags=tuple(raw_tags),
            spans=spans,
            foresight_note=data.get("foresight_note", ""),
            foresight_until=data.get("foresight_until"),
        )
