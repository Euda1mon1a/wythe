"""Map a single run's application log markers to ordered Chronicle frames."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.atlas import (
    ChronicleFrame,
    sanitize_viewport_plain_text,
    validate_semantic_atlas_id,
)
from wythe_plugin_solver_chronicle.log_parser import (
    IncrementalSolverLogParser,
    describe_search,
    read_safe_companion_text,
)

Marker = Annotated[str, Field(min_length=1, max_length=200)]
_LOG_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?(?=\s|\||$)")


def evidence_frame(*, evidence: Literal["observed", "source", "unobserved"], **fields: Any) -> ChronicleFrame:
    # Older core hosts enforce extra="forbid"; keep the evidence readable in their text view.
    if "evidence" in ChronicleFrame.model_fields:
        fields["evidence"] = evidence
    else:
        fields["caption"] = f"[{evidence}] {fields.get('caption', '')}"[:400]
    return ChronicleFrame(**fields)


class StageDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)
    key: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=120)
    tier: Literal["truth", "manipulate", "display"]
    description: str = Field(default="", max_length=200)
    metrics: dict[Annotated[str, Field(min_length=1, max_length=45)], Marker] = Field(default_factory=dict, max_length=4)
    solver_log: bool = False
    start: Marker | None = None
    finish: Marker | None = None
    fail: Marker | None = None

    @field_validator("key")
    @classmethod
    def valid_key(cls, value: str) -> str:
        return validate_semantic_atlas_id(value, field_name="stage key")

    @field_validator("label", "description")
    @classmethod
    def plain_text(cls, value: str) -> str:
        return sanitize_viewport_plain_text(value, field_name="stage text")

    @model_validator(mode="after")
    def check_markers(self) -> Self:
        for label, template in self.metrics.items():
            sanitize_viewport_plain_text(label, field_name="metric label")
            if template.count("{value}") != 1 or template.strip() == "{value}":
                raise ValueError("Metric templates need literal context and exactly one {value}.")
        markers = [v for v in (self.start, self.finish, self.fail) if v is not None]
        if self.solver_log and not self.start:
            raise ValueError("A solver_log stage needs a start marker to scope its solver events.")
        if not markers or len(markers) != len(set(markers)):
            raise ValueError("A stage needs distinct markers for the events it records.")
        return self


class StageMap(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stages: list[StageDefinition] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def unique_keys(self) -> Self:
        if len({stage.key for stage in self.stages}) != len(self.stages):
            raise ValueError("Stage keys must be unique within a run.")
        return self


def _number_pattern(template: str) -> re.Pattern[str]:
    left, right = template.split("{value}")
    suffix = re.escape(right) if right else r"(?![\w.])"
    return re.compile(re.escape(left) + r"([+-]?\d{1,16}(?:\.\d{1,8})?)" + suffix)


class StageTracker:
    def __init__(self, spec: StageMap):
        self.stages = spec.stages
        self._events: list[dict[str, str]] = [{} for _ in self.stages]
        self._solvers = {i: IncrementalSolverLogParser() for i, stage in enumerate(self.stages) if stage.solver_log}
        self._metrics = [{label: _number_pattern(template) for label, template in stage.metrics.items()}
                         for stage in self.stages]
        self._values: list[dict[str, str]] = [{} for _ in self.stages]
        self.line_number = 0
        self.active_index = 0
        self.revision = 0

    @classmethod
    def from_file(cls, path: str, repo_root: Path) -> Self:
        text = read_safe_companion_text(path, repo_root=repo_root)
        return cls(StageMap.model_validate_json(text))

    def feed_line(self, raw_line: str) -> None:
        self.line_number += 1
        line = raw_line[:65536]
        for index, (stage, events) in enumerate(zip(self.stages, self._events, strict=True)):
            if "finish" in events or "fail" in events:
                continue
            in_stage = "start" in events or any(
                marker and marker in line for marker in (stage.start, stage.finish, stage.fail)
            )
            if in_stage:
                for label, pattern in self._metrics[index].items():
                    if match := pattern.search(line):
                        self._values[index][label] = match[1]
            if index in self._solvers and ("start" in events or (stage.start and stage.start in line)):
                self._solvers[index].feed_line(line)
            for key, marker in (("start", stage.start), ("fail", stage.fail), ("finish", stage.finish)):
                if marker is None or key in events or marker not in line:
                    continue
                stamp = _LOG_TIME.match(line)
                events[key] = f"line {self.line_number}" + (f" at {stamp[0]}" if stamp else "")
                self.active_index = index
                self.revision += 1
                if key != "start":
                    break

    @property
    def failed(self) -> bool:
        return any("fail" in events for events in self._events)

    @property
    def ended(self) -> bool:
        return self.failed or "finish" in self._events[-1]

    def frames(self, *, live: bool) -> list[ChronicleFrame]:
        frames = []
        for index, (stage, events) in enumerate(zip(self.stages, self._events, strict=True)):
            status: Literal["ok", "failed", "pending"] = "pending"
            caption = "Waiting for a log marker." if live else "No log marker recorded."
            if "fail" in events:
                status, caption = "failed", "The application reported a failure."
            elif "finish" in events:
                status, caption = "ok", "The application reported completion."
            elif events:
                caption = "Start observed. Waiting for a result." if live else "Start observed. No result recorded."
            if index in self._solvers and events:
                solver = self._solvers[index].snapshot()
                if solver.final_status or solver.search_started:
                    caption += " " + describe_search(solver, live=live and status == "pending")
            measures = [f"{label}: {value}" for label, value in self._values[index].items()]
            if measures:
                caption += " " + ". ".join(measures) + "."
            frames.append(evidence_frame(
                phase_index=index, phase_key=stage.key, phase_label=stage.label, tier=stage.tier,
                status=status, evidence="observed" if events else "unobserved",
                caption=" ".join(filter(None, (stage.description, caption)))[:400],
                substeps=[*(f"{key.title()} marker on {location}" for key, location in events.items()), *measures],
            ))
        return frames
