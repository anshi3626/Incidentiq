"""Investigation report schema. Provider output must match this model before it is accepted."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
StepStatus = Literal["CONFIRMED", "HYPOTHESIS"]


class ProgressionStep(BaseModel):
    description: str = Field(min_length=1)
    event_ids: list[str] = Field(min_length=1)
    status: StepStatus = "HYPOTHESIS"


class MitreTechnique(BaseModel):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str = Field(min_length=1)
    evidence_event_ids: list[str] = Field(min_length=1)


class InvestigationReport(BaseModel):
    executive_summary: str = Field(min_length=1)
    classification: str = Field(min_length=1)
    severity: Severity
    root_cause_hypothesis: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    attack_progression: list[ProgressionStep] = Field(default_factory=list)
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    containment: list[str] = Field(default_factory=list)
    remediation: list[str] = Field(default_factory=list)
    lessons_learned: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)