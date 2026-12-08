"""Shared models for validation results. Each problem has a stable code the UI can map to a message."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Level = Literal["ERROR", "WARNING"]


class Problem(BaseModel):
    code: str
    message: str
    level: Level = "ERROR"


class CheckResult(BaseModel):
    problems: list[Problem] = Field(default_factory=list)

    @property
    def passed(self) -> bool:
        # Warnings are shown to the user but do not block the result.
        return not any(problem.level == "ERROR" for problem in self.problems)

    def codes(self) -> list[str]:
        return [problem.code for problem in self.problems]