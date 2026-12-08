"""Database tables: one row per case, and one row per verified IOC in that case."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    total_events: Mapped[int] = mapped_column(Integer, default=0)
    severity: Mapped[str] = mapped_column(String(20), default="")
    classification: Mapped[str] = mapped_column(String(300), default="")
    report_checks_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    report_json: Mapped[str] = mapped_column(Text, default="")

    iocs: Mapped[list[CaseIOC]] = relationship(back_populates="case", cascade="all, delete-orphan")


class CaseIOC(Base):
    __tablename__ = "case_iocs"
    __table_args__ = (UniqueConstraint("case_id", "indicator_type", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    indicator_type: Mapped[str] = mapped_column(String(20))
    value: Mapped[str] = mapped_column(String(300), index=True)

    case: Mapped[Case] = relationship(back_populates="iocs")