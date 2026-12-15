"""SQLAlchemy models for alerts and their AI reports.

Two tables only:

* ``alerts`` — the evidence bundle a detector produced.
* ``reports`` — the validated analyst output for one alert (1:1).

Keeping them separate means an alert can exist before the model has run, and a
report can be re-generated without touching the evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import JSON


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    type: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)

    ssid: Mapped[str | None] = mapped_column(String(32), nullable=True)
    bssid: Mapped[str] = mapped_column(String(17), index=True)
    src: Mapped[str] = mapped_column(String(17))
    dst: Mapped[str] = mapped_column(String(17))

    channel: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rssi: Mapped[int | None] = mapped_column(Integer, nullable=True)
    frames: Mapped[int] = mapped_column(Integer)
    window_s: Mapped[int] = mapped_column(Integer)

    conf: Mapped[float] = mapped_column(Float)
    rule: Mapped[str] = mapped_column(String(200))
    model: Mapped[str] = mapped_column(String(64), default="detector")
    source: Mapped[str] = mapped_column(String(16), default="demo", index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    report: Mapped["Report | None"] = relationship(
        back_populates="alert", cascade="all, delete-orphan", uselist=False
    )


class Report(Base):
    __tablename__ = "reports"

    alert_id: Mapped[str] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    summary: Mapped[str] = mapped_column(Text)
    why: Mapped[list[str]] = mapped_column(JSON)
    limits: Mapped[list[str]] = mapped_column(JSON)
    severity: Mapped[str] = mapped_column(String(16))
    generated_by: Mapped[str] = mapped_column(String(16))
    model: Mapped[str] = mapped_column(String(64))
    verified: Mapped[bool] = mapped_column(default=False)
    notes: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    alert: Mapped[Alert] = relationship(back_populates="report")

    def as_ai(self) -> dict[str, Any]:
        """The shape the dashboard expects under ``ai``."""
        return {
            "en": {"summary": self.summary, "why": self.why, "limits": self.limits},
            "generated_by": self.generated_by,
            "model": self.model,
            "verified": self.verified,
            "notes": self.notes,
        }
