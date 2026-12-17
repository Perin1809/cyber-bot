"""Shared data models for collected security items and AI-generated digests."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


@dataclass
class NewsItem:
    """Normalized cybersecurity news, threat, advisory, or CVE item."""

    title: str
    link: str
    source: str
    published_at: datetime
    summary: str = ""
    item_type: str = "news"  # "news" | "kev" | "cve"
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: Optional[str] = None
    affected_products: list[str] = field(default_factory=list)
    fix_available: Optional[str] = None
    ransomware_use: Optional[str] = None

    def canonical_key(self) -> str:
        """Return unique identifier for deduplication and SQLite tracking."""
        return self.link


class NewsBrief(BaseModel):
    """Top news entry for the WhatsApp digest."""

    title: str = Field(description="Short headline based strictly on the source.")
    summary_line1: str = Field(description="First short summary line (<= 110 chars).")
    summary_line2: str = Field(description="Second short summary line (<= 110 chars).")
    link: str = Field(description="Exact URL from the provided input items.")
    source: str = Field(description="Name of the source.")


class ThreatBrief(BaseModel):
    """Active threat entry (ransomware, malware, phishing, data leak, zero-day)."""

    category: str = Field(
        description="One of: Ransomware, Malware, Phishing, Data Leak, Zero-Day, Threat"
    )
    summary: str = Field(description="Concise 1-2 line factual summary.")
    link: str = Field(description="Exact URL from the provided input items.")


class CveBrief(BaseModel):
    """Serious vulnerability entry (CVSS >= 7.0 or CISA KEV)."""

    cve_id: str = Field(description="Exact CVE identifier, e.g., CVE-2026-12345.")
    severity: str = Field(description="Severity and score, e.g., Critical (9.8) or High (7.5).")
    product: str = Field(description="Affected vendor/product stated in the source.")
    fix_available: str = Field(
        description="Fix/patch status strictly from source, e.g., 'Yes (patch released)', 'Mitigation available', or 'Unknown'."
    )
    summary: str = Field(description="One short sentence describing the flaw.")
    link: str = Field(description="Exact URL from the provided input items.")


class DailyDigest(BaseModel):
    """Structured cybersecurity daily brief returned by Gemini."""

    top_news: list[NewsBrief] = Field(
        default_factory=list,
        description="Up to 5 most important cybersecurity news items from the input.",
    )
    active_threats: list[ThreatBrief] = Field(
        default_factory=list,
        description="Active ransomware, malware, phishing, data leak, or zero-day attacks from the input.",
    )
    serious_cves: list[CveBrief] = Field(
        default_factory=list,
        description="Serious CVEs (CVSS >= 7.0 or CISA KEV) strictly from the input.",
    )
    tip_of_the_day: str = Field(
        description="One simple, practical cybersecurity safety tip in 1-2 sentences."
    )
