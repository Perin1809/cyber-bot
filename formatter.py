"""Formats a DailyDigest into WhatsApp-ready message(s) within character limits."""

from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from models import DailyDigest

WHATSAPP_MAX_CHARS = 4096


def format_digest_text(
    digest: DailyDigest,
    *,
    sources: list[str],
    timezone_name: str = "Asia/Kolkata",
    now: datetime | None = None,
) -> str:
    """Render the DailyDigest as a clean, emoji-formatted WhatsApp message."""
    tz = ZoneInfo(timezone_name)
    local_now = (now or datetime.now(tz)).astimezone(tz)
    date_label = local_now.strftime("%d %b %Y")

    sections: list[str] = [
        f"🛡️ *Cyber Security Daily Brief* — {date_label}",
    ]

    # 1. Top 5 News
    news_lines = ["🔥 *Top 5 News*"]
    if digest.top_news:
        for idx, item in enumerate(digest.top_news[:5], start=1):
            news_lines.append(
                f"*{idx}. {item.title}* _({item.source})_\n"
                f"{item.summary_line1}\n"
                f"{item.summary_line2}\n"
                f"🔗 {item.link}"
            )
    else:
        news_lines.append("_No new major headlines in the last 24 hours._")
    sections.append("\n\n".join(news_lines))

    # 2. Active Threats
    threat_lines = ["🚨 *Active Threats*"]
    if digest.active_threats:
        for threat in digest.active_threats:
            threat_lines.append(
                f"• *{threat.category}:* {threat.summary}\n  🔗 {threat.link}"
            )
    else:
        threat_lines.append("_No new active threat campaigns reported in the last 24 hours._")
    sections.append("\n\n".join(threat_lines))

    # 3. Serious Bugs (CVEs)
    cve_lines = ["🐞 *Serious Bugs (CVEs)*"]
    if digest.serious_cves:
        for cve in digest.serious_cves:
            cve_lines.append(
                f"• *{cve.cve_id}* | *{cve.severity}*\n"
                f"  Product: {cve.product} | Fix: {cve.fix_available}\n"
                f"  {cve.summary}\n"
                f"  🔗 {cve.link}"
            )
    else:
        cve_lines.append("_No new serious CVEs (CVSS >= 7.0 or CISA KEV) in the last 24 hours._")
    sections.append("\n\n".join(cve_lines))

    # 4. Tip of the Day
    sections.append(f"🛠️ *Tip of the Day*\n{digest.tip_of_the_day}")

    # 5. Footer
    unique_sources = list(dict.fromkeys(sources)) if sources else ["No sources available"]
    sections.append(f"_Sources: {', '.join(unique_sources)}_")

    return "\n\n".join(sections).strip()


def _hard_split(text: str, limit: int) -> list[str]:
    """Split an oversized single line cleanly at word boundaries."""
    chunks: list[str] = []
    remaining = text
    while len(remaining) > limit:
        split_at = remaining.rfind(" ", 0, limit)
        if split_at <= 0:
            split_at = limit
        chunks.append(remaining[:split_at].rstrip())
        remaining = remaining[split_at:].lstrip()
    if remaining:
        chunks.append(remaining)
    return chunks


def split_message(text: str, max_length: int = WHATSAPP_MAX_CHARS) -> list[str]:
    """Split a long WhatsApp message into chunks <= `max_length` without breaking items."""
    clean_text = text.strip()
    if not clean_text:
        return []
    if len(clean_text) <= max_length:
        return [clean_text]

    # Reserve space for "Part X/Y\n\n" prefix on multi-part messages.
    header_reserve = 24
    effective_limit = max(200, max_length - header_reserve)

    blocks = clean_text.split("\n\n")
    raw_chunks: list[str] = []
    current = ""

    for block in blocks:
        candidate = f"{current}\n\n{block}" if current else block
        if len(candidate) <= effective_limit:
            current = candidate
            continue

        if current:
            raw_chunks.append(current)
            current = ""

        if len(block) <= effective_limit:
            current = block
            continue

        # Block itself is too large: split by single newlines, then hard-split if needed.
        for line in block.split("\n"):
            line_candidate = f"{current}\n{line}" if current else line
            if len(line_candidate) <= effective_limit:
                current = line_candidate
            else:
                if current:
                    raw_chunks.append(current)
                    current = ""
                if len(line) <= effective_limit:
                    current = line
                else:
                    parts = _hard_split(line, effective_limit)
                    raw_chunks.extend(parts[:-1])
                    current = parts[-1]

    if current:
        raw_chunks.append(current)

    if len(raw_chunks) == 1 and len(raw_chunks[0]) <= max_length:
        return raw_chunks

    total = len(raw_chunks)
    return [f"*[Part {idx}/{total}]*\n\n{chunk}" for idx, chunk in enumerate(raw_chunks, start=1)]


def build_whatsapp_messages(
    digest: DailyDigest,
    *,
    sources: list[str],
    timezone_name: str = "Asia/Kolkata",
    max_length: int = WHATSAPP_MAX_CHARS,
    now: datetime | None = None,
) -> list[str]:
    """Format and split a DailyDigest into WhatsApp-ready message chunks."""
    full_text = format_digest_text(
        digest,
        sources=sources,
        timezone_name=timezone_name,
        now=now,
    )
    return split_message(full_text, max_length=max_length)
