"""Automated tests for Cyber Security Daily Brief WhatsApp bot."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from collectors.cisa_kev import collect_cisa_kev
from collectors.nvd import collect_nvd_cves
from collectors.rss import collect_single_feed
from db import SentItemsDB
from formatter import build_whatsapp_messages, split_message
from main import run_daily_brief
from models import CveBrief, DailyDigest, NewsBrief, NewsItem, ThreatBrief
from sender import (
    BaileysWhatsAppSender,
    EvolutionWhatsAppSender,
    MetaCloudWhatsAppSender,
    TwilioWhatsAppSender,
    WahaWhatsAppSender,
    get_whatsapp_sender,
)
from summarizer import _validate_digest_grounding, build_fallback_digest, summarize_items
from utils import deduplicate_items, normalize_url


def test_normalize_url_strips_utm_and_trailing_slash() -> None:
    url = "https://Example.com/news/story/?utm_source=rss&id=42&utm_medium=feed"
    assert normalize_url(url) == "https://example.com/news/story?id=42"


def test_deduplicate_items_removes_similar_headlines() -> None:
    now = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
    items = [
        NewsItem(
            title="Critical zero-day flaw exploited in Acme Firewall devices",
            link="https://source-a.com/acme-flaw?utm_source=rss",
            source="The Hacker News",
            published_at=now,
        ),
        NewsItem(
            title="Acme Firewall zero-day flaw actively exploited in the wild",
            link="https://source-b.com/acme-zero-day",
            source="BleepingComputer",
            published_at=now - timedelta(hours=1),
        ),
        NewsItem(
            title="Phishing campaign targets banking customers via SMS",
            link="https://source-c.com/phishing-sms",
            source="SecurityWeek",
            published_at=now - timedelta(hours=2),
        ),
    ]
    deduped = deduplicate_items(items)
    assert len(deduped) == 2
    assert deduped[0].link == "https://source-a.com/acme-flaw"
    assert deduped[1].link == "https://source-c.com/phishing-sms"


def test_sqlite_db_prevents_duplicate_sends(tmp_path: Path) -> None:
    db = SentItemsDB(str(tmp_path / "test.db"))
    now = datetime.now(timezone.utc)
    item1 = NewsItem(
        title="Patch Tuesday updates",
        link="https://example.com/patch?utm_source=x",
        source="BleepingComputer",
        published_at=now,
    )
    item2 = NewsItem(
        title="New Ransomware Strain",
        link="https://example.com/ransomware",
        source="Dark Reading",
        published_at=now,
    )
    assert len(db.filter_unsent([item1, item2])) == 2
    inserted = db.mark_sent([item1])
    assert inserted == 1
    assert db.is_sent("https://example.com/patch/")
    unsent = db.filter_unsent([item1, item2])
    assert [i.title for i in unsent] == ["New Ransomware Strain"]


def test_rss_collector_filters_last_24_hours() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    rss_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>Test Feed</title>
      <item>
        <title>Recent Ransomware Attack</title>
        <link>https://example.com/recent</link>
        <pubDate>Thu, 17 Dec 2026 08:00:00 GMT</pubDate>
        <description>&lt;p&gt;Attackers deployed ransomware.&lt;/p&gt;</description>
      </item>
      <item>
        <title>Old News Story</title>
        <link>https://example.com/old</link>
        <pubDate>Tue, 15 Dec 2026 08:00:00 GMT</pubDate>
        <description>Too old</description>
      </item>
    </channel></rss>"""

    mock_resp = MagicMock()
    mock_resp.content = rss_xml
    with patch("collectors.rss.fetch_with_retry", return_value=mock_resp):
        items = collect_single_feed(
            "Test Source",
            "https://example.com/feed.xml",
            lookback_hours=24,
            now=now,
        )

    assert len(items) == 1
    assert items[0].title == "Recent Ransomware Attack"
    assert items[0].summary == "Attackers deployed ransomware."


def test_cisa_kev_collector_filters_recent_entries() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-9999",
                "vendorProject": "Acme",
                "product": "VPN Gateway",
                "vulnerabilityName": "Acme VPN Auth Bypass",
                "dateAdded": "2026-12-17",
                "shortDescription": "Authentication bypass in Acme VPN.",
                "requiredAction": "Apply vendor patch v2.4.",
                "dueDate": "2026-12-31",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2025-1111",
                "vendorProject": "OldVendor",
                "product": "OldApp",
                "vulnerabilityName": "Old Bug",
                "dateAdded": "2026-12-01",
                "shortDescription": "Old bug.",
                "requiredAction": "Update.",
            },
        ]
    }
    mock_resp = MagicMock()
    mock_resp.json.return_value = payload
    with patch("collectors.cisa_kev.fetch_with_retry", return_value=mock_resp):
        items, ok = collect_cisa_kev(lookback_hours=24, now=now)

    assert ok is True
    assert len(items) == 1
    assert items[0].cve_id == "CVE-2026-9999"
    assert "Apply vendor patch v2.4." in (items[0].fix_available or "")


def test_nvd_collector_filters_cvss_7_and_above() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    nvd_payload = {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-8888",
                    "published": "2026-12-17T05:30:00.000",
                    "descriptions": [{"lang": "en", "value": "Remote code execution in FooServer."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:foo:fooserver:1.0:*:*:*:*:*:*:*"}]}]}
                    ],
                    "references": [{"url": "https://foo.example/advisory", "tags": ["Patch"]}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-7777",
                    "published": "2026-12-17T04:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Low severity info disclosure."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"baseScore": 4.3, "baseSeverity": "MEDIUM"}}
                        ]
                    },
                }
            },
        ],
    }
    mock_resp = MagicMock()
    mock_resp.json.return_value = nvd_payload
    with patch("collectors.nvd.fetch_with_retry", return_value=mock_resp):
        items, ok = collect_nvd_cves(lookback_hours=24, min_cvss=7.0, now=now)

    assert ok is True
    assert len(items) == 1
    assert items[0].cve_id == "CVE-2026-8888"
    assert items[0].cvss_score == 9.8
    assert items[0].affected_products == ["Foo Fooserver"]
    assert items[0].fix_available == "Yes (patch referenced)"


def test_grounding_validator_drops_hallucinated_links_and_cves() -> None:
    now = datetime.now(timezone.utc)
    input_items = [
        NewsItem(
            title="Real Advisory CVE-2026-1001",
            link="https://nvd.nist.gov/vuln/detail/CVE-2026-1001",
            source="NVD",
            published_at=now,
            cve_id="CVE-2026-1001",
        )
    ]
    raw_digest = DailyDigest(
        top_news=[
            NewsBrief(
                title="Real",
                summary_line1="Line 1",
                summary_line2="Line 2",
                link="https://nvd.nist.gov/vuln/detail/CVE-2026-1001",
                source="NVD",
            ),
            NewsBrief(
                title="Fake",
                summary_line1="Made up",
                summary_line2="Link",
                link="https://hallucinated.example/fake",
                source="Fake",
            ),
        ],
        active_threats=[],
        serious_cves=[
            CveBrief(
                cve_id="CVE-2026-99999",  # Not in input!
                severity="Critical (9.8)",
                product="MadeUp",
                fix_available="Unknown",
                summary="Fake CVE",
                link="https://nvd.nist.gov/vuln/detail/CVE-2026-1001",
            )
        ],
        tip_of_the_day="Use MFA.",
    )
    validated = _validate_digest_grounding(raw_digest, input_items)
    assert len(validated.top_news) == 1
    assert len(validated.serious_cves) == 0


def test_split_message_respects_max_length() -> None:
    long_paragraphs = [f"Paragraph {i}: " + ("security " * 40) for i in range(25)]
    text = "\n\n".join(long_paragraphs)
    chunks = split_message(text, max_length=4096)
    assert len(chunks) > 1
    assert all(len(chunk) <= 4096 for chunk in chunks)
    assert chunks[0].startswith("*[Part 1/")


def test_formatter_contains_all_required_sections() -> None:
    digest = DailyDigest(
        top_news=[
            NewsBrief(
                title="Zero-Day Patched in Gateway",
                summary_line1="Vendor released an emergency patch for active attacks.",
                summary_line2="Admins are urged to upgrade immediately.",
                link="https://thehackernews.com/story1",
                source="The Hacker News",
            )
        ],
        active_threats=[
            ThreatBrief(
                category="Ransomware",
                summary="New Akira campaign targets unpatched edge appliances.",
                link="https://bleepingcomputer.com/story2",
            )
        ],
        serious_cves=[
            CveBrief(
                cve_id="CVE-2026-8888",
                severity="CRITICAL (9.8)",
                product="FooServer",
                fix_available="Yes (patch referenced)",
                summary="Unauthenticated remote code execution flaw.",
                link="https://nvd.nist.gov/vuln/detail/CVE-2026-8888",
            )
        ],
        tip_of_the_day="Turn on automatic OS updates and phishing-resistant MFA.",
    )
    msgs = build_whatsapp_messages(
        digest,
        sources=["The Hacker News", "BleepingComputer", "NVD (CVSS >= 7.0)"],
        now=datetime(2026, 12, 17, 7, 30, tzinfo=timezone.utc),
    )
    assert len(msgs) == 1
    msg = msgs[0]
    assert "🛡️ *Cyber Security Daily Brief*" in msg
    assert "🔥 *Top 5 News*" in msg
    assert "🚨 *Active Threats*" in msg
    assert "🐞 *Serious Bugs (CVEs)*" in msg
    assert "🛠️ *Tip of the Day*" in msg
    assert "_Sources: The Hacker News, BleepingComputer, NVD (CVSS >= 7.0)_" in msg


def test_twilio_sender_normalizes_numbers_and_sends() -> None:
    with patch("sender.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value
        mock_client.messages.create.return_value = SimpleNamespace(sid="SM123456")

        sender = TwilioWhatsAppSender(
            account_sid="AC123",
            auth_token="tok",
            from_number="+14155238886",
            to_number="+919876543210",
            content_sid="",
        )
        sids = sender.send(["Hello brief"])

    assert sids == ["SM123456"]
    mock_client.messages.create.assert_called_once_with(
        from_="whatsapp:+14155238886",
        to="whatsapp:+919876543210",
        body="Hello brief",
    )


def test_twilio_sender_uses_content_sid_when_configured() -> None:
    with patch("sender.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value
        mock_client.messages.create.return_value = SimpleNamespace(sid="SM999")

        sender = TwilioWhatsAppSender(
            account_sid="AC123",
            auth_token="tok",
            from_number="+14155238886",
            to_number="+919876543210",
            content_sid="HX123456",
        )
        sids = sender.send(["Daily brief text"])

    assert sids == ["SM999"]
    mock_client.messages.create.assert_called_once_with(
        from_="whatsapp:+14155238886",
        to="whatsapp:+919876543210",
        content_sid="HX123456",
        content_variables='{"1": "Daily brief text"}',
    )


def test_evolution_sender_posts_expected_payload() -> None:
    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.content = b'{"key": {"id": "EVO123"}}'
    mock_resp.json.return_value = {"key": {"id": "EVO123"}}

    with patch("sender.requests.post", return_value=mock_resp) as mock_post:
        sender = EvolutionWhatsAppSender(
            base_url="http://localhost:8080/",
            api_key="evo-secret",
            instance="cyber-bot",
            to_number="whatsapp:+919876543210",
        )
        ids = sender.send(["Hello Evolution"])

    assert ids == ["EVO123"]
    mock_post.assert_called_once_with(
        "http://localhost:8080/message/sendText/cyber-bot",
        headers={"Content-Type": "application/json", "apikey": "evo-secret"},
        json={"number": "919876543210", "text": "Hello Evolution"},
        timeout=20,
    )


def test_waha_sender_posts_expected_payload() -> None:
    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.content = b'{"id": "WAHA123"}'
    mock_resp.json.return_value = {"id": "WAHA123"}

    with patch("sender.requests.post", return_value=mock_resp) as mock_post:
        sender = WahaWhatsAppSender(
            base_url="http://localhost:3000/",
            api_key="waha-key",
            session="default",
            to_number="whatsapp:+919876543210",
        )
        ids = sender.send(["Hello WAHA"])

    assert ids == ["WAHA123"]
    mock_post.assert_called_once_with(
        "http://localhost:3000/api/sendText",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Api-Key": "waha-key",
        },
        json={"session": "default", "chatId": "919876543210@c.us", "text": "Hello WAHA"},
        timeout=20,
    )


def test_get_whatsapp_sender_switches_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WHATSAPP_PROVIDER", "waha")
    monkeypatch.setenv("WAHA_BASE_URL", "http://localhost:3000")
    monkeypatch.setenv("WHATSAPP_TO", "whatsapp:+919876543210")
    sender = get_whatsapp_sender()
    assert isinstance(sender, WahaWhatsAppSender)

    monkeypatch.setenv("WHATSAPP_PROVIDER", "baileys")
    baileys_sender = get_whatsapp_sender()
    assert isinstance(baileys_sender, BaileysWhatsAppSender)

    monkeypatch.setenv("WHATSAPP_PROVIDER", "meta")
    monkeypatch.setenv("META_WHATSAPP_TOKEN", "meta-tok")
    monkeypatch.setenv("META_PHONE_NUMBER_ID", "123456789")
    meta_sender = get_whatsapp_sender()
    assert isinstance(meta_sender, MetaCloudWhatsAppSender)


def test_meta_cloud_sender_posts_expected_payload() -> None:
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.content = b'{"messages": [{"id": "wamid.123"}]}'
    mock_resp.json.return_value = {"messages": [{"id": "wamid.123"}]}

    with patch("sender.requests.post", return_value=mock_resp) as mock_post:
        sender = MetaCloudWhatsAppSender(
            access_token="meta-tok",
            phone_number_id="987654321",
            to_number="whatsapp:+919876543210",
            api_version="v23.0",
            template_name="",
        )
        ids = sender.send(["Hello Meta"])

    assert ids == ["wamid.123"]
    mock_post.assert_called_once_with(
        "https://graph.facebook.com/v23.0/987654321/messages",
        headers={
            "Authorization": "Bearer meta-tok",
            "Content-Type": "application/json",
        },
        json={
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": "919876543210",
            "type": "text",
            "text": {"preview_url": False, "body": "Hello Meta"},
        },
        timeout=20,
    )


def test_baileys_sender_invokes_node_bridge(tmp_path: Path) -> None:
    fake_script = tmp_path / "send.mjs"
    fake_script.write_text("// stub", encoding="utf-8")
    fake_node = tmp_path / "node.exe"
    fake_node.write_text("", encoding="utf-8")

    mock_proc = SimpleNamespace(returncode=0, stdout='{"ids": ["MSG123"]}\n', stderr="")
    with patch("sender.subprocess.run", return_value=mock_proc) as mock_run:
        sender = BaileysWhatsAppSender(
            to_number="whatsapp:+919876543210",
            node_bin=str(fake_node),
            script_path=str(fake_script),
        )
        ids = sender.send(["Hello Baileys"])

    assert ids == ["MSG123"]
    called_cmd = mock_run.call_args[0][0]
    assert called_cmd[0] == str(fake_node)
    assert called_cmd[1] == str(fake_script)
    assert called_cmd[2] == "919876543210"


def test_summarize_items_with_mocked_gemini_interactions() -> None:
    now = datetime.now(timezone.utc)
    items = [
        NewsItem(
            title="Critical Flaw CVE-2026-5000",
            link="https://nvd.nist.gov/vuln/detail/CVE-2026-5000",
            source="NVD",
            published_at=now,
            summary="Remote code execution in TestApp.",
            item_type="cve",
            cve_id="CVE-2026-5000",
            cvss_score=9.1,
            severity="CRITICAL",
            affected_products=["TestApp"],
            fix_available="Yes (patch referenced)",
        )
    ]
    sample_json = DailyDigest(
        top_news=[],
        active_threats=[],
        serious_cves=[
            CveBrief(
                cve_id="CVE-2026-5000",
                severity="CRITICAL (9.1)",
                product="TestApp",
                fix_available="Yes (patch referenced)",
                summary="Remote code execution vulnerability in TestApp.",
                link="https://nvd.nist.gov/vuln/detail/CVE-2026-5000",
            )
        ],
        tip_of_the_day="Patch TestApp immediately.",
    ).model_dump_json()

    with patch("summarizer.genai.Client") as mock_genai_cls:
        mock_client = mock_genai_cls.return_value
        mock_client.interactions.create.return_value = SimpleNamespace(output_text=sample_json)

        digest = summarize_items(items, api_key="fake-key", model="gemini-4-hydrogen", allow_fallback=False)

    assert len(digest.serious_cves) == 1
    assert digest.serious_cves[0].cve_id == "CVE-2026-5000"
    mock_client.interactions.create.assert_called_once()


def test_end_to_end_dry_run_pipeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "sent.db"))
    monkeypatch.setenv("GEMINI_API_KEY", "")

    now = datetime.now(timezone.utc)
    rss_items = [
        NewsItem(
            title="New Phishing Kit Targets Cloud Accounts",
            link="https://example.com/phish",
            source="The Hacker News",
            published_at=now,
            summary="Attackers use MFA-bypassing reverse proxies.",
            item_type="news",
        )
    ]
    kev_items = [
        NewsItem(
            title="CVE-2026-1234 (Acme Router): Command Injection",
            link="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-1234",
            source="CISA KEV",
            published_at=now,
            summary="Actively exploited flaw. Mitigation/Fix: Apply firmware 3.2.",
            item_type="kev",
            cve_id="CVE-2026-1234",
            severity="Actively Exploited (CISA KEV)",
            affected_products=["Acme Router"],
            fix_available="Apply firmware 3.2",
        )
    ]

    with (
        patch("main.collect_rss_news", return_value=(rss_items, ["The Hacker News"])),
        patch("main.collect_cisa_kev", return_value=(kev_items, True)),
        patch("main.collect_nvd_cves", return_value=([], True)),
    ):
        messages = run_daily_brief(dry_run=True)

    assert len(messages) == 1
    assert "Cyber Security Daily Brief" in messages[0]
    assert "CVE-2026-1234" in messages[0]
