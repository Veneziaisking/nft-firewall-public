"""Unit tests for PNG report rendering."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))

from utils import report_image
from utils.report_image import render_report_png


def _sample_report() -> str:
    return "\n".join([
        "☀️ *Good Morning — Firewall Brief*",
        "`Mon, 15 Jun · 08:00`",
        "",
        "🟢 *HEALTHY*",
        "",
        "🌐 *Network*",
        "• VPN: 🟢 `203.0.113.10`",
        "• Handshake: 🟢 42s ago",
        "",
        "🐳 *Docker*",
        "• Runtime: 🟢 2 running",
        "• Exposed ports:",
        "  🛰️ `443/tcp`  VPN — HTTPS",
    ])


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_render_report_png_creates_png_file(tmp_path, theme):
    report = "\n".join([
        "☀️ *Good Morning — Firewall Brief*",
        "`Mon, 15 Jun · 08:00`",
        "",
        "🟢 *HEALTHY*",
        "",
        "🌐 *Network*",
        "• VPN: 🟢 `203.0.113.10`",
        "• Handshake: 🟢 42s ago",
    ])
    output = tmp_path / f"report-{theme}.png"

    result = render_report_png(report, output_path=output, theme=theme)

    assert result == output
    assert output.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert output.stat().st_size > 1000
    assert output.stat().st_mode & 0o044 == 0o044


def test_render_report_png_rejects_unknown_theme(tmp_path):
    with pytest.raises(ValueError, match="Unsupported image report theme"):
        render_report_png(_sample_report(), output_path=tmp_path / "bad.png", theme="sepia")


def test_port_rows_drop_redundant_scope_suffix():
    parsed = report_image._parse_report("\n".join([
        "🐳 *Docker*",
        "  🏠 `58473/tcp`  LAN — SSH from LAN",
        "  🛰️ `64279/tcp`  VPN — Torrent",
    ]))

    rows = report_image._port_rows(parsed)

    assert rows[0].scope == "LAN"
    assert rows[0].service == "SSH"
    assert rows[1].scope == "VPN"
    assert rows[1].service == "Torrent"


def test_system_stats_use_clean_disk_label():
    parsed = report_image._parse_report("\n".join([
        "🖥️ *System*",
        "• CPU: 0.20, 0.50, 0.90",
        "• RAM: 4.8GB / 62.5GB",
        "• Disk: / is 6% full",
    ]))

    stats = report_image._system_stats(parsed)

    assert stats.disk_percent == 6
    assert stats.disk_label == "Root used"
    assert stats.disk_ratio == pytest.approx(0.06)


def test_port_rows_treat_bare_scope_as_scope():
    parsed = report_image._parse_report("\n".join([
        "🐳 *Docker*",
        "  🛰️ `56543/tcp`  VPN",
        "  🌍 `8080/tcp`  public",
    ]))

    rows = report_image._port_rows(parsed)

    assert (rows[0].scope, rows[0].service) == ("VPN", "—")
    assert (rows[1].scope, rows[1].service) == ("public", "—")


def test_brief_title_and_weekly_items():
    daily = report_image._parse_report(_sample_report())
    weekly = report_image._parse_report(_sample_report() + "\n\n📊 *Weekly Auto-Blocks*\n    ➡️  This week: *3*  Last week: 1")

    assert report_image._brief_title(daily) == "Daily Security Brief"
    assert report_image._brief_title(weekly) == "Weekly Security Brief"
    assert report_image._weekly_items(weekly) == ["This week: 3 · Last week: 1"]


def test_bad_items_are_tracked_for_red_dots():
    parsed = report_image._parse_report("\n".join([
        "🔒 *Security*",
        "• Killswitch: 🔴 MISSING",
        "• NFT rules: 🟢 Intact",
        "⚙️ *Daemons*",
        "• 🔴 Listener",
        "• 🟢 Watchdog",
    ]))

    security = parsed.sections["Security"]
    daemons = parsed.sections["Daemons"]
    assert [item in parsed.bad_items for item in security] == [True, False]
    assert [item in parsed.bad_items for item in daemons] == [True, False]


def test_port_rows_carry_online_status():
    parsed = report_image._parse_report("\n".join([
        "🐳 *Docker*",
        "  🛰️ `80/tcp`  🟢 VPN — HTTP",
        "  🛰️ `32400/tcp`  🔴 VPN — Plex",
        "  🛰️ `9000/tcp`  VPN — Legacy",
    ]))

    rows = report_image._port_rows(parsed)

    assert [(r.port, r.scope, r.service, r.online) for r in rows] == [
        ("80/tcp", "VPN", "HTTP", True),
        ("32400/tcp", "VPN", "Plex", False),
        ("9000/tcp", "VPN", "Legacy", None),
    ]


def test_port_rows_sorted_online_offline_unknown():
    parsed = report_image._parse_report("\n".join([
        "🐳 *Docker*",
        "  🛰️ `1/tcp`  VPN — Unknown A",
        "  🛰️ `2/tcp`  🔴 VPN — Down A",
        "  🛰️ `3/tcp`  🟢 VPN — Up A",
        "  🛰️ `4/tcp`  🔴 VPN — Down B",
        "  🛰️ `5/tcp`  🟢 VPN — Up B",
    ]))

    assert [r.port for r in report_image._port_rows(parsed)] == [
        "3/tcp", "5/tcp", "2/tcp", "4/tcp", "1/tcp",
    ]
