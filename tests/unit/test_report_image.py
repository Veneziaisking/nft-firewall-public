"""Unit tests for PNG report rendering."""
import sys
import stat
from types import SimpleNamespace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))

from utils import report_image
from utils.report_image import render_report_png
import main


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


def test_render_report_png_can_use_shared_runtime_directory(tmp_path):
    result = render_report_png(_sample_report(), temp_dir=tmp_path, output_mode=0o640)

    assert result.parent == tmp_path
    assert result.name.startswith("nft-firewall-report-")
    assert result.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert stat.S_IMODE(result.stat().st_mode) == 0o640


def test_direct_cli_rejects_image_without_managed_runtime(monkeypatch):
    monkeypatch.delenv("NFT_FIREWALL_REPORT_DIR", raising=False)
    monkeypatch.setattr(
        main,
        "_die",
        lambda message: (_ for _ in ()).throw(RuntimeError(message)),
    )

    with pytest.raises(RuntimeError, match="managed daily-report service"):
        main._cmd_firewall_report(
            SimpleNamespace(weekly=True, image=True, image_theme="dark")
        )


def test_spoofed_report_runtime_is_rejected_before_side_effects(monkeypatch):
    calls = []
    monkeypatch.setenv("NFT_FIREWALL_REPORT_DIR", "/tmp/spoofed-report-dir")
    monkeypatch.setattr(
        main,
        "_die",
        lambda message: (_ for _ in ()).throw(RuntimeError(message)),
    )
    monkeypatch.setattr(
        main,
        "_config_path_for_daemon",
        lambda: calls.append("config") or Path("/unused"),
    )

    with pytest.raises(RuntimeError, match="managed daily-report service"):
        main._cmd_firewall_report(
            SimpleNamespace(weekly=True, image=True, image_theme="dark")
        )

    assert calls == []


def test_report_image_acl_grants_only_configured_keybase_user(monkeypatch, tmp_path):
    from utils import keybase

    image = tmp_path / "report.png"
    image.write_bytes(b"PNG")
    cfg = keybase.configparser.ConfigParser()
    cfg["keybase"] = {"linux_user": "nuc"}
    monkeypatch.setattr(keybase, "_load_config", lambda: cfg)
    monkeypatch.setattr(keybase, "_detect_linux_user", lambda _cfg: "nuc")
    monkeypatch.setattr(main.pwd, "getpwnam", lambda _user: SimpleNamespace(pw_uid=1000))
    calls = []
    monkeypatch.setattr(
        main.subprocess,
        "run",
        lambda cmd, **_kw: calls.append(cmd)
        or SimpleNamespace(returncode=0, stderr=""),
    )

    main._grant_report_image_access(tmp_path, image)

    assert calls == [
        ["/usr/bin/setfacl", "--no-mask", "--modify", "user:nuc:--x", str(tmp_path)],
        ["/usr/bin/setfacl", "--no-mask", "--modify", "user:nuc:r--", str(image)],
    ]


def test_report_image_acl_failure_is_fatal(monkeypatch, tmp_path):
    from utils import keybase

    image = tmp_path / "report.png"
    image.write_bytes(b"PNG")
    cfg = keybase.configparser.ConfigParser()
    cfg["keybase"] = {"linux_user": "nuc"}
    monkeypatch.setattr(keybase, "_load_config", lambda: cfg)
    monkeypatch.setattr(keybase, "_detect_linux_user", lambda _cfg: "nuc")
    monkeypatch.setattr(main.pwd, "getpwnam", lambda _user: SimpleNamespace(pw_uid=1000))
    monkeypatch.setattr(
        main.subprocess,
        "run",
        lambda _cmd, **_kw: SimpleNamespace(returncode=1, stderr="denied"),
    )

    with pytest.raises(RuntimeError, match="grant Keybase report access"):
        main._grant_report_image_access(tmp_path, image)


def test_report_image_acl_rejects_missing_explicit_user(monkeypatch, tmp_path):
    from utils import keybase

    image = tmp_path / "report.png"
    image.write_bytes(b"PNG")
    cfg = keybase.configparser.ConfigParser()
    cfg["keybase"] = {"team": "ops"}
    monkeypatch.setattr(keybase, "_load_config", lambda: cfg)
    calls = []
    monkeypatch.setattr(
        main.subprocess,
        "run",
        lambda cmd, **_kw: calls.append(cmd),
    )

    with pytest.raises(RuntimeError, match="explicit keybase.linux_user"):
        main._grant_report_image_access(tmp_path, image)

    assert calls == []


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
        "  🛰️ `9999/tcp`  VPN",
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
