"""
Unit tests for the winpeas NetExec module — parser/triage logic only.

Delivery (SMB/WinRM) touches the network and a live target, so it isn't covered
here; the risk lives in _parse_findings / _segments / _title and the
ADMINONLY / SUPPRESS / cap filters, which these tests exercise against synthetic
winPEAS-style ANSI output.

Run:  pytest -q
The nxc package is stubbed, so these run without NetExec installed.
By default the module is loaded from ../winpeas.py; override with WINPEAS_PATH.
"""

import enum
import importlib.util
import os
import sys
import types

import pytest

# --- stub nxc.helpers.misc.CATEGORY so the module imports without NetExec -----
_misc = types.ModuleType("nxc.helpers.misc")


class CATEGORY(enum.Enum):
    ENUMERATION = "Enumeration"
    CREDENTIAL_DUMPING = "Credential Dumping"
    PRIVILEGE_ESCALATION = "Privilege Escalation"


_misc.CATEGORY = CATEGORY
sys.modules.setdefault("nxc", types.ModuleType("nxc"))
sys.modules.setdefault("nxc.helpers", types.ModuleType("nxc.helpers"))
sys.modules["nxc.helpers.misc"] = _misc


# --- load winpeas.py by path --------------------------------------------------
def _load_module():
    candidates = [
        os.environ.get("WINPEAS_PATH"),
        os.path.join(os.path.dirname(__file__), "..", "winpeas.py"),
        os.path.join(os.path.dirname(__file__), "winpeas.py"),
    ]
    for path in candidates:
        if path and os.path.exists(path):
            spec = importlib.util.spec_from_file_location("winpeas", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("winpeas.py not found (set WINPEAS_PATH)")


winpeas = _load_module()


# --- fakes --------------------------------------------------------------------
class FakeLog:
    def __init__(self):
        self.calls = []  # list of (level, text)

    def _rec(self, level):
        def inner(msg=""):
            self.calls.append((level, str(msg)))
        return inner

    def __getattr__(self, name):
        # display / success / highlight / fail / debug / info ...
        return self._rec(name)

    # convenience
    def texts(self, *levels):
        return [t for lvl, t in self.calls if not levels or lvl in levels]

    def joined(self, *levels):
        return "\n".join(self.texts(*levels))


class FakeContext:
    def __init__(self):
        self.log = FakeLog()


def R(text):
    """Wrap text as a winPEAS red (1;31) SGR line."""
    return f"\x1b[1;31m{text}\x1b[0m"


def make_module(**opts):
    m = winpeas.NXCModule()
    m.options(FakeContext(), opts)
    return m


# ------------------------------------------------------------------ options
def test_options_defaults():
    m = make_module()
    assert m.share == "C$"
    assert m.tmp_share == "\\Windows\\Temp\\"
    assert m.category is winpeas.CATEGORY.PRIVILEGE_ESCALATION
    assert m.cap == 8
    assert m.adminonly is True
    assert "Listening Ports" in m.suppress


def test_options_rpath_drive_is_honored():
    m = make_module(RPATH="D:\\stage\\peas")
    assert m.share == "D$"
    assert m.tmp_share == "\\stage\\peas\\"


def test_options_booleans_parse_loosely():
    m = make_module(CLEANUP="False", ADMINONLY="false")
    assert m.cleanup is False
    assert m.adminonly is False


# ------------------------------------------------------------------ _segments
def test_segments_splits_color_runs_in_order():
    m = make_module()
    segs = m._segments("\x1b[1;31mred\x1b[0m plain \x1b[1;32mgreen")
    assert segs == [("1;31", "red"), ("0", " plain "), ("1;32", "green")]


# ------------------------------------------------------------------ _title
def test_title_strips_box_and_ttp():
    m = make_module()
    assert m._title("════╣ Basic System Information") == "Basic System Information"
    assert m._title("══╣ Checking AlwaysInstallElevated (T1548.002)") == "Checking AlwaysInstallElevated"


# ------------------------------------------------------------------ tiers
# A realistic-ish winPEAS fragment: junk+banner before the first section header,
# then ALERT / HIGHLIGHT / summary / ACLs / suppressed section / end banner.
RAW_TIERS = "\n".join([
    "\x1b[1;33mADVISORY: winpeas should be used for authorized testing\x1b[0m",  # pre-start junk
    "Do you like PEASS?",                                   # banner, pre-start
    "\x1b[1;34m  Indicates links to hacktricks\x1b[0m",     # legend -> starts (continue)
    "════════╣ System Information",                          # section header
    R("[!] AlwaysInstallElevated set to 1 in HKCU and HKLM"),  # ALERT (has [!])
    R("  No AV was detected!!!"),                            # HIGHLIGHT (phrase)
    "\x1b[1;32m  OS Build: 17763 (not red)\x1b[0m",          # green -> ignored
    "════════╣ Interesting Services",                        # section header
    R("  Possible privesc via scheduled task maintenance"),  # SUMMARY (plain red)
    R("  C:\\svc\\app.exe  Everyone [AllowFullControl]"),    # SUMMARY (low-priv ACL, kept)
    R("  C:\\Windows\\sys  BUILTIN\\Administrators [AllowFullControl]"),  # admin-only ACL -> dropped
    "════════╣ Listening Ports",                             # section header (suppressed)
    R("  0.0.0.0:445  listening"),                           # counted, section suppressed
    "@hacktricks",                                           # end banner -> ignored
    "═══════════════════════════",                           # pure border -> ignored
])


def test_parse_tiers_classifies_correctly():
    m = make_module()
    ctx = FakeContext()
    m._parse_findings(ctx, RAW_TIERS)

    success = ctx.log.joined("success")
    highlight = ctx.log.joined("highlight")
    display = ctx.log.joined("display")

    # ALERT tier
    assert "1 actionable ALERT" in success
    assert "AlwaysInstallElevated set to 1" in highlight

    # HIGHLIGHT tier
    assert "1 high-signal HIGHLIGHT" in success
    assert "No AV was detected" in highlight

    # SUMMARY tier: plain red + low-priv ACL kept
    assert "Possible privesc via scheduled task" in highlight
    assert "Everyone [AllowFullControl]" in highlight

    # ADMINONLY: admin/SYSTEM-only ACL dropped from summary
    assert "Administrators [AllowFullControl]" not in highlight

    # green line never shows up
    assert "not red" not in highlight

    # section header names resolved
    assert "Interesting Services" in display

    # suppressed section shows count only, not its lines
    assert "Listening Ports" in display and "[suppressed]" in display
    assert "0.0.0.0:445" not in highlight


def test_suppress_can_be_disabled():
    m = make_module(SUPPRESS="")
    ctx = FakeContext()
    m._parse_findings(ctx, RAW_TIERS)
    assert "0.0.0.0:445" in ctx.log.joined("highlight")


def test_adminonly_false_keeps_admin_acls():
    m = make_module(ADMINONLY="false")
    ctx = FakeContext()
    m._parse_findings(ctx, RAW_TIERS)
    assert "Administrators [AllowFullControl]" in ctx.log.joined("highlight")


# ------------------------------------------------------------------ cap
def test_cap_limits_lines_per_section():
    lines = ["════╣ Big Section"] + [R(f"  red finding number {i}") for i in range(5)]
    m = make_module(MAXPERSEC="3", SUPPRESS="")
    ctx = FakeContext()
    m._parse_findings(ctx, "\n".join(lines))
    display = ctx.log.joined("display")
    highlight = ctx.log.joined("highlight")
    # only 3 shown, overflow note for the remaining 2
    assert "... +2 (see raw log)" in display
    assert highlight.count("red finding number") == 3


def test_duplicate_lines_are_counted():
    lines = ["════╣ Dup Section", R("  same red line"), R("  same red line")]
    m = make_module(SUPPRESS="")
    ctx = FakeContext()
    m._parse_findings(ctx, "\n".join(lines))
    assert "(x2)" in ctx.log.joined("highlight")


# ------------------------------------------------------------------ empty
def test_no_red_findings_message():
    raw = "\n".join([
        "════╣ System Information",
        "\x1b[1;32m  everything green here\x1b[0m",
    ])
    m = make_module()
    ctx = FakeContext()
    m._parse_findings(ctx, raw)
    assert "No red findings" in ctx.log.joined("display")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
