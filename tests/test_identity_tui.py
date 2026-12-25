import threading
import time

from lasr import __version__
from lasr.home_tui import (MenuState, build_argv, provider_status,
                           render_home, render_preset_picker)
from lasr.identity import banner, compact_header, use_color
from lasr.xss_tui import TuiState


def test_banner_identity_whole_product():
    text = banner(color=False)
    assert "LASR" in text and __version__ in text
    assert "evidence-verified hackbot runtime" in text
    assert "hunt | xss | dashboard" in text
    assert "labs" not in text and "analyze" not in text
    assert all(len(line) <= 80 for line in text.splitlines())
    assert "\033[" not in text
    assert "\033[" in banner(color=True)


def test_no_color_env(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")

    class TTY:
        def isatty(self):
            return True
    assert use_color(TTY()) is False


def test_compact_header():
    assert compact_header("XSS lane").startswith(f"LASR v{__version__} XSS lane")


def test_menu_navigation_wraps():
    st = MenuState()
    assert st.selected == "hunt"
    st.move(1)
    assert st.selected == "xss"
    st.move(-2)
    assert st.selected == "quit"
    lines = "\n".join(render_home(st))
    assert "Hunt" in lines and "XSS Scan" in lines and "Dashboard" in lines


def test_preset_picker_and_argv():
    st = MenuState()
    assert st.preset == "bounty"
    st.move_preset(1)
    assert st.preset == "quick"
    assert "preset:" in "\n".join(render_preset_picker(st, "http://x/"))
    assert build_argv("xss", target="http://x/", preset="deep") == [
        "xss", "http://x/", "--preset", "deep", "--tui"]
    assert build_argv("hunt", target="http://x/", goal="g", scope="x") == [
        "hunt", "--target", "http://x/", "--goal", "g", "--scope", "x"]
    assert build_argv("dashboard") == ["dashboard", "--db", "lasr.db"]
    assert build_argv("status") == ["status"]
    assert build_argv("xss-gui", values={"report": "r.json"}) == [
        "xss-gui", "--report", "r.json"]
    assert build_argv("steer") == ["steer", "pending", "--db", "lasr.db"]


def test_provider_status_no_secret(monkeypatch):
    monkeypatch.setattr(
        "lasr.providers.ProviderStore.default_profile", lambda self: None)
    status = provider_status({"LASR_LLM_API_KEY": "sekret",
                              "LASR_LLM_MODEL": "m1"})
    assert status == "provider=env model=m1"
    assert "sekret" not in status
    assert "lasr init" in provider_status({})


def test_finding_detail_and_selection():
    st = TuiState(target="http://x/")
    st.apply({"kind": "finding", "finding": {
        "status": "confirmed", "type": "dom", "parameter": "q",
        "url": "http://x/#/search?q=", "payload_name": "dom-img-onerror",
        "signals": {"dialog": True, "console": True},
        "screenshot": "proof.png", "nonce": "n1"}})
    detail = "\n".join(st.finding_detail_lines())
    assert "dom-img-onerror" in detail and "proof.png" in detail
    assert "dialog=True" in detail
    st.move_selection(5)
    assert st.selected == 0
    assert "pause" in "\n".join(st.help_lines())


def test_pause_gate_blocks_apply_until_resume():
    st = TuiState()
    st.toggle_pause()
    done = []
    t = threading.Thread(
        target=lambda: (st.apply({"kind": "log", "message": "x"}),
                        done.append(True)))
    t.start()
    time.sleep(0.35)
    assert done == []
    st.toggle_pause()
    t.join(timeout=2)
    assert done == [True]


def test_menu_is_curated_subset_of_help():
    import re
    import subprocess
    import sys
    from lasr.home_tui import ITEMS, SECTIONS
    out = subprocess.run([sys.executable, "-m", "lasr.cli", "--help"],
                         capture_output=True, text=True).stdout
    m = re.search(r"\{([a-z0-9,\-]+)\}", out)
    help_cmds = set(m.group(1).split(",")) | {"xss"}
    menu_cmds = {it.command for it in ITEMS if it.command}
    # curated core only; every menu command is a real CLI subcommand,
    # the rest stay shell-only and are not in the TUI menu
    assert menu_cmds <= help_cmds
    assert menu_cmds == {"hunt", "xss", "xss-gui", "dashboard",
                         "steer", "status"}
    assert [s for s, _ in SECTIONS if s] == ["Operate"]


def test_menu_filter_and_argv_samples():
    from lasr.home_tui import ITEMS, MenuState, render_home, validate
    st = MenuState()
    st.set_filter("xss")
    assert [it.label for it in st.visible()] == ["XSS Scan", "XSS Report GUI"]
    st.set_filter("eval")
    assert st.visible() == []
    assert "no match" in "\n".join(render_home(st))
    st.set_filter("")
    st.jump(10**6)
    assert st.selected == "quit"
    steer = next(it for it in ITEMS if it.key == "steer")
    assert validate(steer, {"sub": "approve", "text": ""})
    assert not validate(steer, {"sub": "pending", "text": ""})


def test_first_screen_core_only():
    st = MenuState()
    lines = render_home(st, height=24)
    text = "\n".join(lines)
    assert len(lines) <= 24
    for label in ("1 Hunt", "2 XSS Scan", "3 XSS Report GUI",
                  "4 Dashboard", "5 Steer / Approvals", "6 Status", "Quit"):
        assert label in text
    for gone in ("Analyze", "Knowledge", "Labs", "Setup", "XSS Eval",
                 "Coverage", "Skills", "Vault", "expand"):
        assert gone not in text
    assert "hunt | xss | dashboard" in text


def test_hotkeys_jump_to_core_items():
    st = MenuState()
    assert st.hotkey(2) and st.selected == "xss"
    assert st.hotkey(3) and st.selected == "xss-gui"
    assert st.hotkey(5) and st.selected == "steer"
    assert st.hotkey(6) and st.selected == "status"
    assert st.hotkey(1) and st.selected == "hunt"
    assert not st.hotkey(7)
    assert not st.hotkey(9)
