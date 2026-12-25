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
    assert "hunt | xss | dashboard" in text and "labs | setup" in text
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
    assert build_argv("sessions") == ["sessions", "list", "--db", "lasr.db"]
    assert build_argv("eval") == ["xss-eval"]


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


def test_menu_enumerates_all_subcommands():
    import re
    import subprocess
    import sys
    from lasr.home_tui import ITEMS, SECTIONS
    out = subprocess.run([sys.executable, "-m", "lasr.cli", "--help"],
                         capture_output=True, text=True).stdout
    m = re.search(r"\{([a-z0-9,\-]+)\}", out)
    help_cmds = set(m.group(1).split(","))
    menu_cmds = {it.command for it in ITEMS if it.command}
    # tui is this menu itself; xss-scan is the long name of the xss alias item
    assert help_cmds - {"tui", "xss-scan"} <= menu_cmds
    assert "xss-eval" in menu_cmds
    assert [s for s, _ in SECTIONS if s] == [
        "Operate", "Analyze", "Knowledge", "Labs & Benchmarks", "Setup"]


def test_menu_filter_page_and_argv_samples():
    from lasr.home_tui import MenuState, build_argv, render_home, validate
    from lasr.home_tui import ITEMS
    st = MenuState()
    st.set_filter("eval")
    labels = [it.label for it in st.visible()]
    assert "XSS Eval" in labels and "Lab Eval" in labels
    st.set_filter("")
    st.jump(10**6)
    assert st.selected == "quit"
    st.page(-1, 10)
    assert st.selected != "quit"
    lines = "\n".join(render_home(MenuState(), height=24))
    assert "[Operate]" in lines and "Hunt" in lines
    assert build_argv("coverage", values={"run_id": "r1"}) == [
        "coverage", "--db", "lasr.db", "--run-id", "r1"]
    assert build_argv("waf-live", values={"url": "http://x/"}) == [
        "waf-live", "--url", "http://x/"]
    assert build_argv("skills", values={"sub": "show", "name": "xss"}) == [
        "skills", "show", "xss"]
    assert build_argv("eval", values={"baseline": "b.json"}) == [
        "xss-eval", "--baseline", "b.json"]
    assert build_argv("provider") == ["provider", "list"]
    sessions = next(it for it in ITEMS if it.key == "sessions")
    assert validate(sessions, {"sub": "show", "run_id": ""})
    assert not validate(sessions, {"sub": "list", "run_id": ""})


def test_progressive_disclosure_first_screen():
    st = MenuState()
    lines = render_home(st, height=24)
    text = "\n".join(lines)
    assert len(lines) <= 24
    for label in ("1 Hunt", "2 XSS Scan", "3 Dashboard", "4 Status",
                  "+ Analyze (11)", "+ Knowledge (4)",
                  "+ Labs & Benchmarks (16)", "+ Setup (6)", "Quit"):
        assert label in text
    # collapsed items are not on the first screen
    assert "XSS Eval" not in text and "Coverage" not in text
    assert "Skills" not in text and "Vault" not in text


def test_expand_collapse_one_section_at_a_time():
    st = MenuState()
    assert st.expand("Labs & Benchmarks")
    assert st.selected == "section:Labs & Benchmarks"
    text = "\n".join(render_home(st, height=60))
    assert "XSS Eval" in text and "- Labs & Benchmarks (16)" in text
    st.move(1)
    assert st.selected == "lab"
    assert st.expand("Analyze")  # collapses Labs
    assert st.expanded == "Analyze"
    text = "\n".join(render_home(st, height=60))
    assert "Coverage" in text and "XSS Eval" not in text
    assert st.collapse()
    assert st.selected == "section:Analyze"
    assert not st.collapse()


def test_filter_searches_collapsed_sections_with_labels():
    st = MenuState()
    st.set_filter("eval")
    labels = [it.label for it in st.visible()]
    assert "XSS Eval" in labels  # inside collapsed Labs
    text = "\n".join(render_home(st, height=24))
    assert "XSS Eval" in text and "[Labs & Benchmarks]" in text
    st.set_filter("vault")
    assert [it.label for it in st.visible()] == ["Vault"]
    assert "[Setup]" in "\n".join(render_home(st, height=24))


def test_hotkeys_jump_to_operate_primaries():
    st = MenuState()
    assert st.hotkey(2) and st.selected == "xss"
    assert st.hotkey(4) and st.selected == "status"
    assert st.hotkey(1) and st.selected == "hunt"
    assert not st.hotkey(9)
