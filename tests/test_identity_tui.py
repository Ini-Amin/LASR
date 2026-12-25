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
    assert "hunt engine" in text and "XSS lane" in text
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
    assert build_argv("dashboard") == ["dashboard"]
    assert build_argv("status") == ["sessions", "list"]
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
