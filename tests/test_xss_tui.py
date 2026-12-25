from lasr.xss_tui import TuiState, run_tui

def test_state_reducer_fake_events():
    st = TuiState(target="http://x/", preset="bounty", scope="x", rate=2)
    st.apply({"kind": "lane", "lane": "dom", "state": "running"})
    st.apply({"kind": "stats", "stats": {"pages": 3, "confirmed": 1}})
    st.apply({"kind": "finding", "finding": {"status": "confirmed",
              "type": "dom", "parameter": "q", "url": "http://x/"}})
    st.apply({"kind": "done"})
    lines = "\n".join(st.render_lines())
    assert "[x] dom" in lines
    assert "CONFIRMED=1" in lines
    assert "confirmed dom q" in lines

def test_non_tty_fallback(capsys):
    assert run_tui(TuiState(), lambda: 42) == 42
    assert "not a tty" in capsys.readouterr().out
