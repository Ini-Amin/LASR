import json

from lasr.engine import tool_result_for_context
from lasr.output_store import bound_and_store, bound_text, load_spill


def test_bound_text_head_tail_and_short_pass_through():
    short = bound_text("abc", head=10, tail=5)
    assert short["text"] == "abc" and short["truncated"] is False
    long = bound_text("A" * 100 + "B" * 50, head=40, tail=20)
    assert long["truncated"] is True and long["total_chars"] == 150
    assert long["text"].startswith("A" * 40) and long["text"].endswith("B" * 20)


def test_bound_and_store_is_atomic_mode_600_and_confined(tmp_path):
    root = tmp_path / "spill"
    text = "HEAD-" + "x" * 5000 + "-TAIL"
    info = bound_and_store(text, root, key="http_request", head=100, tail=40)
    assert info["truncated"] is True
    assert info["total_chars"] == len(text)
    assert info["text"].startswith("HEAD-") and info["text"].endswith("-TAIL")
    path = root / info["spill_path"].rsplit("/", 1)[-1]
    assert (path.stat().st_mode & 0o777) == 0o600
    assert load_spill(path, spill_dir=root, max_chars=10_000) == text
    # Repeat writes are idempotent by digest.
    again = bound_and_store(text, root, key="http_request", head=100, tail=40)
    assert again["spill_path"] == info["spill_path"]
    try:
        load_spill(tmp_path / "outside.txt", spill_dir=root)
        assert False, "expected confinement error"
    except ValueError:
        pass


def test_tool_result_for_context_spills_large_result(tmp_path):
    result = {"_untrusted": True, "tool": "http_request",
              "body": "SECRET-BODY-" + "z" * 9000 + "-END"}
    text = tool_result_for_context(result, 4000, tool="http_request",
                                   spill_dir=tmp_path / "spill")
    assert "[untrusted tool result: nonce=" in text
    assert "full output in spill-" in text
    assert len(text) < 4200
    files = list((tmp_path / "spill").glob("spill-*.txt"))
    assert files and "SECRET-BODY-" in files[0].read_text(encoding="utf-8")


def test_tool_result_for_context_without_spill_dir_keeps_legacy_truncation():
    result = {"body": "x" * 9000}
    text = tool_result_for_context(result, 1000, tool="http_request")
    assert "truncated" in text.lower() and len(text) <= 1100
