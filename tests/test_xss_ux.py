import argparse
from lasr.xss_ux import expand_preset, summary_card

def ns(preset):
    return argparse.Namespace(preset=preset, stored=False, api_stored=False,
        graphql_stored=False, upload=False, headers=False,
        hidden_params=False, path_append=False, rate=5.0, dom_tabs=4,
        register=False, blind=False)

def test_quick_plants_nothing():
    a=ns("quick")
    lines=expand_preset(a)
    assert not a.stored and lines

def test_deep_enables_planting_not_register_blind():
    a=ns("deep")
    lines=expand_preset(a)
    assert a.stored and a.api_stored and a.graphql_stored and a.upload
    assert not a.register and not a.blind
    assert any("WARNING" in x for x in lines)

def test_bounty_conservative():
    a=ns("bounty")
    expand_preset(a)
    assert a.rate==2.0 and a.dom_tabs==2

def test_summary_card():
    card=summary_card({"stats":{"confirmed":1,"suspect":0,"reflected":2,
        "requests":10,"browser_confirms":3},
        "confirmed":[{"type":"dom","parameter":"q","url":"http://x/",
        "screenshot":"s.png"}]}, "r.json", "r.md")
    assert "CONFIRMED dom q" in card and "s.png" in card
