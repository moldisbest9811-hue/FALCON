from falcon_core.events import JsonlEventStore, SecurityEvent
from falcon_core.intelligence import assess
from falcon_core.shields import SHIELDS, ShieldStatus, get_shield, shields_by_domain
from falcon_core.windows import build_process_ancestry


def test_registry_has_30_unique_shields():
    assert len(SHIELDS) == 30
    assert [item.number for item in SHIELDS] == list(range(1, 31))
    assert len({item.name for item in SHIELDS}) == 30


def test_registry_marks_incomplete_features_as_partial():
    assert get_shield(6).status is ShieldStatus.PARTIAL
    assert get_shield(7).status is ShieldStatus.PARTIAL
    assert get_shield(1).status is ShieldStatus.PARTIAL
    assert set(shields_by_domain()) == {"system", "malware", "network", "identity", "behavior", "recovery"}


def test_risk_assessment_is_explainable_and_capped():
    result = assess(["known_malicious_hash", "decoy_resource_access", "unknown_signal"])
    assert result.score == 100
    assert result.level == "high"
    assert len(result.explanations) == 2
    assert "unknown_signal" not in result.matched_indicators


def test_unknown_evidence_is_informational():
    result = assess(["unrecognized"])
    assert result.score == 0
    assert result.level == "informational"


def test_event_store_round_trip(tmp_path):
    store = JsonlEventStore(tmp_path / "logs" / "events.jsonl")
    event = SecurityEvent("test.event", "pytest", "test event", {"value": 7})
    store.append(event)
    records = store.read_all()
    assert len(records) == 1
    assert records[0]["event_type"] == "test.event"
    assert records[0]["details"]["value"] == 7


def test_process_ancestry_is_bounded_and_stops_on_cycle():
    inventory = [
        {"pid": 10, "ppid": 11, "name": "child"},
        {"pid": 11, "ppid": 10, "name": "parent"},
    ]
    chain = build_process_ancestry(10, inventory, max_depth=5)
    assert [item["pid"] for item in chain] == [10, 11]
