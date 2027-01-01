from falcon_core.events import JsonlEventStore, SecurityEvent
from falcon_core.shield_framework import ShieldContext, ShieldManager
from falcon_core.shield_modules import build_default_manager
from falcon_core.shields import SHIELDS


def test_default_manager_registers_all_30_shields():
    manager = build_default_manager()
    assert manager.count == 30
    assert [shield.number for shield, _status in manager.inventory()] == list(range(1, 31))


def test_unimplemented_shield_is_explicit_not_fake_detection():
    result = build_default_manager().run(6)
    assert result.execution_status == "not_implemented"
    assert not result.findings


def test_process_shield_uses_supplied_inventory_without_platform_access():
    inventory = [{"pid": 10, "name": "example.exe"}]
    result = build_default_manager().run(1, ShieldContext({"process_inventory": inventory}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["process_count"] == 1


def test_persistence_shield_reports_inventory_without_changing_it():
    entries = [{"kind": "registry", "name": "Example", "location": "HKCU Run"}]
    result = build_default_manager().run(20, ShieldContext({"startup_entries": entries}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["entry_count"] == 1


def test_behavior_shield_uses_explainable_evidence():
    result = build_default_manager().run(21, ShieldContext({"evidence": ["unsigned_binary"]}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["score"] == 10
    assert "not a malware verdict" in result.findings[0].summary


def test_blackbox_reads_shared_event_store(tmp_path):
    store = JsonlEventStore(tmp_path / "events.jsonl")
    store.append(SecurityEvent("test", "pytest", "test event"))
    result = build_default_manager().run(28, ShieldContext({"event_store": store}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["event_count"] == 1


def test_unknown_shield_number_is_rejected():
    manager = build_default_manager()
    try:
        manager.run(31)
    except KeyError:
        pass
    else:
        raise AssertionError("Unknown shield number should be rejected.")
