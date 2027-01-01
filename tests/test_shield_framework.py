from falcon_core.events import JsonlEventStore, SecurityEvent
from falcon_core.network import parse_arp_table, summarize_connection_patterns
from falcon_core.shield_framework import ShieldContext
from falcon_core.shield_modules import build_default_manager
from falcon_core.system import collect_process_memory

def test_default_manager_registers_all_30_shields():
    manager = build_default_manager()
    assert manager.count == 30
    assert [s.number for s, _ in manager.inventory()] == list(range(1, 31))

def test_advanced_shield_requires_evidence_instead_of_claiming_clean():
    result = build_default_manager().run(6)
    assert result.execution_status == "needs_input"
    assert not result.findings

def test_process_shield_uses_supplied_inventory_without_platform_access():
    result = build_default_manager().run(1, ShieldContext({"process_inventory": [{"pid": 10}]}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["process_count"] == 1

def test_persistence_shield_reports_inventory_without_changing_it():
    result = build_default_manager().run(20, ShieldContext({"startup_entries": [{"name": "Example"}]}))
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
    try: build_default_manager().run(31)
    except KeyError: pass
    else: raise AssertionError("Unknown shield number should be rejected.")

def test_arp_parser_only_returns_valid_ipv4_neighbor_rows():
    sample = """Interface: 192.168.1.10 --- 0x8
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  999.1.1.1             aa-bb-cc-dd-ee-00     dynamic
  192.168.1.2           invalid               dynamic
"""
    assert parse_arp_table(sample) == [
        {"ip_address": "192.168.1.1", "mac_address": "aa-bb-cc-dd-ee-ff", "type": "dynamic"}]

def test_connection_summary_is_descriptive_and_groups_by_pid():
    rows = [
        {"pid": 10, "remote_address": "203.0.113.1", "remote_port": 443},
        {"pid": 10, "remote_address": "203.0.113.2", "remote_port": 443},
        {"pid": 20, "remote_address": None, "remote_port": None},
    ]
    assert summarize_connection_patterns(rows) == {
        "connection_count": 3, "remote_endpoint_count": 2,
        "process_count_with_remote_connections": 1,
        "highest_remote_endpoint_count_for_one_process": 2}

def test_network_shields_use_supplied_read_only_inventory():
    manager = build_default_manager()
    context = ShieldContext({
        "firewall_profiles": [{"Name": "Domain", "Enabled": True}],
        "dns_cache": [{"Entry": "example.test"}],
        "network_connections": [{"pid": 12, "remote_address": "203.0.113.4", "remote_port": 443}],
        "local_devices": [{"ip_address": "192.168.1.1"}],
    })
    for number in (11, 12, 13, 15):
        result = manager.run(number, context)
        assert result.execution_status == "completed"
        assert result.findings[0].details["record_count"] == 1
    intrusion = manager.run(14, context)
    assert intrusion.execution_status == "completed"
    assert "not an intrusion verdict" in intrusion.findings[0].summary

def test_memory_shield_uses_supplied_aggregate_without_inspecting_contents():
    summary = {"process_count": 3, "inaccessible_process_count": 1, "total_rss_bytes": 1234, "processes": []}
    result = build_default_manager().run(2, ShieldContext({"process_memory": summary}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["total_rss_bytes"] == 1234
    assert "contents were not inspected" in result.findings[0].summary

def test_kernel_shield_uses_supplied_driver_inventory():
    result = build_default_manager().run(3, ShieldContext({"kernel_drivers": [{"Name": "sample"}]}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["driver_count"] == 1
    assert "no kernel memory" in result.findings[0].summary

def test_integrity_shield_reports_signature_status_counts_not_verdict():
    rows = [{"Path": "C:\\Windows\\System32\\sample.dll", "Status": "Valid"}]
    result = build_default_manager().run(4, ShieldContext({"system_file_signatures": rows}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["signature_status_counts"] == {"Valid": 1}
    assert "not a complete integrity verdict" in result.findings[0].summary

def test_privilege_shield_reports_only_falcon_token_elevation():
    result = build_default_manager().run(5, ShieldContext({"token_elevation": {"falcon_process_is_elevated": False}}))
    assert result.execution_status == "completed"
    assert result.findings[0].details["falcon_process_is_elevated"] is False
    assert "does not inventory other users or processes" in result.findings[0].summary
