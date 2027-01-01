from falcon_core.advanced import build_advanced_shields, hash_file, scan_selected_files
from falcon_core.shield_framework import ShieldContext


def test_all_thirty_shields_have_a_real_module_or_explicit_existing_module():
    from falcon_core.shield_modules import build_default_manager
    manager = build_default_manager()
    assert manager.count == 30
    assert all(manager.get(n) is not None for n in range(1, 31))


def test_advanced_shields_do_not_claim_clean_when_required_telemetry_is_missing():
    for number, module in build_advanced_shields().items():
        result = module.run(ShieldContext())
        assert result.execution_status == "needs_input"
        assert not result.findings


def test_selected_file_hashing_is_bounded_and_supports_trusted_hashes(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"harmless test fixture")
    record = hash_file(target)
    rows = scan_selected_files([str(target)], {record["sha256"]})
    assert rows[0]["trusted_hash_match"] is True
    assert rows[0]["size_bytes"] == len(b"harmless test fixture")


def test_malware_shield_only_alerts_on_explicit_trusted_hash_match():
    module = build_advanced_shields()[6]
    matched = module.run(ShieldContext({"file_scan_records": [
        {"path": "fixture.bin", "sha256": "abc", "trusted_hash_match": True}
    ]}))
    assert matched.execution_status == "completed"
    assert matched.findings[0].severity == "high"
    unmatched = module.run(ShieldContext({"file_scan_records": [
        {"path": "fixture.bin", "sha256": "abc", "trusted_hash_match": False}
    ]}))
    assert unmatched.findings[0].severity == "informational"


def test_ransomware_heuristic_requires_burst_and_many_distinct_paths():
    module = build_advanced_shields()[7]
    events = [{"operation": "write", "path": f"file-{i}.txt"} for i in range(20)]
    result = module.run(ShieldContext({"file_activity": events}))
    assert result.findings[0].code == "ransomware.rapid_file_activity"
    assert "no files were blocked" in result.message


def test_trojan_path_is_only_a_review_signal_not_a_verdict():
    result = build_advanced_shields()[8].run(ShieldContext({
        "file_scan_records": [{"path": r"C:\Users\Example\AppData\Local\sample.exe", "sha256": "x"}]
    }))
    assert result.findings[0].severity == "low"
    assert "does not prove a Trojan" in result.findings[0].summary


def test_lateral_movement_is_descriptive_only():
    result = build_advanced_shields()[24].run(ShieldContext({
        "network_connections": [{"remote_address": "192.0.2.5", "remote_port": 445}],
        "authentication_events": [{"event_id": 4624, "logon_type": 3}],
    }))
    assert result.findings[0].details == {"candidate_connections": 1, "remote_logon_events": 1}
    assert "not proof" in result.findings[0].summary


def test_containment_shield_never_executes_proposals():
    result = build_advanced_shields()[27].run(ShieldContext({
        "containment_requests": [{"target": "pid:123", "reason": "test"}]
    }))
    proposal = result.findings[0].details["proposals"][0]
    assert proposal["requires_explicit_approval"] is True
    assert proposal["action_taken"] is False


def test_backup_and_tamper_shields_compare_explicit_hash_manifests(tmp_path):
    target = tmp_path / "backup.dat"
    target.write_bytes(b"backup-fixture")
    digest = hash_file(target)["sha256"]
    backup = build_advanced_shields()[29].run(ShieldContext({
        "backup_manifest": [{"path": str(target), "sha256": digest}]
    }))
    tamper = build_advanced_shields()[26].run(ShieldContext({
        "integrity_manifest": [{"path": str(target), "sha256": "0" * 64}]
    }))
    assert backup.findings[0].details["checked_count"] == 1
    assert backup.findings[0].severity == "informational"
    assert tamper.findings[0].severity == "high"


def test_recovery_shield_reports_unconfirmed_checks_without_restoring():
    result = build_advanced_shields()[30].run(ShieldContext({
        "recovery_checks": {"backup_available": True, "restore_tested": False}
    }))
    assert result.findings[0].details["restore_performed"] is False
    assert result.findings[0].details["unconfirmed"] == ["restore_tested"]


def test_lateral_movement_handles_unavailable_authentication_collector():
    result = build_advanced_shields()[24].run(ShieldContext({
        "network_connections": [],
        "authentication_events": None,
    }))
    assert result.execution_status == "completed"
    assert result.findings[0].details == {"candidate_connections": 0, "remote_logon_events": 0}
