from falcon_core.file_monitor import FileActivityTracker


def test_file_activity_tracker_triggers_only_after_burst_and_distinct_path_thresholds():
    tracker = FileActivityTracker(window_seconds=60, event_threshold=20,
                                  path_threshold=15, cooldown_seconds=60)
    triggered = False
    for i in range(19):
        _, triggered = tracker.add("modify", f"file-{i}.txt", now=100 + i / 10)
        assert not triggered
    snapshot, triggered = tracker.add("rename", "file-19.txt", now=102)
    assert triggered
    assert snapshot["event_count"] == 20
    assert snapshot["distinct_paths"] == 20


def test_file_activity_tracker_does_not_trigger_for_many_changes_to_few_files():
    tracker = FileActivityTracker(window_seconds=60, event_threshold=20,
                                  path_threshold=15, cooldown_seconds=60)
    triggered = False
    for i in range(30):
        _, triggered = tracker.add("modify", f"file-{i % 3}.txt", now=100 + i / 10)
    assert not triggered


def test_file_activity_tracker_prunes_old_events():
    tracker = FileActivityTracker(window_seconds=10, event_threshold=3,
                                  path_threshold=3, cooldown_seconds=60)
    for i in range(2):
        tracker.add("modify", f"old-{i}.txt", now=0)
    snapshot, triggered = tracker.add("modify", "new.txt", now=20)
    assert not triggered
    assert snapshot["event_count"] == 1


def test_default_tracker_uses_short_detection_window_and_reports_operation_counts():
    tracker = FileActivityTracker()
    assert tracker.window_seconds == 10.0
    tracker.add("write", "a.txt", now=100.0)
    snapshot, _ = tracker.add("modify", "a.txt", now=100.1)
    assert snapshot["event_count"] == 2
    assert snapshot["operation_counts"] == {
        "write": 1, "modify": 1, "rename": 0, "delete": 0
    }


def test_alert_has_evidence_counts_and_cooldown():
    tracker = FileActivityTracker(window_seconds=10, event_threshold=4,
                                  path_threshold=3, cooldown_seconds=30)
    for i, operation in enumerate(("write", "modify", "rename")):
        snapshot, triggered = tracker.add(operation, f"file-{i}.txt", now=50 + i / 10)
        assert not triggered
    snapshot, triggered = tracker.add("delete", "file-3.txt", now=50.4)
    assert triggered
    assert snapshot["operation_counts"] == {
        "write": 1, "modify": 1, "rename": 1, "delete": 1
    }
    assert snapshot["rule_id"] == "FALCON-RW-001"
    assert snapshot["severity"] == "medium"
    _, triggered = tracker.add("write", "later.txt", now=51)
    assert not triggered
