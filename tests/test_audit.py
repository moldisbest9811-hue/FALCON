from falcon_core.audit import classify_security_events


def test_security_events_are_split_into_expected_shield_inputs():
    rows = [
        {"event_id": 4624, "logon_type": "3"},
        {"event_id": 4625, "logon_type": "10"},
        {"event_id": 4656},
        {"event_id": 4663},
        {"event_id": 4672},
        {"event_id": 4673},
        {"event_id": 4674},
        {"event_id": 9999},
    ]
    grouped = classify_security_events(rows)
    assert [row["event_id"] for row in grouped["authentication_events"]] == [4624, 4625]
    assert [row["event_id"] for row in grouped["credential_events"]] == [4656, 4663, 4673, 4674]
    assert [row["event_id"] for row in grouped["privilege_events"]] == [4672, 4673, 4674]


def test_empty_security_log_is_not_treated_as_missing_collector_data():
    grouped = classify_security_events([])
    assert grouped == {
        "authentication_events": [],
        "credential_events": [],
        "privilege_events": [],
    }
