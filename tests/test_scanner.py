from pathlib import Path

from falcon_core.scanner import quick_scan, smart_scan


def test_quick_scan_flags_double_extension_without_modifying_files(tmp_path):
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"MZ" + b"\0" * 20)
    before = sample.read_bytes()

    result = quick_scan([tmp_path])

    assert result["read_only"] is True
    assert any(row["kind"] == "double_extension" for row in result["findings"])
    assert sample.read_bytes() == before


def test_quick_scan_ignores_non_executable_files(tmp_path):
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    result = quick_scan([tmp_path])
    assert result["findings"] == []


def test_smart_scan_flags_process_in_user_writable_location(tmp_path):
    result = smart_scan(
        roots=[],
        process_rows=[{"pid": 42, "name": "sample.exe",
                       "exe": r"C:\Users\tester\AppData\Local\Temp\sample.exe"}],
    )
    assert result["processes_reviewed"] == 1
    assert result["findings"][0]["kind"] == "process_from_user_writable_location"
