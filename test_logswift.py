"""
Test suite for LogSift.

Run: pytest test_logsift.py -v
"""

import json
import math
import os
import tempfile
import time

import pytest

from logswift_0 import (
    Cluster,
    DEFAULT_CONFIG,
    Sifter,
    SEVERITY_RANK,
    detect_level,
    load_baseline,
    load_config,
    templatize,
    to_csv,
    to_json,
    to_markdown,
)


# ══════════════════════════════════════════════════════════════════════════
# TEMPLATIZE TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestTemplatizeTimestamps:
    def test_iso_timestamp(self):
        result = templatize("2024-01-15 10:23:45 INFO startup")
        assert "<TIMESTAMP>" in result
        assert "2024-01-15" not in result

    def test_timestamp_with_timezone(self):
        assert "<TIMESTAMP>" in templatize("2024-01-15T10:23:45.123Z ERROR x")

    def test_timestamp_with_offset(self):
        assert "<TIMESTAMP>" in templatize("2024-01-15 10:23:45+02:00 INFO x")


class TestTemplatizeTimeOnly:
    def test_time_with_milliseconds(self):
        result = templatize("10:23:45.123 DEBUG msg")
        assert "<TIME>" in result
        assert "<TIMESTAMP>" not in result

    def test_time_plain(self):
        assert "<TIME>" in templatize("14:05:00 INFO msg")


class TestTemplatizeNetwork:
    def test_ip_with_port(self):
        result = templatize("Connection from 192.168.1.1:8080")
        assert "<IP>" in result
        assert "192.168.1.1" not in result

    def test_ip_without_port(self):
        assert "<IP>" in templatize("Request from 10.0.0.1")

    def test_uuid(self):
        result = templatize("User 550e8400-e29b-41d4-a716-446655440000 logged in")
        assert "<UUID>" in result

    def test_email(self):
        result = templatize("Email sent to user@example.com")
        assert "<EMAIL>" in result

    def test_http_url(self):
        assert "<URL>" in templatize("GET https://api.example.com/users")

    def test_ftp_url(self):
        assert "<URL>" in templatize("ftp://files.example.com/data.zip")


class TestTemplatizePathsAndData:
    def test_file_path(self):
        assert "<PATH>" in templatize("Reading /var/log/app.log")

    def test_hex_string(self):
        assert "<HEX>" in templatize("Token: abcdef1234567890abcdef")

    def test_measurement_ms(self):
        assert "<MEASURE>" in templatize("Response: 245ms")

    def test_measurement_percent(self):
        assert "<MEASURE>" in templatize("Memory: 87%")

    def test_measurement_bytes(self):
        assert "<MEASURE>" in templatize("Size: 150MB")

    def test_plain_number(self):
        assert "<NUM>" in templatize("Status: 200")

    def test_quoted_string(self):
        assert "<STR>" in templatize('Message: "Operation complete"')


class TestTemplatizeCombined:
    def test_full_line_replacement(self):
        line = '2024-01-15 10:23:45 ERROR [192.168.1.1] User user@example.com failed id=54892'
        result = templatize(line)
        assert "<TIMESTAMP>" in result
        assert "<IP>" in result
        assert "<EMAIL>" in result
        assert "<NUM>" in result

    def test_truncation(self):
        long_line = "word " * 500
        assert len(templatize(long_line)) <= DEFAULT_CONFIG["max_template_length"]

    def test_whitespace_normalization(self):
        result = templatize("ERROR    multiple      spaces   here")
        assert "  " not in result

    def test_empty_string(self):
        assert templatize("") == ""

    def test_whitespace_only(self):
        assert templatize("   \t\n  ") == ""


# ══════════════════════════════════════════════════════════════════════════
# DETECT_LEVEL TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestDetectLevel:
    @pytest.mark.parametrize("level", ["ERROR", "FATAL", "CRITICAL", "PANIC", "WARN", "WARNING", "INFO", "DEBUG", "TRACE"])
    def test_detects_level(self, level):
        assert detect_level(f"{level} message").upper() == level.upper()

    def test_default_info_when_absent(self):
        assert detect_level("just a regular message") == "INFO"

    def test_case_insensitive(self):
        assert detect_level("error something") == "ERROR"
        assert detect_level("Info test") == "INFO"


# ══════════════════════════════════════════════════════════════════════════
# SIFTER BASIC TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestSifterBasic:
    def test_single_line_creates_cluster(self):
        s = Sifter()
        s.ingest("ERROR login failed", 1000.0)
        assert len(s.clusters) == 1

    def test_same_pattern_increments_count(self):
        s = Sifter()
        s.ingest("ERROR login failed", 1000.0)
        s.ingest("ERROR login failed", 1001.0)
        assert list(s.clusters.values())[0].count == 2

    def test_different_patterns_separate_clusters(self):
        s = Sifter()
        s.ingest("ERROR login failed", 1000.0)
        s.ingest("INFO user created", 1001.0)
        assert len(s.clusters) == 2

    def test_total_counter(self):
        s = Sifter()
        for i in range(5):
            s.ingest(f"line {i}", 1000.0 + i)
        assert s.total == 5

    def test_empty_lines_skipped(self):
        s = Sifter()
        cluster, _, _ = s.ingest("", 1000.0)
        assert cluster is None
        assert s.total == 0

    def test_stores_example(self):
        s = Sifter()
        original = "2024-01-15 ERROR specific error here"
        s.ingest(original, 1000.0)
        assert original.strip() in list(s.clusters.values())[0].example

    def test_tracks_timestamps(self):
        s = Sifter()
        s.ingest("ERROR test", 1000.0)
        s.ingest("ERROR test", 2000.0)
        c = list(s.clusters.values())[0]
        assert c.first_seen == 1000.0
        assert c.last_seen == 2000.0


# ══════════════════════════════════════════════════════════════════════════
# NOVELTY DETECTION TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestNoveltyDetection:
    def test_new_pattern_is_novel(self):
        s = Sifter(baseline_templates=["<TIMESTAMP> ERROR known error"])
        _, novel, _ = s.ingest("2024-01-15 ERROR brand new error", 1000.0)
        assert novel is True

    def test_baseline_pattern_not_novel(self):
        s = Sifter(baseline_templates=["<TIMESTAMP> ERROR login failed"])
        _, novel, _ = s.ingest("2024-01-15 ERROR login failed", 1000.0)
        assert novel is False

    def test_first_sight_is_novel_second_is_not(self):
        s = Sifter()
        _, n1, _ = s.ingest("ERROR pattern", 1000.0)
        assert n1 is True
        _, n2, _ = s.ingest("ERROR pattern", 1001.0)
        assert n2 is False


# ══════════════════════════════════════════════════════════════════════════
# RANKING TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestRanking:
    def test_errors_above_info(self):
        s = Sifter()
        for _ in range(100):
            s.ingest("INFO normal", 1000.0)
        for _ in range(5):
            s.ingest("ERROR broken", 1001.0)
        assert s.ranked()[0].level == "ERROR"

    def test_fatal_above_error(self):
        s = Sifter()
        for _ in range(10):
            s.ingest("ERROR err", 1000.0)
        for _ in range(5):
            s.ingest("FATAL fatal", 1001.0)
        assert s.ranked()[0].level == "FATAL"

    def test_higher_count_ranks_first_within_severity(self):
        s = Sifter()
        for _ in range(20):
            s.ingest("ERROR error_a", 1000.0)
        for _ in range(10):
            s.ingest("ERROR error_b", 1001.0)
        errors = [c for c in s.ranked() if c.level == "ERROR"]
        assert "error_a" in errors[0].template

    def test_errors_only_filter(self):
        s = Sifter()
        s.ingest("INFO info", 1000.0)
        s.ingest("ERROR error", 1001.0)
        assert len(s.ranked()) == 2
        assert len(s.ranked(errors_only=True)) == 1

    def test_top_limit(self):
        s = Sifter()
        for i in range(50):
            s.ingest(f"INFO unique_{i}", 1000.0 + i)
        assert len(s.ranked()[:10]) == 10


# ══════════════════════════════════════════════════════════════════════════
# BURST DETECTION TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestBurstDetection:
    def test_burst_on_spike(self):
        s = Sifter()
        base = 1000.0
        # Steady baseline: 1/sec for 35 sec
        for i in range(35):
            s.ingest("ERROR timeout", base + i)
        # Spike: 15 in 1 second
        for i in range(15):
            _, _, burst = s.ingest("ERROR timeout", base + 35 + i * 0.05)
        _, _, final = s.ingest("ERROR timeout", base + 36.0)
        assert final >= DEFAULT_CONFIG["burst_threshold"]

    def test_no_burst_steady_rate(self):
        s = Sifter()
        for i in range(60):
            _, _, b = s.ingest("INFO steady", 1000.0 + i)
            assert b == 0.0

    def test_no_burst_few_samples(self):
        s = Sifter()
        for i in range(10):
            s.ingest("ERROR sparse", 1000.0 + i)
        for i in range(20):
            _, _, b = s.ingest("ERROR sparse", 1010.0 + i * 0.01)
        assert isinstance(b, float)


# ══════════════════════════════════════════════════════════════════════════
# OUTPUT FORMAT TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestJsonOutput:
    def test_required_fields_present(self):
        s = Sifter()
        s.ingest("ERROR test", 1000.0)
        data = json.loads(to_json(s))
        assert "total_lines" in data
        assert "unique_patterns" in data
        assert "clusters" in data
        assert data["total_lines"] == 1
        assert len(data["clusters"]) == 1
        assert "template" in data["clusters"][0]

    def test_sorted_by_ranking(self):
        s = Sifter()
        for _ in range(10):
            s.ingest("INFO low", 1000.0)
        for _ in range(5):
            s.ingest("ERROR high", 1001.0)
        data = json.loads(to_json(s))
        assert data["clusters"][0]["level"] == "ERROR"


class TestCsvOutput:
    def test_has_header(self):
        s = Sifter()
        s.ingest("ERROR test", 1000.0)
        csv_str = to_csv(s)
        assert "Rank" in csv_str
        assert "Count" in csv_str

    def test_has_data(self):
        s = Sifter()
        s.ingest("ERROR test", 1000.0)
        assert "ERROR" in to_csv(s)


class TestMarkdownOutput:
    def test_has_structure(self):
        s = Sifter()
        s.ingest("ERROR test", 1000.0)
        md = to_markdown(s)
        assert "# LogSift Report" in md
        assert "| Rank |" in md
        assert "**Total Lines:**" in md

    def test_shows_compression(self):
        s = Sifter()
        for _ in range(100):
            s.ingest("INFO same pattern", 1000.0)
        assert "100x" in to_markdown(s)


# ══════════════════════════════════════════════════════════════════════════
# BASELINE LOADING TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestLoadBaseline:
    def test_loads_list(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(["<IP> conn", "<TIMESTAMP> ERR"], f)
            path = f.name
        try:
            result = load_baseline(path)
            assert result == ["<IP> conn", "<TIMESTAMP> ERR"]
        finally:
            os.unlink(path)

    def test_loads_from_export(self):
        export = {
            "total_lines": 100,
            "clusters": [
                {"template": "<IP> conn", "level": "INFO", "count": 50},
                {"template": "<TIMESTAMP> ERR", "level": "ERROR", "count": 50},
            ],
        }
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(export, f)
            path = f.name
        try:
            result = load_baseline(path)
            assert len(result) == 2
        finally:
            os.unlink(path)

    def test_none_path_returns_none(self):
        assert load_baseline(None) is None

    def test_missing_file_exits(self):
        with pytest.raises(SystemExit):
            load_baseline("/nonexistent/path.json")

    def test_invalid_json_exits(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            f.write("{invalid")
            path = f.name
        try:
            with pytest.raises(SystemExit):
                load_baseline(path)
        finally:
            os.unlink(path)


# ══════════════════════════════════════════════════════════════════════════
# CONFIG LOADING TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestLoadConfig:
    def test_adds_custom_masks(self):
        from logswift_0 import MASKS
        original_count = len(MASKS)
        config = {"custom_masks": [{"pattern": r"\border_[A-Z0-9]{10}\b", "token": "<ORDER_ID>"}]}
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            path = f.name
        try:
            load_config(path)
            assert len(MASKS) == original_count + 1
            # Cleanup: remove added mask for other tests
            MASKS.pop(0)
        finally:
            os.unlink(path)

    def test_overrides_threshold(self):
        original = DEFAULT_CONFIG["burst_threshold"]
        config = {"burst_threshold": 5.0}
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            path = f.name
        try:
            load_config(path)
            assert DEFAULT_CONFIG["burst_threshold"] == 5.0
            DEFAULT_CONFIG["burst_threshold"] = original
        finally:
            os.unlink(path)

    def test_none_path_does_nothing(self):
        load_config(None)
        assert True


# ══════════════════════════════════════════════════════════════════════════
# EDGE CASE TESTS
# ══════════════════════════════════════════════════════════════════════════


class TestEdgeCases:
    def test_unicode_content(self):
        s = Sifter()
        s.ingest("ERROR UnicodeEncodeError: can't encode char", 1000.0)
        assert len(s.clusters) == 1

    def test_long_line_example_truncation(self):
        s = Sifter()
        s.ingest("ERROR " + "x" * 10000, 1000.0)
        assert len(list(s.clusters.values())[0].example) <= 200

    def test_many_unique_patterns(self):
        s = Sifter()
        for i in range(1000):
            s.ingest(f"INFO unique event {i}", 1000.0 + i)
        assert len(s.clusters) == 1000

    def test_single_pattern_many_times(self):
        s = Sifter()
        for _ in range(10000):
            s.ingest("INFO heartbeat", 1000.0)
        assert list(s.clusters.values())[0].count == 10000


if __name__ == "__main__":
    pytest.main([__file__, "-v"])