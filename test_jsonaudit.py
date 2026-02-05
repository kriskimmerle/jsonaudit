#!/usr/bin/env python3
"""Tests for jsonaudit — JSON File Quality Auditor."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(__file__), "jsonaudit.py")


def run_tool(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True)


def audit_json_str(content: str) -> dict:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        f.write(content)
        f.flush()
        try:
            result = run_tool("--json", f.name)
            return json.loads(result.stdout)
        finally:
            os.unlink(f.name)


def get_rules(results: dict) -> list[str]:
    return [f["rule"] for f in results.get("findings", [])]


class TestJA00ParseErrors(unittest.TestCase):
    def test_invalid_json(self):
        results = audit_json_str("{broken")
        self.assertIn("JA00", get_rules(results))

    def test_empty_file(self):
        results = audit_json_str("")
        self.assertIn("JA00", get_rules(results))


class TestJA01DuplicateKeys(unittest.TestCase):
    def test_duplicate_keys(self):
        # json module allows this — we need raw string with duplicate keys
        raw = '{"name": "Alice", "name": "Bob", "age": 30}'
        results = audit_json_str(raw)
        self.assertIn("JA01", get_rules(results))

    def test_unique_keys(self):
        results = audit_json_str('{"name": "Alice", "age": 30}')
        self.assertNotIn("JA01", get_rules(results))


class TestJA02DeepNesting(unittest.TestCase):
    def test_deep_nesting(self):
        # Build 12-level deep object
        inner = '"value"'
        for i in range(12):
            inner = f'{{"level{i}": {inner}}}'
        results = audit_json_str(inner)
        self.assertIn("JA02", get_rules(results))

    def test_shallow_ok(self):
        results = audit_json_str('{"a": {"b": {"c": 1}}}')
        self.assertNotIn("JA02", get_rules(results))


class TestJA03LargeStrings(unittest.TestCase):
    def test_large_string(self):
        data = json.dumps({"blob": "x" * 200_000})
        results = audit_json_str(data)
        self.assertIn("JA03", get_rules(results))

    def test_normal_string(self):
        results = audit_json_str('{"name": "Alice"}')
        self.assertNotIn("JA03", get_rules(results))


class TestJA04MixedArrayTypes(unittest.TestCase):
    def test_mixed_types(self):
        results = audit_json_str('[1, "hello", 3, "world"]')
        self.assertIn("JA04", get_rules(results))

    def test_consistent_types(self):
        results = audit_json_str('[1, 2, 3, 4]')
        self.assertNotIn("JA04", get_rules(results))

    def test_int_float_mix_ok(self):
        results = audit_json_str('[1, 2.5, 3, 4.0]')
        self.assertNotIn("JA04", get_rules(results))


class TestJA05InconsistentShapes(unittest.TestCase):
    def test_missing_keys(self):
        data = json.dumps([
            {"name": "Alice", "age": 30, "email": "a@b.c"},
            {"name": "Bob", "age": 25},
            {"name": "Charlie", "email": "c@d.e"},
        ])
        results = audit_json_str(data)
        self.assertIn("JA05", get_rules(results))

    def test_consistent_shapes(self):
        data = json.dumps([
            {"name": "Alice", "age": 30},
            {"name": "Bob", "age": 25},
        ])
        results = audit_json_str(data)
        self.assertNotIn("JA05", get_rules(results))


class TestJA06EmptyContainers(unittest.TestCase):
    def test_empty_object(self):
        results = audit_json_str('{"data": {}}')
        self.assertIn("JA06", get_rules(results))

    def test_empty_array(self):
        results = audit_json_str('{"items": []}')
        self.assertIn("JA06", get_rules(results))

    def test_populated_ok(self):
        results = audit_json_str('{"items": [1, 2, 3]}')
        self.assertNotIn("JA06", get_rules(results))


class TestJA10NumericPrecision(unittest.TestCase):
    def test_large_float(self):
        # Use raw JSON since Python's json.dumps loses precision for large floats
        results = audit_json_str('{"big": 1e20}')
        self.assertIn("JA10", get_rules(results))

    def test_large_int(self):
        data = json.dumps({"big": 9007199254740993})
        results = audit_json_str(data)
        self.assertIn("JA10", get_rules(results))

    def test_normal_numbers(self):
        results = audit_json_str('{"count": 42, "ratio": 3.14}')
        self.assertNotIn("JA10", get_rules(results))


class TestJA12KeyNaming(unittest.TestCase):
    def test_mixed_naming(self):
        data = json.dumps({"userName": "Alice", "user_email": "a@b.c", "user-id": "123"})
        results = audit_json_str(data)
        self.assertIn("JA12", get_rules(results))

    def test_consistent_naming(self):
        data = json.dumps({"user_name": "Alice", "user_email": "a@b.c", "user_id": "123"})
        results = audit_json_str(data)
        self.assertNotIn("JA12", get_rules(results))


class TestJA13SensitiveData(unittest.TestCase):
    def test_password_in_json(self):
        data = json.dumps({"username": "alice", "password": "supersecret123"})
        results = audit_json_str(data)
        self.assertIn("JA13", get_rules(results))

    def test_api_key_in_json(self):
        data = json.dumps({"api_key": "sk-1234567890abcdefghij"})
        results = audit_json_str(data)
        self.assertIn("JA13", get_rules(results))

    def test_placeholder_ok(self):
        data = json.dumps({"password": "${ENV_VAR}", "api_key": "{{secret}}"})
        results = audit_json_str(data)
        self.assertNotIn("JA13", get_rules(results))


class TestJA14DateFormats(unittest.TestCase):
    def test_mixed_dates(self):
        data = json.dumps(["2026-01-01", "01/15/2026", "2026-02-01"])
        results = audit_json_str(data)
        self.assertIn("JA14", get_rules(results))

    def test_consistent_dates(self):
        data = json.dumps(["2026-01-01", "2026-02-01", "2026-03-01"])
        results = audit_json_str(data)
        self.assertNotIn("JA14", get_rules(results))


class TestCLI(unittest.TestCase):
    def test_help(self):
        result = run_tool("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("jsonaudit", result.stdout)

    def test_version(self):
        result = run_tool("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("0.1.0", result.stdout)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "test.json"), "w") as f:
                f.write('{"name": "test"}')
            result = run_tool("--json", d)
            data = json.loads(result.stdout)
            self.assertIn("grade", data)

    def test_no_files(self):
        with tempfile.TemporaryDirectory() as d:
            result = run_tool(d)
            self.assertEqual(result.returncode, 1)

    def test_ci_mode_pass(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write('{"name": "Alice", "age": 30}')
            f.flush()
            try:
                result = run_tool("--ci", "--threshold", "C", f.name)
                self.assertEqual(result.returncode, 0)
            finally:
                os.unlink(f.name)

    def test_ignore_rules(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write('{"data": {}}')
            f.flush()
            try:
                result = run_tool("--json", "--ignore-rules", "JA06", f.name)
                data = json.loads(result.stdout)
                self.assertNotIn("JA06", get_rules(data))
            finally:
                os.unlink(f.name)


class TestCleanJSON(unittest.TestCase):
    def test_clean(self):
        data = json.dumps({
            "users": [
                {"name": "Alice", "age": 30, "email": "alice@test.com"},
                {"name": "Bob", "age": 25, "email": "bob@test.com"},
            ],
            "meta": {"total": 2, "page": 1}
        })
        results = audit_json_str(data)
        critical_high = [f for f in results["findings"] if f["severity"] in ("critical", "high")]
        self.assertEqual(len(critical_high), 0)


class TestStats(unittest.TestCase):
    def test_stats_accuracy(self):
        data = json.dumps({"a": 1, "b": "hello", "c": [1, 2, 3], "d": {"e": True}})
        results = audit_json_str(data)
        self.assertEqual(results["root_type"], "dict")
        self.assertGreater(results["total_keys"], 0)
        self.assertGreater(results["total_values"], 0)


if __name__ == "__main__":
    unittest.main()
