import json
import os
import tempfile
import unittest

from gitsecret.config import default_config, load

# config/patterns.default.json, from python/tests/.
PATTERNS_DEFAULT_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "config", "patterns.default.json"
)

# Top-level keys read by the loaders (camelCase, as in the Go json tags).
CONFIG_KEYS = {
    "extractionPatterns",
    "keywords",
    "ignoredValues",
    "ignoredFiles",
    "excludeBinaryExtensions",
    "settings",
}


class IgnoredValuesTest(unittest.TestCase):
    def test_keeps_real_secrets(self):
        cfg = default_config()
        for value in [
            "MyDefault2024",
            "MyTest2024!",
            "Example!2024",
            "Passxxx99",
            "Sup3rS3cret!",
            "abc_your_key",
            "api.example.com",
        ]:
            with self.subTest(value=value):
                self.assertFalse(cfg.should_ignore_value(value))

    def test_drops_placeholders(self):
        cfg = default_config()
        for value in [
            "changeme",
            "CHANGEME",
            "example",
            "test",
            "dummy",
            "fake",
            "xxx",
            "XXXXXXXX",
            "-----",
            "${DB_PASS}",
            "{{ .Password }}",
            "your_password_here",
            "YOUR_API_KEY",
            "<your_token>",
            "***REMOVED***",
            "null",
            "TODO",
            '"changeme"',
            "'TODO'",
            # template markers in the middle of the value
            "prefix{{x",
            "abc%sdef",
            "abc***def",
            "key<value>x",
        ]:
            with self.subTest(value=value):
                self.assertTrue(cfg.should_ignore_value(value))

    def test_case_sensitive_custom_list(self):
        cfg = default_config()
        cfg.settings.case_sensitive = True
        cfg.ignored_values = ["changeme", "xxx", "your_", "${"]
        for value in ["changeme", "xxxx", "your_token", "pre${VAR}post"]:
            with self.subTest(value=value):
                self.assertTrue(cfg.should_ignore_value(value))
        for value in ["CHANGEME", "XXXXXXXX", "YOUR_TOKEN"]:
            with self.subTest(value=value):
                self.assertFalse(cfg.should_ignore_value(value))

    def test_case_sensitive_default_list(self):
        cfg = default_config()
        cfg.settings.case_sensitive = True
        for value in ["TODO", "CHANGEME"]:
            with self.subTest(value=value):
                self.assertTrue(cfg.should_ignore_value(value))
        with self.subTest(value="Changeme"):
            self.assertFalse(cfg.should_ignore_value("Changeme"))

    def test_legacy_patterns_file(self):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        path = f.name
        self.addCleanup(os.unlink, path)
        json.dump(
            {"ignoredValues": ["${", "YOUR_", "xxx", "CHANGE_ME", "example", "test"]},
            f,
        )
        f.close()

        cfg = load(path)
        for value in [
            "pre${VAR}post",
            "YOUR_API_KEY",
            "xxxx",
            "change_me",
            "Example",
            "test",
        ]:
            with self.subTest(value=value):
                self.assertTrue(cfg.should_ignore_value(value))
        for value in ["MyExample1", "Testing123!", "Passxxx99"]:
            with self.subTest(value=value):
                self.assertFalse(cfg.should_ignore_value(value))


class PatternsDefaultTemplateTest(unittest.TestCase):
    """config/patterns.default.json holds the values of default_config(), in
    the same order. Description texts are not compared (the template keeps
    its own wording), but each item needs one."""

    @classmethod
    def setUpClass(cls):
        with open(PATTERNS_DEFAULT_PATH, encoding="utf-8") as f:
            cls.raw = json.load(f)

    def test_top_level_keys(self):
        keys = {k for k in self.raw if not k.startswith(("$", "_"))}
        self.assertEqual(keys, CONFIG_KEYS)

    def test_extraction_patterns(self):
        raw = self.raw["extractionPatterns"]
        want = default_config().extraction_patterns
        self.assertEqual([p["name"] for p in raw], [p.name for p in want])
        for item, ep in zip(raw, want):
            with self.subTest(pattern=ep.name):
                self.assertEqual(item["pattern"], ep.pattern)
                self.assertEqual(item["valueGroup"], ep.value_group)
                self.assertTrue(item.get("description"), "empty description")

    def test_keywords(self):
        raw = self.raw["keywords"]
        want = default_config().keywords
        self.assertEqual([k["name"] for k in raw], [k.name for k in want])
        for item, group in zip(raw, want):
            with self.subTest(group=group.name):
                self.assertEqual(item["patterns"], group.patterns)
                self.assertTrue(item.get("description"), "empty description")

    def test_string_lists(self):
        cfg = default_config()
        for key, attr in [
            ("ignoredValues", "ignored_values"),
            ("ignoredFiles", "ignored_files"),
            ("excludeBinaryExtensions", "exclude_binary_extensions"),
        ]:
            with self.subTest(field=key):
                self.assertEqual(self.raw[key], getattr(cfg, attr))

    def test_settings(self):
        s = default_config().settings
        self.assertEqual(
            self.raw["settings"],
            {
                "minSecretLength": s.min_secret_length,
                "maxSecretLength": s.max_secret_length,
                "caseSensitive": s.case_sensitive,
            },
        )

    def test_load_matches_default_config(self):
        got = load(PATTERNS_DEFAULT_PATH)
        want = default_config()
        # Only the description texts may differ.
        for cfg in (got, want):
            for p in cfg.extraction_patterns:
                p.description = ""
            for k in cfg.keywords:
                k.description = ""
        self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
