import json
import os
import tempfile
import unittest

from gitsecret.config import default_config, load


class IgnoredValuesTest(unittest.TestCase):
    def test_keeps_real_secrets(self):
        cfg = default_config()
        for value in [
            "MyDefault2024",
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


if __name__ == "__main__":
    unittest.main()
