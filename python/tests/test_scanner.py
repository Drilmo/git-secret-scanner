import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from gitsecret.config import default_config
from gitsecret.scanner import Scanner, ScanOptions


def _git(repo, *args):
    return subprocess.run(
        ["git"] + list(args),
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


@unittest.skipIf(shutil.which("git") is None, "git not available")
class HistoryScanTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(
            os.environ,
            {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
        )
        patcher.start()
        self.addCleanup(patcher.stop)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = tmp.name

        _git(self.repo, "init", "-q")
        _git(self.repo, "config", "user.name", "Test")
        _git(self.repo, "config", "user.email", "test@example.com")
        _git(self.repo, "config", "commit.gpgsign", "false")

        with open(os.path.join(self.repo, ".env"), "w") as f:
            f.write("DB_PASSWORD=Sup3rS3cret!\nAPI_KEY=abcd1234efgh\n")
        _git(self.repo, "add", "-f", ".env")
        _git(self.repo, "commit", "-q", "-m", "add env")

        self.want = {"DB_PASSWORD": "Sup3rS3cret!", "API_KEY": "abcd1234efgh"}

    def test_full_scan_finds_uppercase_env_keys(self):
        result = Scanner(default_config()).scan(self.repo, ScanOptions())
        for key, val in self.want.items():
            found = any(
                s.file == ".env"
                and s.key == key
                and any(h.value == val for h in s.history)
                for s in result.secrets
            )
            self.assertTrue(
                found,
                "%s=%s not found, secrets: %r" % (key, val, result.secrets),
            )

    def test_stream_scan_finds_uppercase_env_keys(self):
        out_dir = tempfile.TemporaryDirectory()
        self.addCleanup(out_dir.cleanup)
        out = os.path.join(out_dir.name, "out.jsonl")

        Scanner(default_config()).scan_stream(self.repo, out, ScanOptions())

        entries = []
        with open(out) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entries.append(json.loads(line))

        for key, val in self.want.items():
            found = any(
                e["file"] == ".env" and e["key"] == key and e["value"] == val
                for e in entries
            )
            self.assertTrue(
                found,
                "%s=%s not found, entries: %r" % (key, val, entries),
            )


class GitLogCmdTest(unittest.TestCase):
    def test_single_separator_and_case_insensitive(self):
        cfg = default_config()
        cmd = Scanner(cfg)._git_log_cmd("password", "--all")
        self.assertIn("-Spassword", cmd)
        self.assertIn("-i", cmd)
        self.assertLess(cmd.index("-i"), cmd.index("--"))
        self.assertEqual(cmd.count("--"), 1)
        after = cmd[cmd.index("--") + 1:]
        self.assertEqual(after, [":!*" + e for e in cfg.exclude_binary_extensions])

    def test_no_i_when_case_sensitive(self):
        cfg = default_config()
        cfg.settings.case_sensitive = True
        cmd = Scanner(cfg)._git_log_cmd("password", "--all")
        self.assertNotIn("-i", cmd)

    def test_no_separator_without_exclusions(self):
        cfg = default_config()
        cfg.exclude_binary_extensions = []
        cmd = Scanner(cfg)._git_log_cmd("password", "--all")
        self.assertNotIn("--", cmd)


class KeywordInLineTest(unittest.TestCase):
    def test_keyword_in_line(self):
        cfg = default_config()
        self.assertTrue(Scanner(cfg)._keyword_in_line("password", "+DB_PASSWORD=x"))
        cfg.settings.case_sensitive = True
        self.assertFalse(Scanner(cfg)._keyword_in_line("password", "+DB_PASSWORD=x"))


if __name__ == "__main__":
    unittest.main()
