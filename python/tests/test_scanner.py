import gc
import io
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import warnings
from unittest import mock

from gitsecret.config import default_config
from gitsecret.scanner import Scanner, ScanOptions

# Captured at import time so the recording subclass below always derives from
# the real class, even while subprocess.Popen is patched.
_REAL_POPEN = subprocess.Popen

ENV_CONTENT = "DB_PASSWORD=Sup3rS3cret!\n"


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


def _has_secret(result, file, key, value):
    return any(
        s.file == file
        and s.key == key
        and any(h.value == value for h in s.history)
        for s in result.secrets
    )


def _read_jsonl(path):
    entries = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def _has_entry(entries, file, key, value):
    return any(
        e["file"] == file and e["key"] == key and e["value"] == value
        for e in entries
    )


class _TempRepoMixin:
    """Temp git repo helpers, isolated from the user's git configuration."""

    def init_repo(self):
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

    def write_env(self):
        with open(os.path.join(self.repo, ".env"), "w") as f:
            f.write(ENV_CONTENT)

    def commit_env(self):
        self.write_env()
        _git(self.repo, "add", "-f", ".env")
        _git(self.repo, "commit", "-q", "-m", "add env")

    def commit_readme(self):
        """Give the repo a HEAD without committing any secret."""
        with open(os.path.join(self.repo, "README.md"), "w") as f:
            f.write("hello\n")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-q", "-m", "add readme")

    def out_path(self, name="out.jsonl"):
        """Output file outside the repo, so it is never scanned itself."""
        out_dir = tempfile.TemporaryDirectory()
        self.addCleanup(out_dir.cleanup)
        return os.path.join(out_dir.name, name)


@unittest.skipIf(shutil.which("git") is None, "git not available")
class CurrentScanTest(_TempRepoMixin, unittest.TestCase):
    """Working-tree scans must match the upper-case DB_PASSWORD line against
    the lower-case "password" keyword, like the history scans do."""

    def setUp(self):
        self.init_repo()
        self.scanner = Scanner(default_config())

    def assert_current_scan(self):
        result = self.scanner.scan_current(self.repo)
        self.assertTrue(
            _has_secret(result, ".env", "DB_PASSWORD", "Sup3rS3cret!"),
            "DB_PASSWORD not found, secrets: %r" % (result.secrets,),
        )

    def assert_current_stream(self):
        out = self.out_path()
        self.scanner.scan_current_stream(self.repo, out)
        entries = _read_jsonl(out)
        self.assertTrue(
            _has_entry(entries, ".env", "DB_PASSWORD", "Sup3rS3cret!"),
            "DB_PASSWORD not found, entries: %r" % (entries,),
        )

    def test_scan_current_committed_env(self):
        self.commit_env()
        self.assert_current_scan()

    def test_scan_current_uncommitted_env(self):
        self.commit_readme()
        self.write_env()
        self.assert_current_scan()

    def test_scan_current_stream_committed_env(self):
        self.commit_env()
        self.assert_current_stream()

    def test_scan_current_stream_uncommitted_env(self):
        self.commit_readme()
        self.write_env()
        self.assert_current_stream()

    def test_scan_both_finds_uncommitted_env(self):
        self.commit_readme()
        self.write_env()

        # Sanity check: history alone cannot see the uncommitted file, so the
        # match below can only come from the working-tree part of scan_both.
        history = self.scanner.scan(self.repo, ScanOptions())
        self.assertFalse(
            _has_secret(history, ".env", "DB_PASSWORD", "Sup3rS3cret!")
        )

        result = self.scanner.scan_both(self.repo, ScanOptions())
        self.assertTrue(
            _has_secret(result, ".env", "DB_PASSWORD", "Sup3rS3cret!"),
            "DB_PASSWORD not found, secrets: %r" % (result.secrets,),
        )

    def test_scan_both_stream_finds_uncommitted_env(self):
        self.commit_readme()
        self.write_env()

        out = self.out_path()
        self.scanner.scan_both_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertTrue(
            _has_entry(entries, ".env", "DB_PASSWORD", "Sup3rS3cret!"),
            "DB_PASSWORD not found, entries: %r" % (entries,),
        )


def _recording_popen(created):
    """Popen subclass that appends every process it creates to `created`."""

    class RecordingPopen(_REAL_POPEN):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    return RecordingPopen


@unittest.skipIf(shutil.which("git") is None, "git not available")
class PipeCleanupTest(_TempRepoMixin, unittest.TestCase):
    """The git subprocess must be reaped and its pipes closed, including when
    parsing fails halfway through the output."""

    def setUp(self):
        self.init_repo()
        self.commit_env()
        self.scanner = Scanner(default_config())

    def resource_warnings(self, func):
        """Run func, then force a collection, and return the ResourceWarnings
        recorded meanwhile. gc.collect() runs inside the block so that unclosed
        files and still-running processes are reported there."""
        gc.collect()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            func()
            gc.collect()
        return [w for w in caught if issubclass(w.category, ResourceWarning)]

    def assert_no_resource_warning(self, func):
        found = self.resource_warnings(func)
        if found:
            shown = "\n".join(str(w.message) for w in found[:10])
            self.fail("%d ResourceWarning(s) emitted:\n%s" % (len(found), shown))

    def test_scan_emits_no_resource_warning(self):
        self.assert_no_resource_warning(
            lambda: self.scanner.scan(self.repo, ScanOptions())
        )

    def test_scan_stream_emits_no_resource_warning(self):
        out = self.out_path()
        self.assert_no_resource_warning(
            lambda: self.scanner.scan_stream(self.repo, out, ScanOptions())
        )

    def run_failing_search(self):
        with mock.patch.object(
            Scanner, "extract_key_value", side_effect=RuntimeError("boom")
        ) as extract:
            self.scanner._search_keyword(
                self.repo, "password", "--all", {}, threading.Lock()
            )
            search_calls = extract.call_count
            self.scanner._stream_keyword(
                self.repo, "password", "--all", io.StringIO(), set()
            )
            stream_calls = extract.call_count - search_calls
        # Both helpers swallow the error: make sure it really was raised.
        self.assertGreater(search_calls, 0)
        self.assertGreater(stream_calls, 0)

    def test_parse_error_emits_no_resource_warning(self):
        self.assert_no_resource_warning(self.run_failing_search)

    def test_parse_error_closes_pipes_and_reaps_process(self):
        created = []
        with mock.patch(
            "gitsecret.scanner.subprocess.Popen", _recording_popen(created)
        ):
            self.run_failing_search()

        # One git process for _search_keyword, one for _stream_keyword.
        self.assertEqual(2, len(created))
        for process in created:
            self.assertIsNotNone(process.returncode, "process not reaped")
            self.assertTrue(process.stdout.closed, "stdout pipe left open")
            self.assertIsNone(process.stderr, "stderr must not be a pipe")


if __name__ == "__main__":
    unittest.main()
