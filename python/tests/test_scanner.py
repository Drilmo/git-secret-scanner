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
from gitsecret.scanner import Scanner, ScanOptions, _instant

# Captured at import time so the recording subclass below always derives from
# the real class, even while subprocess.Popen is patched.
_REAL_POPEN = subprocess.Popen

ENV_CONTENT = "DB_PASSWORD=Sup3rS3cret!\n"

# Variables that point git at a repository (git rev-parse --local-env-vars).
# A git hook exports some of them (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE...):
# inherited, they would send the tests' git calls, and the scanner's own git
# calls, to the hook's repository instead of the temp one. Receive hooks
# (pre-receive, update) also set GIT_QUARANTINE_PATH, under which git refuses
# to update any ref, so every test commit would fail.
_GIT_LOCAL_ENV_VARS = (
    "GIT_QUARANTINE_PATH",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
)


def _git_env():
    """os.environ without the variables that point git at a repository."""
    return {k: v for k, v in os.environ.items() if k not in _GIT_LOCAL_ENV_VARS}


def _git(repo, *args):
    return subprocess.run(
        ["git"] + list(args),
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
    )


def _isolate_git_env(test):
    """Patch os.environ for the test: ignore the user's and the system git
    config, and drop _GIT_LOCAL_ENV_VARS so that the scanner's own git calls,
    which inherit os.environ, also target the temp repo. mock.patch.dict
    restores os.environ on cleanup, removed keys included."""
    patcher = mock.patch.dict(
        os.environ,
        {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
    )
    patcher.start()
    test.addCleanup(patcher.stop)
    for name in _GIT_LOCAL_ENV_VARS:
        os.environ.pop(name, None)


@unittest.skipIf(shutil.which("git") is None, "git not available")
class HistoryScanTest(unittest.TestCase):
    def setUp(self):
        _isolate_git_env(self)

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
        _isolate_git_env(self)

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

    def commit_files(self, files, message="commit"):
        """Write files (name -> bytes) and commit them all."""
        for name, data in files.items():
            with open(os.path.join(self.repo, name), "wb") as f:
                f.write(data)
        _git(self.repo, "add", "-f", *files)
        _git(self.repo, "commit", "-q", "-m", message)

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


@unittest.skipIf(shutil.which("git") is None, "git not available")
class NonUtf8HistoryTest(_TempRepoMixin, unittest.TestCase):
    """A non-UTF-8 byte in the git log -p output must not stop the keyword
    search. Strict decoding raised UnicodeDecodeError on it; the scanner
    swallowed the error and lost every secret decoded with or after it."""

    def setUp(self):
        self.init_repo()
        # First commit adds a latin-1 file. git log -S only lists commits that
        # change the keyword count, so that commit alone never reaches the
        # scanner: the second commit adds .env and also, to the latin-1 file,
        # a non-UTF-8 line holding the whole .env line, so that any keyword
        # that lists this commit also prints the bad byte. git writes a
        # commit's diffs sorted by path, and ".abc-latin1.txt" sorts before
        # ".env": the non-UTF-8 byte is always printed before the DB_PASSWORD
        # line, whatever the size of the pipe reads. Without the fix the scan
        # then fails deterministically before reaching DB_PASSWORD. (*.txt is
        # an ignored file, so the latin-1 line itself is not reported.)
        self.commit_files({".abc-latin1.txt": b"caf\xe9\n"}, "add latin-1 file")
        self.commit_files(
            {
                ".env": ENV_CONTENT.encode(),
                ".abc-latin1.txt": b"caf\xe9\ncaf\xe9 " + ENV_CONTENT.encode(),
            },
            "add env",
        )
        self.scanner = Scanner(default_config())

    def test_full_scan_survives_non_utf8_byte(self):
        result = self.scanner.scan(self.repo, ScanOptions())
        self.assertTrue(
            _has_secret(result, ".env", "DB_PASSWORD", "Sup3rS3cret!"),
            "DB_PASSWORD not found, secrets: %r" % (result.secrets,),
        )

    def test_stream_scan_survives_non_utf8_byte(self):
        out = self.out_path()
        self.scanner.scan_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertTrue(
            _has_entry(entries, ".env", "DB_PASSWORD", "Sup3rS3cret!"),
            "DB_PASSWORD not found, entries: %r" % (entries,),
        )


@unittest.skipIf(shutil.which("git") is None, "git not available")
class ValueHistoryTest(_TempRepoMixin, unittest.TestCase):
    """Like the Go scanner, a key keeps every value it had in history, and
    ignored values such as changeme are dropped."""

    OLD = "Sup3rS3cret!"
    # git log -S only lists commits that change how many times the keyword
    # occurs: changing the value alone keeps the count of "password". The new
    # value contains "Secret", so the second commit changes the count of the
    # "secret" keyword and the history scan sees it.
    NEW = "N3wSecretValue"

    def setUp(self):
        self.init_repo()
        self.scanner = Scanner(default_config())

    def commit_two_values(self):
        self.commit_files({".env": ("DB_PASSWORD=%s\n" % self.OLD).encode()}, "add env")
        self.commit_files({".env": ("DB_PASSWORD=%s\n" % self.NEW).encode()}, "rotate password")

    def commit_placeholder(self):
        # API_KEY shows that the scan did run: only the placeholder is dropped.
        self.commit_files(
            {".env": b"DB_PASSWORD=changeme\nAPI_KEY=abcd1234efgh\n"}, "add env"
        )

    def test_full_scan_keeps_every_value(self):
        self.commit_two_values()
        result = self.scanner.scan(self.repo, ScanOptions())
        found = [
            s for s in result.secrets if s.file == ".env" and s.key == "DB_PASSWORD"
        ]
        self.assertEqual(1, len(found), "secrets: %r" % (result.secrets,))
        secret = found[0]
        self.assertEqual({self.OLD, self.NEW}, {h.value for h in secret.history})
        self.assertEqual(2, secret.change_count)
        # Each value keeps its own commit: the second commit must not be
        # credited to the first value.
        for h in secret.history:
            self.assertEqual(1, len(h.commits), "history: %r" % (secret.history,))
        self.assertEqual(2, secret.total_occurrences)
        self.assertEqual(2, result.total_values)

    def test_stream_scan_keeps_every_value(self):
        self.commit_two_values()
        out = self.out_path()
        self.scanner.scan_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        values = {
            e["value"]
            for e in entries
            if e["file"] == ".env" and e["key"] == "DB_PASSWORD"
        }
        self.assertEqual({self.OLD, self.NEW}, values, "entries: %r" % (entries,))

    def test_full_scan_ignores_placeholder(self):
        self.commit_placeholder()
        result = self.scanner.scan(self.repo, ScanOptions())
        self.assertTrue(
            _has_secret(result, ".env", "API_KEY", "abcd1234efgh"),
            "API_KEY not found, secrets: %r" % (result.secrets,),
        )
        self.assertFalse(
            any(s.key == "DB_PASSWORD" for s in result.secrets),
            "changeme not ignored, secrets: %r" % (result.secrets,),
        )

    def test_stream_scan_ignores_placeholder(self):
        self.commit_placeholder()
        out = self.out_path()
        self.scanner.scan_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertTrue(
            _has_entry(entries, ".env", "API_KEY", "abcd1234efgh"),
            "API_KEY not found, entries: %r" % (entries,),
        )
        self.assertFalse(
            any(e["key"] == "DB_PASSWORD" for e in entries),
            "changeme not ignored, entries: %r" % (entries,),
        )


class InstantTest(unittest.TestCase):
    def test_orders_by_instant_not_by_string(self):
        # 05:00 UTC is before 08:00 UTC, although the string sorts after.
        self.assertLess(
            _instant("2026-01-01T10:00:00+05:00"),
            _instant("2026-01-01T08:00:00+00:00"),
        )

    def test_unparsable_dates_sort_first(self):
        self.assertLess(_instant(""), _instant("2026-01-01T08:00:00+00:00"))
        self.assertLess(_instant("nope"), _instant("2026-01-01T08:00:00"))


if __name__ == "__main__":
    unittest.main()
