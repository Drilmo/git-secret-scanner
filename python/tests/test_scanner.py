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

from gitsecret.config import KeywordGroup, default_config
from gitsecret.scanner import Scanner, ScanOptions, _escape_ere, _git_log_env, _instant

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
        self.assertIn("-Gpassword", cmd)
        self.assertFalse([a for a in cmd if a.startswith("-S")], cmd)
        self.assertIn("-i", cmd)
        self.assertLess(cmd.index("-i"), cmd.index("--"))
        self.assertEqual(cmd.count("--"), 1)
        after = cmd[cmd.index("--") + 1:]
        self.assertEqual(after, [":!*" + e for e in cfg.exclude_binary_extensions])

    def test_quote_path_disabled_before_log(self):
        cmd = Scanner(default_config())._git_log_cmd("password", "--all")
        self.assertEqual(["git", "-c", "core.quotePath=false", "log", "--all"], cmd[:5])

    def test_keyword_escaped_for_extended_regex(self):
        cmd = Scanner(default_config())._git_log_cmd("api.key", "--all")
        self.assertIn(r"-Gapi\.key", cmd)
        self.assertNotIn("-Gapi.key", cmd)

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

    def test_git_log_env_forces_c_locale(self):
        with mock.patch.dict(os.environ, {"LC_ALL": "en_US.UTF-8", "GITSECRET_KEPT": "1"}):
            env = _git_log_env()
        self.assertEqual("C", env["LC_ALL"])
        self.assertEqual("1", env["GITSECRET_KEPT"])


class KeywordInLineTest(unittest.TestCase):
    def test_keyword_in_line(self):
        cfg = default_config()
        self.assertTrue(Scanner(cfg)._keyword_in_line("password", "+DB_PASSWORD=x"))
        cfg.settings.case_sensitive = True
        self.assertFalse(Scanner(cfg)._keyword_in_line("password", "+DB_PASSWORD=x"))


class EscapeEreTest(unittest.TestCase):
    def test_escapes_only_ere_special_characters(self):
        cases = {
            "password": "password",
            "api-key": "api-key",
            "api.key": r"api\.key",
            "a\\b": r"a\\b",
            "x.[()*+?{|^$y": r"x\.\[\(\)\*\+\?\{\|\^\$y",
            "a]b}c": "a]b}c",
            "cl\u00e9<>_/#&~ ": "cl\u00e9<>_/#&~ ",
            "": "",
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(want, _escape_ere(text))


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
        # First commit adds a latin-1 file. git log -G only lists commits
        # that add or remove a line matching the keyword, so that commit
        # alone never reaches the scanner: the second commit adds .env and
        # also, to the latin-1 file, a non-UTF-8 line holding the whole .env
        # line, so that any keyword that lists .env also prints that file
        # (-G prints only the matching files of a commit) and its bad byte.
        # git writes a commit's diffs sorted by path, and ".abc-latin1.txt"
        # sorts before ".env": the non-UTF-8 byte is always printed before
        # the DB_PASSWORD line, whatever the size of the pipe reads. Without
        # the fix the scan then fails deterministically before reaching
        # DB_PASSWORD. (*.txt is an ignored file, so the latin-1 line itself
        # is not reported. Its byte comes before the keyword: without
        # LC_ALL=C, macOS git -G would skip that line, see _git_log_env.)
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
    ignored values such as changeme are dropped. OLD -> NEW is a password
    rotation: both values must be found."""

    # The second commit only changes the value: "password" and "secret"
    # occur once before and once after it. git log -S only lists commits
    # that change how many times the keyword occurs and never saw NEW;
    # git log -G lists the commits adding or removing a matching line.
    OLD = "Old1Secret!"
    NEW = "New2Secret!"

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


@unittest.skipIf(shutil.which("git") is None, "git not available")
class NonAsciiPathTest(_TempRepoMixin, unittest.TestCase):
    """By default git C-quotes a non-ASCII path in "diff --git" lines (a
    quoted name with octal escapes), which the " b/" parser missed: the
    scanner passes -c core.quotePath=false."""

    NAME = "\u00e9.env"  # é.env, NFC

    def setUp(self):
        self.init_repo()
        self.commit_files({self.NAME: ENV_CONTENT.encode()}, "add accented env")
        self.scanner = Scanner(default_config())

    def test_full_scan_reports_unquoted_path(self):
        result = self.scanner.scan(self.repo, ScanOptions())
        self.assertTrue(
            _has_secret(result, self.NAME, "DB_PASSWORD", "Sup3rS3cret!"),
            "secrets: %r" % (result.secrets,),
        )

    def test_stream_scan_reports_unquoted_path(self):
        out = self.out_path()
        self.scanner.scan_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertTrue(
            _has_entry(entries, self.NAME, "DB_PASSWORD", "Sup3rS3cret!"),
            "entries: %r" % (entries,),
        )


@unittest.skipIf(shutil.which("git") is None, "git not available")
class DottedKeywordTest(_TempRepoMixin, unittest.TestCase):
    """The "." of the keyword api.key is not "any character". The "+" line
    filter already drops apiXkey=... lines from the results, so only the git
    command shows the difference: unescaped, git log -G would also list the
    apiXkey commit."""

    def setUp(self):
        self.init_repo()
        self.commit_files({"other.env": b"apiXkey=Zzz1value1234\n"}, "commit 1")
        self.commit_files({".env": b"api.key=Zzz2value5678\n"}, "commit 2")
        cfg = default_config()
        cfg.keywords = [KeywordGroup(name="dotted", patterns=["api.key"], description="")]
        self.scanner = Scanner(cfg)

    def test_git_log_skips_line_where_dot_is_another_character(self):
        proc = subprocess.run(
            self.scanner._git_log_cmd("api.key", "--all"),
            cwd=self.repo,
            check=True,
            capture_output=True,
            text=True,
            env=_git_log_env(),
        )
        self.assertIn("+api.key=Zzz2value5678", proc.stdout)
        self.assertNotIn("apiXkey", proc.stdout)

    def test_full_scan_reports_only_the_literal_key(self):
        result = self.scanner.scan(self.repo, ScanOptions())
        self.assertTrue(
            _has_secret(result, ".env", "api.key", "Zzz2value5678"),
            "secrets: %r" % (result.secrets,),
        )
        self.assertFalse(
            any(s.key == "apiXkey" for s in result.secrets),
            "secrets: %r" % (result.secrets,),
        )

    def test_stream_scan_reports_only_the_literal_key(self):
        out = self.out_path()
        self.scanner.scan_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertTrue(
            _has_entry(entries, ".env", "api.key", "Zzz2value5678"),
            "entries: %r" % (entries,),
        )
        self.assertFalse(
            any(e["key"] == "apiXkey" for e in entries), "entries: %r" % (entries,)
        )


@unittest.skipIf(shutil.which("git") is None, "git not available")
class NonUtf8KeywordLineTest(_TempRepoMixin, unittest.TestCase):
    """A keyword after a non-UTF-8 byte on the same line must be found.
    Under a UTF-8 locale, git log -G on macOS skips such a line (git -S did
    not); the scanner runs git with LC_ALL=C. Where en_US.UTF-8 is missing,
    or with glibc, the test passes without the fix."""

    def setUp(self):
        self.init_repo()
        patcher = mock.patch.dict(os.environ, {"LC_ALL": "en_US.UTF-8"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.commit_files({".env": b"NOTE=caf\xe9 password Latin1Value\n"}, "add latin-1 line")
        self.scanner = Scanner(default_config())

    def test_full_scan_finds_keyword_after_non_utf8_byte(self):
        result = self.scanner.scan(self.repo, ScanOptions())
        found = [s for s in result.secrets if s.file == ".env" and s.key == "NOTE"]
        self.assertEqual(1, len(found), "secrets: %r" % (result.secrets,))
        self.assertTrue(
            any(h.value.endswith("Latin1Value") for h in found[0].history),
            "history: %r" % (found[0].history,),
        )

    def test_stream_scan_finds_keyword_after_non_utf8_byte(self):
        out = self.out_path()
        self.scanner.scan_stream(self.repo, out, ScanOptions())
        entries = _read_jsonl(out)
        self.assertTrue(
            any(
                e["file"] == ".env" and e["key"] == "NOTE"
                and e["value"].endswith("Latin1Value")
                for e in entries
            ),
            "entries: %r" % (entries,),
        )


@unittest.skipIf(shutil.which("git") is None, "git not available")
class ScanBothMergeTest(_TempRepoMixin, unittest.TestCase):
    """Like the Go ScanBoth, scan_both merges a key found in history and in
    the working tree into one Secret holding the values of both."""

    OLD = "Old1Secret!"
    NEW = "New2Secret!"

    def setUp(self):
        self.init_repo()
        self.scanner = Scanner(default_config())
        self.commit_files({".env": ("DB_PASSWORD=%s\n" % self.OLD).encode()}, "add env")

    def db_password(self, result):
        found = [s for s in result.secrets if s.file == ".env" and s.key == "DB_PASSWORD"]
        self.assertEqual(1, len(found), "secrets: %r" % (result.secrets,))
        return found[0]

    def test_history_value_and_current_value_share_the_key(self):
        # Changed in the working tree, not committed: OLD is only in
        # history, NEW only in the working tree.
        with open(os.path.join(self.repo, ".env"), "w") as f:
            f.write("DB_PASSWORD=%s\n" % self.NEW)

        result = self.scanner.scan_both(self.repo, ScanOptions())
        secret = self.db_password(result)
        self.assertEqual([self.OLD, self.NEW], [h.value for h in secret.history])
        self.assertEqual(2, secret.change_count)
        self.assertEqual(1, len(secret.history[0].commits))
        self.assertEqual(1, secret.total_occurrences)
        self.assertEqual(["Test"], secret.authors)
        self.assertEqual(1, result.secrets_found)
        self.assertEqual(2, result.total_values)

    def test_value_in_history_and_current_keeps_its_commits(self):
        result = self.scanner.scan_both(self.repo, ScanOptions())
        secret = self.db_password(result)
        self.assertEqual([self.OLD], [h.value for h in secret.history])
        self.assertEqual(1, secret.change_count)
        self.assertEqual(1, len(secret.history[0].commits))
        self.assertEqual(["Test"], secret.history[0].authors)
        self.assertEqual(1, result.total_values)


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
