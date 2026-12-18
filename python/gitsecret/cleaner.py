import contextlib
import dataclasses
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple


@dataclasses.dataclass
class CleanOptions:
    """Options for cleaning secrets from git history.

    force: set once the user confirmed the history rewrite (the Clean menu
    sets it after its "yes", see tui.clean_options). git-filter-repo gets
    --force: without it, it refuses any repository that is not a fresh
    clone. BFG gets --no-blob-protection: history is rewritten before the
    current files, so the last commit still holds the secrets and must be
    cleaned too. The uncommitted-changes check of Cleaner.clean is made
    whether or not force is set.

    no_backup: do not write the backup bundle (git bundle of the whole
    repository, outside it) that Cleaner.clean otherwise writes before it
    rewrites history. Without a bundle nothing brings the old history back.
    """
    tool: str = "auto"
    source: str = "both"
    file_paths: Optional[Dict[str, bool]] = None
    dry_run: bool = False
    force: bool = False
    no_backup: bool = False
    on_progress: Optional[Callable[[str], None]] = None


@dataclasses.dataclass
class CleanResult:
    """Result of a cleaning operation.

    backup_bundle is the path of the git bundle written before history was
    rewritten, "" when none was (dry run, source "current", no_backup, or a
    clean refused before the backup). It is set as soon as the bundle exists,
    so also on a clean that failed afterwards. The file holds the old
    history, secrets included.
    """
    tool: str = ""
    source: str = ""
    secrets_removed: int = 0
    patterns_used: int = 0
    files_modified: int = 0
    success: bool = False
    message: str = ""
    backup_bundle: str = ""
    dry_run: bool = False
    preview_secrets: Optional[List[str]] = None


@dataclasses.dataclass
class LoadSecretsResult:
    """Result of loading secrets from a file."""
    secrets: List[str]
    file_paths: List[str]
    file_map: Dict[str, int]
    source: str


def _command_succeeds(cmd: List[str]) -> bool:
    """True when cmd runs and exits with status 0. A missing program, one
    that cannot be run, a timeout or any other exit status give False."""
    try:
        completed = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def has_filter_repo() -> bool:
    """Check if git-filter-repo is available: "git filter-repo --version"
    exits with status 0 (git answers "not a git command" with status 1)."""
    return _command_succeeds(["git", "filter-repo", "--version"])


def _default_bfg_jar() -> str:
    """bfg.jar of the current directory, as an absolute path. A program
    started from a directory that was deleted since has no current directory
    (os.getcwd fails): the module must still import, so the relative name is
    kept."""
    try:
        return os.path.abspath("bfg.jar")
    except OSError:
        return "bfg.jar"


# The bfg.jar of "java -jar bfg.jar": the one in the directory the program
# was started from, made absolute once, at import, so that has_bfg (run
# there) and _clean_with_bfg (run in the repository) use the same file.
_BFG_JAR = _default_bfg_jar()


def _bfg_command() -> Optional[List[str]]:
    """The command that starts BFG, without its arguments: ["bfg"] when
    "bfg --version" exits with status 0, else ["java", "-jar", <bfg.jar>] when
    "java -jar bfg.jar --version" does, else None. The one place that decides,
    for has_bfg and for the clean: the clean runs what was found, not the
    first command that happens to exist."""
    for command in (["bfg"], ["java", "-jar", _BFG_JAR]):
        if _command_succeeds(command + ["--version"]):
            return command
    return None


def has_bfg() -> bool:
    """Check if BFG is available: "bfg --version", or else
    "java -jar bfg.jar --version", exits with status 0 (_bfg_command)."""
    return _bfg_command() is not None


def get_available_tools() -> Dict[str, bool]:
    """Get dict of available tools."""
    return {
        "filter-repo": has_filter_repo(),
        "bfg": has_bfg(),
        "filter-branch": True,
    }


def mask_secret(value: str) -> str:
    """Mask a secret value: show first 2 and last 2 chars, replace middle with asterisks."""
    if len(value) <= 4:
        return "****"
    mask_len = min(len(value) - 4, 16)
    return value[:2] + ("*" * mask_len) + value[-2:]


# Commit of a value found in the working tree: "current" in the Go output
# (in the commits of a full scan and the commit of a stream line), "HEAD" in
# a Python scan_current_stream line. History commits are hashes.
_WORKING_TREE_COMMITS = frozenset({"current", "HEAD"})

# End of the branch of a scan that read history and the working tree: the Go
# ScanBoth and the Python scan_both both write "<branch> + current files".
_BOTH_SOURCES_BRANCH_SUFFIX = " + current files"


def _is_cleanable(value) -> bool:
    """Like the Go loaders: an empty value, or one that already holds
    REMOVED (***REMOVED***), is not a secret to clean."""
    return isinstance(value, str) and value != "" and "REMOVED" not in value


def _commit_source(commit) -> str:
    """Source of one commit: "current" for a working-tree marker, "history"
    for any other non-empty commit, "" when there is no commit."""
    if not isinstance(commit, str) or not commit:
        return ""
    return "current" if commit in _WORKING_TREE_COMMITS else "history"


def _source_of(sources) -> str:
    """The Go rule, over the set of sources seen: "current" when only
    working-tree values were seen, "history" when only history values were,
    otherwise "both" (also when none was: the clean then covers both)."""
    if sources == {"current"}:
        return "current"
    if sources == {"history"}:
        return "history"
    return "both"


def _longest_first(values) -> List[str]:
    """The distinct values, longest first, then in alphabetical order: a
    secret that contains a shorter one is replaced before it, in the regex
    alternation given to filter-repo and in _clean_current_files."""
    return sorted(set(values), key=lambda v: (-len(v), v))


def _add_file(file_paths: List[str], file_map: Dict[str, int], fp) -> None:
    """Record fp, a non-empty string, once in file_paths and count it."""
    if not isinstance(fp, str) or not fp:
        return
    if fp not in file_map:
        file_paths.append(fp)
    file_map[fp] = file_map.get(fp, 0) + 1


class _CleanRefused(Exception):
    """A check made before history is rewritten failed. Nothing was changed:
    no backup bundle, no temp directory, no tool run."""


class _BackupFailed(Exception):
    """The backup bundle could not be written, in either place. Nothing was
    changed and no partial file is left; str() is the reason."""


def _run_git(cwd: str, *args: str, timeout: int = 30) -> bytes:
    """stdout of "git <args>" run in cwd. Raises CalledProcessError (its
    stderr captured), TimeoutExpired, or OSError (no git, no cwd)."""
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, check=True, timeout=timeout
    ).stdout


def _git_exit_status(cwd: str, *args: str, timeout: int = 30) -> int:
    """Exit status of "git <args>" run in cwd, its output discarded. Raises
    TimeoutExpired or OSError (no git, no cwd)."""
    return subprocess.run(
        ["git", *args], cwd=cwd, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=timeout,
    ).returncode


def _ref_snapshot(cwd: str) -> Optional[bytes]:
    """Every ref and HEAD with the commit it points at ("git for-each-ref",
    "git rev-parse HEAD"), to tell whether a history tool moved any of them.
    None when git fails."""
    try:
        refs = _run_git(cwd, "for-each-ref")
        # No check: HEAD is unborn in an empty repository (the answer is then
        # empty, the same before and after).
        head = subprocess.run(
            ["git", "rev-parse", "-q", "--verify", "HEAD"],
            cwd=cwd, capture_output=True, timeout=30,
        ).stdout
    except (subprocess.SubprocessError, OSError):
        return None
    return refs + b"HEAD " + head


def _inside(path: str, directory: str) -> bool:
    """True when path is directory or something below it (both real paths)."""
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:  # another drive (Windows)
        return False


def _unignored_work_tree(directory: str, name: str) -> Optional[str]:
    """The top level of the git work tree that directory (a real path) is in,
    when a file called name there would not be ignored: a bundle written there
    would sit in that repository as an untracked file, and a "git add -A"
    would commit every secret in clear. None when directory is not in a work
    tree (a bare repository is not one), when git ignores the name (git
    check-ignore exits with status 0), or when git is missing or times out
    (the bundle could not be written then either). Any other answer of
    check-ignore counts as "not ignored": the bundle goes elsewhere."""
    try:
        top = subprocess.run(
            ["git", "-C", directory, "rev-parse", "--show-toplevel"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        )
        if top.returncode != 0:
            return None
        ignored = subprocess.run(
            ["git", "-C", directory, "check-ignore", "-q", "--", os.path.join(directory, name)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if ignored.returncode == 0:
        return None
    return os.fsdecode(top.stdout).strip()


# How many backups of one repository may be written within the same second
# (name, name-2, name-3, ...) before giving up on a directory.
_MAX_BUNDLE_NAMES = 1000


def _create_bundle(
    work_dir: str,
    directory: str,
    base: str,
    stamp: str,
    off_limits: Tuple[str, ...],
) -> str:
    """Write "<base>-before-clean-<stamp>.bundle" in directory (with "-2",
    "-3", ... added to the name while it is taken: an existing file is never
    overwritten) and return its path. The bundle is "git bundle create - --all"
    run in work_dir, on a file this function creates itself, with
    O_CREAT | O_EXCL and mode 0600: the file never exists with other
    permissions, not even while git writes it (git bundle create <path> makes
    a lock file with the default mode, then renames it), it is never someone
    else's file or symbolic link, and git leaves no .lock file in the
    directory. "git bundle verify" must then pass.

    Raises OSError or SubprocessError (git failed, an empty repository has no
    bundle), with no partial file left, also on Ctrl-C and SystemExit. The
    directory must not be, or be inside, one of off_limits (the work tree and
    the git directory, real paths): a bundle there would be in the repository,
    which the rewrite resets, and could be committed with its secrets.
    """
    directory = os.path.realpath(directory)
    for forbidden in off_limits:
        if _inside(directory, forbidden):
            raise OSError(f"{directory} is inside the repository {forbidden}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for attempt in range(1, _MAX_BUNDLE_NAMES + 1):
        suffix = "" if attempt == 1 else f"-{attempt}"
        path = os.path.join(directory, f"{base}-before-clean-{stamp}{suffix}.bundle")
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            continue
        break
    else:
        raise OSError(f"{directory} already holds {_MAX_BUNDLE_NAMES} backups of {base} from {stamp}")
    try:
        with os.fdopen(fd, "wb") as out:
            subprocess.run(
                ["git", "bundle", "create", "-q", "-", "--all"],
                cwd=work_dir, stdout=out, stderr=subprocess.PIPE, check=True,
            )
        subprocess.run(
            ["git", "bundle", "verify", "-q", path],
            cwd=work_dir, capture_output=True, check=True,
        )
    except BaseException:
        try:
            os.remove(path)
        except OSError:
            pass
        raise
    return path


def _exit_on_signal(signum, frame) -> None:
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def _termination_raises_system_exit():
    """SIGHUP (the terminal was closed) and SIGTERM end a Python program at
    once, without running its finally blocks. While this is active they raise
    SystemExit instead, so that the uncommitted changes held in memory are
    put back (Cleaner._rewrite_history) before the program ends. Left alone:
    a signal this system does not have (SIGHUP on Windows), one that is
    ignored (nohup), and all of them outside the main thread, where a
    handler cannot be set."""
    previous = {}
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGHUP", "SIGTERM"):
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            old = signal.getsignal(signum)
            if old is None or old == signal.SIG_IGN:
                continue
            try:
                signal.signal(signum, _exit_on_signal)
            except (OSError, ValueError):
                continue
            previous[signum] = old
    try:
        yield
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)


def _failure_text(e: BaseException) -> str:
    """str(e), followed by the last line git printed on stderr when it was
    captured (CalledProcessError of _run_git)."""
    text = str(e)
    stderr = getattr(e, "stderr", None)
    if stderr:
        if isinstance(stderr, bytes):
            stderr = os.fsdecode(stderr)
        lines = stderr.strip().splitlines()
        if lines:
            text += f" ({lines[-1].strip()})"
    return text


def _tidy_failed_text(reason: str) -> str:
    """The sentence for a reflog expire or gc that failed after the rewrite."""
    return (
        f"git could not clean up after it ({reason}). The old commits stay in "
        "the git database until you run, in the repository: git reflog expire "
        "--expire=now --all, then git gc --prune=now"
    )


def _status_entries(output: bytes) -> List[Tuple[bytes, str, Optional[str]]]:
    """Entries of "git status --porcelain=v1 -z": (XY, path, source), the
    paths relative to the top level. A rename or copy ("R"/"C" in XY) is
    "XY to\\0from\\0": source is "from", else None."""
    entries: List[Tuple[bytes, str, Optional[str]]] = []
    fields = output.split(b"\0")
    i = 0
    while i < len(fields):
        field = fields[i]
        i += 1
        if len(field) < 4:  # the empty field after the last NUL
            continue
        status = field[:2]
        source = None
        if b"R" in status or b"C" in status:
            if i < len(fields) and fields[i]:
                source = os.fsdecode(fields[i])
            i += 1
        entries.append((status, os.fsdecode(field[3:]), source))
    return entries


def _status_paths(output: bytes) -> List[str]:
    """Paths listed by "git status --porcelain=v1 -z", relative to the top
    level. A rename or copy is listed with both paths: the source too (its
    old path is removed from the index)."""
    paths: List[str] = []
    for _, path, source in _status_entries(output):
        paths.append(path)
        if source is not None:
            paths.append(source)
    return paths


def _staged_deletions(output: bytes) -> List[str]:
    """Paths "git status --porcelain=v1 -z" shows as deleted from the index
    only ("D " in XY): the staged deletion of git rm, or of git rm --cached,
    which leaves the file in the work tree, untracked."""
    return [path for status, path, _ in _status_entries(output) if status == b"D "]


def _hidden_paths(output: bytes) -> List[str]:
    """Paths "git ls-files -v -z" marks assume-unchanged (a lower-case tag)
    or skip-worktree (tag "S"): git status does not show their changes,
    and the history rewrite would reset them."""
    paths: List[str] = []
    for field in output.split(b"\0"):
        if len(field) < 3:  # the empty field after the last NUL
            continue
        tag = field[:1]
        if tag == b"S" or tag.islower():
            paths.append(os.fsdecode(field[2:]))
    return paths


def _list_paths(paths: List[str], limit: int = 10) -> str:
    """The first limit paths, comma-separated, then ", and N more"."""
    shown = ", ".join(paths[:limit])
    if len(paths) > limit:
        shown += f", and {len(paths) - limit} more"
    return shown


def _repo_relative(repo_path: str, work_dir: str, path: str) -> str:
    """path, given relative to repo_path (as _clean_current_files reads it),
    made relative to work_dir (the top level, a real path) with "/"
    separators, the form git status prints."""
    full = os.path.normpath(os.path.join(os.path.realpath(repo_path), path))
    return os.path.relpath(full, work_dir).replace(os.sep, "/")


# Tree filter of git filter-branch, written to the clean's temp directory and
# run with the Python running the cleaner. filter-branch runs it in its own
# checkout of each commit (the current directory): every regular file has
# each secret of the JSON list (longest first) replaced with ***REMOVED***,
# as bytes, like _clean_current_files. Any error stops filter-branch.
_TREE_FILTER_SCRIPT = '''\
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    secrets = [s.encode("utf-8") for s in json.load(f) if s]
for root, dirs, files in os.walk("."):
    for name in files:
        path = os.path.join(root, name)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        with open(path, "rb") as f:
            data = f.read()
        cleaned = data
        for secret in secrets:
            cleaned = cleaned.replace(secret, b"***REMOVED***")
        if cleaned != data:
            with open(path, "wb") as f:
                f.write(cleaned)
'''

# What git keeps while a rebase, git am, merge, cherry-pick, revert or bisect
# is in progress (resolved with git rev-parse --git-path, so a linked
# worktree's own files are found), the operation, and how to finish or abort
# it. "sequencer" is what a cherry-pick or revert of several commits leaves
# between two steps, when CHERRY_PICK_HEAD and REVERT_HEAD are gone.
_IN_PROGRESS = (
    ("rebase-merge", "rebase", "git rebase --continue, or git rebase --abort"),
    ("rebase-apply", "rebase or git am", "git rebase --abort, or git am --abort"),
    ("MERGE_HEAD", "merge", "git commit, or git merge --abort"),
    ("CHERRY_PICK_HEAD", "cherry-pick", "git cherry-pick --continue, or git cherry-pick --abort"),
    ("REVERT_HEAD", "revert", "git revert --continue, or git revert --abort"),
    (
        "sequencer",
        "cherry-pick or revert",
        "git cherry-pick --continue or --abort, or git revert --continue or --abort",
    ),
    ("BISECT_LOG", "bisect", "git bisect reset"),
)


# The time limit of the history tools (git filter-repo, git filter-branch,
# BFG): none. filter-repo and filter-branch are scripts git runs as child
# processes, and bfg may be a wrapper of java. On a timeout subprocess.run
# kills only the process it started: the child goes on rewriting the
# repository, and its final git reset --hard wipes the uncommitted changes
# put back meanwhile, while the clean reports that nothing changed. A big
# repository can also take longer than any fixed limit. Ctrl-C still reaches
# the tool, which runs in the foreground process group.
_NO_TIME_LIMIT = None


@dataclasses.dataclass
class _Uncommitted:
    """The uncommitted state of the listed files, kept in memory to be put
    back after the history rewrite (Cleaner._put_back)."""

    # Path (relative to the top level) -> (bytes, st_mode) of the file, None
    # for a file deleted from the work tree.
    files: Dict[str, Optional[Tuple[bytes, int]]] = dataclasses.field(default_factory=dict)
    # The paths of "files" staged for deletion (git rm --cached) whose file
    # is still in the work tree: the rewrite puts them back in the index, so
    # they are removed from it again.
    unstage: List[str] = dataclasses.field(default_factory=list)


class Cleaner:
    """Cleans secrets from git repositories."""

    def clean(
        self,
        repo_path: str,
        secrets: List[str],
        opts: CleanOptions,
    ) -> CleanResult:
        """Clean secrets from git history and/or current files.

        Source "history" or "both" rewrites history. Before anything is
        touched (no backup bundle, no temp directory, no tool run), the
        clean is refused, with success False and a message, when: repo_path
        is not in a git repository; a rebase, git am, merge, cherry-pick,
        revert or bisect is in progress; the repository has other
        worktrees; it has stash entries (the reflog expiry would lose
        them); HEAD is detached and the tool is not git-filter-repo (the
        others leave HEAD on the old commits; a bare repository too); a
        tracked file is marked assume-unchanged or skip-worktree (git status
        hides its changes); or a tracked file has staged or unstaged changes
        and is not one of the current files this clean rewrites
        (opts.file_paths for "both", none for "history"). Untracked and
        ignored files are not looked at.

        Once those checks passed, and unless opts.no_backup is set, a backup
        is written before anything is changed: a git bundle of the whole
        repository ("git bundle create --all", then "git bundle verify"),
        outside it, in the parent directory of the top level of the work tree
        (of the git directory for a bare repository), or in the temp
        directory when it cannot be written there, or when that parent is
        inside another git work tree that does not ignore the bundle
        (a submodule: it would sit there untracked), named
        "<directory name>-before-clean-<YYYYmmdd-HHMMSS>.bundle" (never
        overwriting a file: "-2", "-3" ... is added), with mode 0600, and
        its path is result.backup_bundle. It holds the old history, secrets
        included: "git clone <bundle> <folder>" brings it back, and the file
        must be kept private and deleted once the clean is checked. When it
        cannot be written, nothing is changed: success False, the message
        says that the backup could not be written; so for a shallow clone,
        whose bundle could not be cloned back (git fetch --unshallow first,
        or opts.no_backup). It is not written for a
        dry run, nor for source "current" (history is not rewritten). The
        tools rewrite every branch and tag, so a backup branch inside the
        repository would be rewritten too: none is created.

        The uncommitted content of the listed files is kept in memory and
        put back after the rewrite, also on failure, Ctrl-C, SIGHUP and
        SIGTERM (staged changes come back unstaged, except a staged deletion
        of a file that is still in the work tree, git rm --cached, which is
        staged again). A copy of it is also written to a directory of its
        own in the temp directory (0700, outside the repository, named
        gitsecret-uncommitted-*), removed once the content is put back; when
        it cannot be put back that copy stays and the message names it, and
        a SIGKILL leaves it there too. A file that is a symbolic link, in the work tree
        or in the rewritten HEAD, is never written through: it is replaced
        when the saved content is put back, and skipped when the current
        files are cleaned. History is rewritten first, by a tool that is not
        given a time limit: a tool killed on a timeout would leave its own
        children running, and they would rewrite the work tree after the
        content was put back. reflog expire and gc then run, as soon as the
        rewrite succeeded and whatever happens to the current files (the old
        commits would stay in the reflog); one that fails fails the clean.
        The current files are cleaned only when the rewrite succeeded, then
        read again: a secret left in one fails the clean (the message names
        files, never values). Neither reflog expire nor gc runs without a
        history rewrite.

        Source "current" only rewrites the current files (opts.file_paths,
        or every tracked file when it is empty) and checks them: none of
        the checks above is made. A dry run stops before any check.
        """
        result = CleanResult()

        # An empty secret would match everywhere (replace, regex alternation).
        # Longest first: a secret that contains a shorter one must be replaced
        # before it, or the rest of it stays in history (the loaders already
        # sort, a direct caller may not).
        secrets = _longest_first(
            s for s in (secrets or []) if isinstance(s, str) and s
        )
        if not secrets:
            result.success = True
            result.message = "No secrets to clean"
            return result

        if not opts.source:
            opts.source = "both"

        result.source = opts.source
        result.dry_run = opts.dry_run

        if opts.tool == "auto":
            tool = self._select_best_tool()
        else:
            tool = opts.tool

        result.tool = tool

        patterns = self._group_secrets_into_patterns(secrets)
        result.patterns_used = len(patterns)

        if opts.dry_run:
            preview = [mask_secret(s) for s in secrets[:10]]
            result.preview_secrets = preview
            result.success = True
            result.message = f"Dry run: would remove {len(secrets)} secrets using {tool}"
            return result

        rewrite_history = opts.source in ("history", "both")
        clean_files = opts.source in ("current", "both")
        allowed_files = opts.file_paths if opts.file_paths else {}

        work_dir, bare = repo_path, False
        saved = _Uncommitted()
        if rewrite_history:
            try:
                work_dir, bare = self._locate_repo(repo_path)
                self._check_no_operation_in_progress(work_dir)
                self._check_single_worktree(work_dir)
                self._check_no_stash(work_dir)
                # A bare repository too: its HEAD is detached as well.
                self._check_head_attached(work_dir, tool)
                if not bare:
                    # Source "history" rewrites no current file: no dirty
                    # tracked file is allowed, its change would be discarded.
                    saved = self._check_uncommitted(
                        repo_path, work_dir, allowed_files if clean_files else {}
                    )
            except _CleanRefused as e:
                result.message = str(e)  # success stays False; nothing was touched
                return result

            # After every refusal, before anything is changed (the copy of the
            # uncommitted content, the reset, the tool).
            if not opts.no_backup:
                try:
                    result.backup_bundle = self._write_backup(work_dir)
                except _BackupFailed as e:
                    result.message = (
                        f"Cannot clean history: the backup could not be written ({e}). "
                        "Nothing was changed."
                    )
                    return result

        if rewrite_history:
            error = self._rewrite_history(
                work_dir, bare, tool, secrets, patterns, opts, saved
            )
            if error:
                result.message = error
                return result

        # Right after the rewrite, whatever happens to the current files: the
        # old commits stay reachable from the reflog (filter-branch, BFG) and
        # in the git database until then.
        tidy_failure = ""
        if rewrite_history:
            tidy_failure = self._expire_old_commits(work_dir)

        if clean_files:
            current = self._current_files(repo_path, allowed_files)
            modified, failed = self._clean_current_files(repo_path, secrets, current)
            result.files_modified = modified
            # Read the files again: a secret still in one fails the clean.
            left = list(
                dict.fromkeys(failed + self._files_still_holding(repo_path, secrets, current))
            )
            if left:
                shown = _list_paths(left)
                if rewrite_history:
                    result.message = (
                        f"History was cleaned with {tool}, but the secrets could "
                        f"not be removed from {len(left)} current file(s): {shown}"
                    )
                    if tidy_failure:
                        result.message += f". Also, {_tidy_failed_text(tidy_failure)}"
                else:
                    result.message = (
                        f"The secrets could not be removed from "
                        f"{len(left)} current file(s): {shown}"
                    )
                return result

        if tidy_failure:
            result.success = False
            done = f"History was cleaned with {tool}"
            if clean_files:
                done += ", and the current files too"
            result.message = f"{done}, but {_tidy_failed_text(tidy_failure)}"
            return result

        result.success = True
        result.secrets_removed = len(secrets)
        result.message = f"Successfully cleaned {len(secrets)} secrets from {opts.source}"

        return result

    def _write_backup(self, work_dir: str) -> str:
        """Write the backup bundle of the repository whose top level (or git
        directory, when bare) is work_dir, and return its path: in the parent
        directory, else in the temp directory (_create_bundle). Raises
        _BackupFailed, with the reasons of both places, when neither works:
        no partial file is then left. The name is the same in both places.

        The parent directory is not used when it is inside another git work
        tree (a submodule, a repository cloned inside another one) that does
        not ignore the bundle: it would sit there untracked, with every
        secret in clear, until a "git add -A". The temp directory is then
        used. A shallow clone is refused: its bundle passes "git bundle
        verify", but "git clone <bundle>" cannot restore it."""
        try:
            git_dir = os.path.realpath(
                os.fsdecode(_run_git(work_dir, "rev-parse", "--absolute-git-dir").rstrip(b"\n"))
            )
            # git before 2.15 does not know the option and prints it back:
            # not "true", the same as a complete repository.
            shallow = _run_git(work_dir, "rev-parse", "--is-shallow-repository").strip()
        except (subprocess.SubprocessError, OSError) as e:
            raise _BackupFailed(_failure_text(e).rstrip(".")) from e
        if shallow == b"true":
            raise _BackupFailed(
                "the repository is a shallow clone: its bundle could not be cloned "
                "back; run git fetch --unshallow first"
            )
        off_limits = (work_dir, git_dir)
        base = os.path.basename(work_dir.rstrip(os.sep)) or "repository"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        reasons: List[str] = []
        parent = os.path.dirname(work_dir)
        # SIGHUP and SIGTERM end the program without running finally blocks:
        # _create_bundle must be able to remove its partial file.
        with _termination_raises_system_exit():
            for directory, in_parent in ((parent, True), (tempfile.gettempdir(), False)):
                try:
                    if in_parent:
                        outer = _unignored_work_tree(
                            os.path.realpath(directory),
                            f"{base}-before-clean-{stamp}.bundle",
                        )
                        if outer:
                            reasons.append(
                                f"{directory} is inside the git repository {outer}, "
                                "which does not ignore the bundle"
                            )
                            continue
                    return _create_bundle(work_dir, directory, base, stamp, off_limits)
                except (subprocess.SubprocessError, OSError) as e:
                    reason = _failure_text(e).rstrip(".")
                    if reason not in reasons:
                        reasons.append(reason)
        raise _BackupFailed("; ".join(reasons))

    def _expire_old_commits(self, work_dir: str) -> str:
        """Expire the reflog, then drop the unreachable objects: the old
        commits are gone from .git. Returns "" when both succeeded, else why
        not (a failing git is not ignored: the old commits would still be
        there while the clean reports success)."""
        try:
            subprocess.run(
                ["git", "reflog", "expire", "--expire=now", "--all"],
                cwd=work_dir,
                capture_output=True,
                check=True,
                timeout=60,
            )
            # No time limit: git gc runs git repack as a child, which
            # killing gc on a timeout would leave running, and a big
            # repository takes longer than any fixed limit.
            subprocess.run(
                ["git", "gc", "--prune=now", "--aggressive"],
                cwd=work_dir,
                capture_output=True,
                check=True,
            )
        except (subprocess.SubprocessError, OSError) as e:
            return _failure_text(e)
        return ""

    def _locate_repo(self, repo_path: str) -> Tuple[str, bool]:
        """(directory to rewrite history in, bare): the top level of the work
        tree ("git rev-parse --show-toplevel", where git filter-branch must
        run), or the git directory of a bare repository. Real paths. Raises
        _CleanRefused when repo_path is not in a git work tree or repository."""
        try:
            bare = _run_git(repo_path, "rev-parse", "--is-bare-repository").strip() == b"true"
            if bare:
                top = _run_git(repo_path, "rev-parse", "--absolute-git-dir")
            else:
                top = _run_git(repo_path, "rev-parse", "--show-toplevel")
            top = top.rstrip(b"\n")
        except (subprocess.SubprocessError, OSError) as e:
            raise _CleanRefused(
                f"Cannot clean history: {repo_path} is not a git work tree ({_failure_text(e)})"
            ) from e
        if not top:
            raise _CleanRefused(f"Cannot clean history: {repo_path} is not a git work tree")
        return os.path.realpath(os.fsdecode(top)), bare

    def _check_no_operation_in_progress(self, work_dir: str) -> None:
        """Refuse (_CleanRefused) while a rebase, git am, merge, cherry-pick,
        revert or bisect is in progress: filter-repo --force no longer checks
        it, and rewriting history in the middle of one breaks it."""
        for name, operation, hint in _IN_PROGRESS:
            try:
                path = os.fsdecode(
                    _run_git(work_dir, "rev-parse", "--git-path", name).rstrip(b"\n")
                )
            except (subprocess.SubprocessError, OSError) as e:
                raise _CleanRefused(
                    f"Cannot clean history: git rev-parse failed ({_failure_text(e)})"
                ) from e
            # The path is relative to work_dir (the cwd of git) unless absolute.
            if os.path.lexists(os.path.join(work_dir, path)):
                raise _CleanRefused(
                    f"Cannot clean history: a {operation} is in progress. "
                    f"Finish it or abort it first ({hint})."
                )

    def _check_single_worktree(self, work_dir: str) -> None:
        """Refuse (_CleanRefused) when the repository has more than one worktree
        ("git worktree list --porcelain"): filter-repo --force no longer
        checks it, the other worktrees' branches would be rewritten under
        them, and their uncommitted changes are not checked. No -z: it needs
        git 2.36, and every clean, filter-branch included, would be refused
        on an older one."""
        try:
            output = _run_git(work_dir, "worktree", "list", "--porcelain")
        except (subprocess.SubprocessError, OSError) as e:
            raise _CleanRefused(
                f"Cannot clean history: git worktree list failed ({_failure_text(e)})"
            ) from e
        count = sum(1 for line in output.split(b"\n") if line.startswith(b"worktree "))
        if count > 1:
            raise _CleanRefused(
                f"Cannot clean history: the repository has {count} worktrees (git worktree list). "
                "Remove the other worktrees first (git worktree remove <path>, or git worktree "
                "prune for one whose directory is gone): their branches would be rewritten "
                "under them, and their uncommitted changes are not checked."
            )

    def _check_no_stash(self, work_dir: str) -> None:
        """Refuse (_CleanRefused) when the repository has stash entries
        (refs/stash exists). The history tools rewrite refs/stash, filter-repo
        --force no longer checks it, and the reflog expiry after the rewrite
        drops every entry but the newest (git stash list then shows none)."""
        try:
            status = _git_exit_status(work_dir, "rev-parse", "-q", "--verify", "refs/stash")
        except (subprocess.SubprocessError, OSError) as e:
            raise _CleanRefused(
                f"Cannot clean history: git rev-parse --verify refs/stash failed ({_failure_text(e)})"
            ) from e
        if status == 0:
            raise _CleanRefused(
                "Cannot clean history: the repository has stash entries (git stash list). "
                "Apply or drop your stash entries first (git stash pop, git stash drop; "
                "git stash clear drops them all): the clean rewrites history and expires "
                "the reflog, which would lose them."
            )
        if status != 1:
            raise _CleanRefused(
                f"Cannot clean history: git rev-parse --verify refs/stash failed (exit status {status})"
            )

    def _check_head_attached(self, work_dir: str, tool: str) -> None:
        """Refuse (_CleanRefused) a detached HEAD ("git symbolic-ref -q HEAD"
        exits with status 1) for the tools that leave it behind.
        git-filter-repo moves a detached HEAD to the new history; the other
        tools (filter-branch, BFG) only rewrite the branches and tags, so
        HEAD would stay on the old commits, secrets included. A tool other
        than filter-repo is run as filter-branch (see _rewrite_history)."""
        if tool == "filter-repo":
            return
        try:
            status = _git_exit_status(work_dir, "symbolic-ref", "-q", "HEAD")
        except (subprocess.SubprocessError, OSError) as e:
            raise _CleanRefused(
                f"Cannot clean history: git symbolic-ref HEAD failed ({_failure_text(e)})"
            ) from e
        if status == 1:
            raise _CleanRefused(
                f"Cannot clean history: HEAD is detached, and {tool} would leave it "
                "on the old commits, which hold the secrets. Check out a branch "
                "first (git switch <branch>), then run Clean again."
            )
        if status != 0:
            raise _CleanRefused(
                f"Cannot clean history: git symbolic-ref HEAD failed (exit status {status})"
            )

    def _check_uncommitted(
        self,
        repo_path: str,
        work_dir: str,
        allowed_files: Dict[str, bool],
    ) -> _Uncommitted:
        """Refuse (_CleanRefused) when a tracked file other than the listed
        ones (allowed_files, relative to repo_path) has staged or unstaged
        changes: rewriting history resets the work tree (git-filter-repo runs
        git reset --hard) and would discard them. A tracked file marked
        assume-unchanged or skip-worktree is refused too: git status does not
        show its changes. Untracked and ignored files are not looked at: no
        tool deletes or rewrites them, and the scan output file is often one.
        Returns what to keep of the listed files that have uncommitted
        changes (_save_uncommitted)."""
        try:
            flags = _run_git(work_dir, "ls-files", "-v", "-z")
        except (subprocess.SubprocessError, OSError) as e:
            raise _CleanRefused(
                f"Cannot clean history: git ls-files failed ({_failure_text(e)})"
            ) from e
        hidden = _hidden_paths(flags)
        if hidden:
            raise _CleanRefused(
                f"Cannot clean history: {len(hidden)} tracked file(s) are marked "
                "assume-unchanged or skip-worktree, so git status does not show "
                f"their changes: {_list_paths(hidden)}. Clear the marks first "
                "(git update-index --no-assume-unchanged <file>, git update-index "
                "--no-skip-worktree <file>, or git sparse-checkout disable), then "
                "commit any change."
            )

        try:
            output = _run_git(
                work_dir, "status", "--porcelain=v1", "-z", "--untracked-files=no"
            )
        except (subprocess.SubprocessError, OSError) as e:
            raise _CleanRefused(
                f"Cannot clean history: git status failed ({_failure_text(e)})"
            ) from e
        dirty = list(dict.fromkeys(_status_paths(output)))
        listed = {_repo_relative(repo_path, work_dir, p) for p in allowed_files}
        others = [p for p in dirty if p not in listed]
        if others:
            raise _CleanRefused(
                f"Cannot clean history: uncommitted changes in {len(others)} file(s) "
                f"this clean does not rewrite: {_list_paths(others)}. Commit them "
                "first: rewriting history resets the work tree and would discard them."
            )
        return self._save_uncommitted(work_dir, dirty, _staged_deletions(output))

    def _save_uncommitted(
        self,
        work_dir: str,
        paths: List[str],
        staged_deletions: List[str],
    ) -> _Uncommitted:
        """Content (bytes, st_mode) of each path (relative to work_dir), or None
        for a path deleted from the work tree, kept in memory to be put back
        after the history rewrite (_put_back), with the staged_deletions
        among the paths, which the rewrite would put back in the index. Raises
        _CleanRefused for a path that is a symbolic link or not a regular
        file, or that cannot be read."""
        saved = _Uncommitted(unstage=list(dict.fromkeys(staged_deletions)))
        for path in paths:
            full = os.path.join(work_dir, path)
            if not os.path.lexists(full):
                saved.files[path] = None
                continue
            if os.path.islink(full) or not os.path.isfile(full):
                raise _CleanRefused(
                    f"Cannot clean history: {path} has uncommitted changes and is "
                    "not a regular file. Commit it first."
                )
            try:
                with open(full, "rb") as f:
                    data = f.read()
                mode = os.stat(full).st_mode
            except OSError as e:
                raise _CleanRefused(
                    f"Cannot clean history: cannot read {path} to keep its uncommitted changes ({e})"
                ) from e
            saved.files[path] = (data, mode)
        return saved

    def _keep_copy(self, saved: _Uncommitted) -> str:
        """Write the content of saved to a new directory of the temp directory
        (0700, outside the repository, the files under their own paths) and
        return it, "" when there is no content to keep. The only other copy is
        in memory, and the rewrite wipes the work tree: a process that is
        killed meanwhile (SIGKILL), or a content that cannot be put back,
        would lose it. The caller removes the directory once the content is
        put back. Raises OSError (nothing is left behind)."""
        if all(content is None for content in saved.files.values()):
            return ""
        copy_dir = tempfile.mkdtemp(prefix="gitsecret-uncommitted-")
        try:
            for path, content in saved.files.items():
                if content is None:
                    continue
                target = os.path.join(copy_dir, path)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as f:
                    f.write(content[0])
        except BaseException:
            shutil.rmtree(copy_dir, ignore_errors=True)
            raise
        return copy_dir

    def _put_back(self, work_dir: str, saved: _Uncommitted) -> List[str]:
        """Write back what _save_uncommitted kept (None: remove the file
        again), then take the staged deletions out of the index again: the
        rewrite put them back there (git reset --hard), and left alone the
        file would be tracked again. No other path is staged: the index would
        get the file with its secrets. A symbolic link that the rewritten HEAD
        has at a path (a file that was replaced by a link there) is removed
        first: writing through it would overwrite its target, which may be
        outside the repository. Returns the paths that could not be put
        back."""
        failed: List[str] = []
        for path, content in saved.files.items():
            full = os.path.join(work_dir, path)
            try:
                if content is None:
                    if os.path.lexists(full):
                        os.remove(full)
                    continue
                data, mode = content
                os.makedirs(os.path.dirname(full), exist_ok=True)
                if os.path.islink(full):
                    os.unlink(full)
                with open(full, "wb") as f:
                    f.write(data)
                os.chmod(full, stat.S_IMODE(mode))
            except OSError:
                failed.append(path)
        for path in saved.unstage:
            try:
                # --literal-pathspecs: a name such as a[1].env is no glob.
                # -f: the index is not the user's any more, it is the
                # rewritten HEAD. --ignore-unmatch: not in the index (the
                # rewrite stopped before the reset): nothing to take out.
                _run_git(
                    work_dir, "--literal-pathspecs", "rm", "-q", "--cached", "-f",
                    "--ignore-unmatch", "--", path,
                )
            except (subprocess.SubprocessError, OSError):
                if path not in failed:
                    failed.append(path)
        return failed

    def _rewrite_history(
        self,
        work_dir: str,
        bare: bool,
        tool: str,
        secrets: List[str],
        patterns: List[str],
        opts: CleanOptions,
        saved: _Uncommitted,
    ) -> str:
        """Rewrite history with tool in work_dir and leave the work tree on the
        rewritten HEAD, the uncommitted content of the listed files (saved)
        put back, also on failure, Ctrl-C, SIGHUP and SIGTERM. Returns "" on
        success, else the message of the failed clean: one for a failure
        before or in the tool (the current files were not changed), another
        for a failure in the tool after it moved a ref, or after the tool ran
        (history may have been rewritten)."""
        put_back_failed: List[str] = []
        error = ""
        tool_started = False
        tool_ran = False
        copy_dir = ""
        before: Optional[bytes] = None
        with tempfile.TemporaryDirectory(prefix="gitsecret-clean-") as tmp_dir:
            try:
                with _termination_raises_system_exit():
                    if saved.files:
                        # The reset below wipes the work tree: a copy of what
                        # it holds on disk first (see _keep_copy).
                        copy_dir = self._keep_copy(saved)
                        # git filter-branch refuses a dirty tree: the listed
                        # files go back to HEAD while the tool runs; their
                        # content is put back.
                        _run_git(work_dir, "reset", "-q", "--hard", timeout=120)
                    before = _ref_snapshot(work_dir)
                    tool_started = True
                    if tool == "filter-repo":
                        self._clean_with_filter_repo(work_dir, patterns, opts, tmp_dir)
                    elif tool == "bfg":
                        self._clean_with_bfg(work_dir, secrets, opts, tmp_dir)
                    else:
                        self._clean_with_filter_branch(work_dir, secrets, opts, tmp_dir)
                    tool_ran = True
                    self._settle_work_tree(work_dir, tool, bare)
            except (subprocess.SubprocessError, OSError) as e:
                # rstrip: str(CalledProcessError) already ends with a period.
                reason = _failure_text(e).rstrip(".")
                if tool_ran:
                    error = (
                        f"{tool} ran, but the step after it failed: {reason}. "
                        "History may have been rewritten: check git status and "
                        "git log --all before running Clean again. The current "
                        "files were not cleaned."
                    )
                elif tool_started and (before is None or _ref_snapshot(work_dir) != before):
                    # filter-repo ends with its own reset, reflog expire and
                    # gc: it can fail after it moved the refs. When git cannot
                    # tell (no snapshot), the cautious message is the one.
                    error = (
                        f"{tool} failed after it started to rewrite history: "
                        f"{reason}. History may have been rewritten: check git "
                        "status and git log --all before running Clean again. "
                        "The current files were not cleaned."
                    )
                else:
                    error = (
                        f"Failed to clean history with {tool}: {reason}. "
                        "The current files were not changed."
                    )
            finally:
                put_back_failed = self._put_back(work_dir, saved)
                if copy_dir and not put_back_failed:
                    shutil.rmtree(copy_dir, ignore_errors=True)
                    copy_dir = ""
        if put_back_failed:
            lost = (
                "the uncommitted changes of these files could not be put back: "
                + ", ".join(put_back_failed)
            )
            if copy_dir:
                lost += f". A copy of the changes is in {copy_dir}"
            if error:
                error = f"{error} Also, {lost}"
            else:
                error = f"History was cleaned with {tool}, but {lost}"
        return error

    def _settle_work_tree(self, work_dir: str, tool: str, bare: bool) -> None:
        """After the tool ran: delete the refs/original/ refs git filter-branch
        keeps the old history under, then put the index and work tree on the
        rewritten HEAD (BFG leaves them on the old one; filter-repo and
        filter-branch already did it, so the reset changes nothing there).
        A bare repository has no work tree to reset."""
        if tool not in ("filter-repo", "bfg"):
            self._drop_original_refs(work_dir)
        if not bare:
            _run_git(work_dir, "reset", "-q", "--hard", timeout=120)

    def _drop_original_refs(self, work_dir: str) -> None:
        """Delete the refs/original/ refs git filter-branch keeps the old
        history under: git log --all and gc would keep every secret."""
        refs = _run_git(
            work_dir, "for-each-ref", "--format=%(refname)", "refs/original/"
        ).split()
        for ref in refs:
            _run_git(work_dir, "update-ref", "-d", os.fsdecode(ref))

    def _current_files(self, repo_path: str, allowed_files: Dict[str, bool]) -> List[str]:
        """The current files a clean rewrites, relative to repo_path: the keys
        of allowed_files or, when it is empty, every tracked file
        ("git ls-files -z" run in repo_path; [] when git fails)."""
        if allowed_files:
            return list(allowed_files)
        try:
            output = _run_git(repo_path, "ls-files", "-z")
        except (subprocess.SubprocessError, OSError):
            return []
        return [os.fsdecode(p) for p in output.split(b"\0") if p]

    def _clean_current_files(
        self,
        repo_path: str,
        secrets: List[str],
        paths: List[str],
    ) -> Tuple[int, List[str]]:
        """Replace every secret with ***REMOVED*** in paths (relative to
        repo_path, from _current_files). Files are read and written as bytes,
        the secrets encoded in UTF-8 and replaced longest first: the rest of
        a file (line endings, bytes that are not UTF-8) is kept. A symbolic
        link is skipped, like the tree filter of filter-branch does: it would
        be written through, and its target may be outside the repository.
        Returns (files rewritten, files that exist but could not be read or
        rewritten)."""
        needles = [s.encode("utf-8") for s in _longest_first(secrets) if s]
        modified = 0
        failed: List[str] = []

        for path in paths:
            full = os.path.join(repo_path, path)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                with open(full, "rb") as f:
                    data = f.read()
            except OSError:
                failed.append(path)
                continue
            cleaned = data
            for needle in needles:
                cleaned = cleaned.replace(needle, b"***REMOVED***")
            if cleaned == data:
                continue
            try:
                with open(full, "wb") as f:
                    f.write(cleaned)
            except OSError:
                failed.append(path)
                continue
            modified += 1

        return modified, failed

    def _files_still_holding(
        self,
        repo_path: str,
        secrets: List[str],
        paths: List[str],
    ) -> List[str]:
        """The paths (relative to repo_path) of the regular files that still
        hold one of the secrets outside the ***REMOVED*** markers (a secret
        that is part of the marker, such as "MOVED", is not counted), and of
        the files that cannot be read: they could not be checked. A symbolic
        link is skipped: _clean_current_files does not rewrite it."""
        needles = [s.encode("utf-8") for s in secrets]
        left: List[str] = []
        for path in paths:
            full = os.path.join(repo_path, path)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                with open(full, "rb") as f:
                    parts = f.read().split(b"***REMOVED***")
            except OSError:
                left.append(path)
                continue
            if any(needle in part for part in parts for needle in needles):
                left.append(path)
        return left

    def _clean_with_filter_repo(
        self,
        work_dir: str,
        patterns: List[str],
        opts: CleanOptions,
        tmp_dir: str,
    ) -> None:
        """Clean using git-filter-repo, its replacement file in tmp_dir.
        force gives --force (see CleanOptions), and the marker of a previous
        run is removed first. The tool gets no stdin, so it can never wait for
        an answer: it fails instead."""
        path = os.path.join(tmp_dir, "replacements.txt")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for pattern in patterns:
                f.write(f"regex:{pattern}==>***REMOVED***\n")

        cmd = ["git", "filter-repo", "--replace-text", path]
        if opts.force:
            cmd.append("--force")
            # filter-repo leaves <git dir>/filter-repo/already_ran after a
            # run. A marker older than a day makes it ask on stdin whether to
            # continue the previous run, and a recent one makes it treat this
            # run as a continuation of that one: either way, make it a new
            # run. Only a missing file is ignored: any other OSError fails
            # the clean like a tool failure (see _rewrite_history).
            git_dir = os.fsdecode(
                _run_git(work_dir, "rev-parse", "--absolute-git-dir").rstrip(b"\n")
            )
            try:
                os.remove(os.path.join(git_dir, "filter-repo", "already_ran"))
            except FileNotFoundError:
                pass

        subprocess.run(
            cmd,
            cwd=work_dir,
            check=True,
            timeout=_NO_TIME_LIMIT,
            stdin=subprocess.DEVNULL,
        )

    def _clean_with_bfg(
        self,
        work_dir: str,
        secrets: List[str],
        opts: CleanOptions,
        tmp_dir: str,
    ) -> None:
        """Clean using BFG, its replacement file in tmp_dir. BFG is started
        the way _bfg_command found it: "bfg" when it works, else
        "java -jar bfg.jar"; neither raises FileNotFoundError before anything
        is run (the clean then fails like a failing tool, see
        _rewrite_history). force gives --no-blob-protection (see
        CleanOptions). BFG writes its report to <git dir>.bfg-report, which
        for a work tree is <work_dir>/.git.bfg-report, inside it: removed
        afterwards, also on failure, unless it was already there."""
        command = _bfg_command()
        if command is None:
            raise FileNotFoundError(
                f'BFG was not found: neither "bfg --version" nor "java -jar {_BFG_JAR} --version" works'
            )
        path = os.path.join(tmp_dir, "bfg-replacements.txt")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for secret in secrets:
                f.write(secret + "\n")

        args = ["--replace-text", path]
        if opts.force:
            args.append("--no-blob-protection")
        args.append(work_dir)

        report = os.path.join(work_dir, ".git.bfg-report")
        report_existed = os.path.lexists(report)
        try:
            subprocess.run(
                [*command, *args], cwd=work_dir, check=True, timeout=_NO_TIME_LIMIT
            )
        finally:
            if not report_existed:
                shutil.rmtree(report, ignore_errors=True)

    def _clean_with_filter_branch(
        self,
        work_dir: str,
        secrets: List[str],
        opts: CleanOptions,
        tmp_dir: str,
    ) -> None:
        """Clean using git-filter-branch, run in work_dir (the top level of
        the work tree). Its secrets file, tree-filter script and temp
        directory (-d) are in tmp_dir, outside the repository. The tree
        filter is _TREE_FILTER_SCRIPT, run with the Python running the
        cleaner: a failure stops filter-branch. Tags are rewritten too
        (--tag-name-filter cat): otherwise an annotated tag keeps pointing
        at the old commits. FILTER_BRANCH_SQUELCH_WARNING: the user has
        already confirmed, git would sleep 10 s."""
        secrets_file = os.path.join(tmp_dir, "secrets.json")
        with open(secrets_file, "w", encoding="utf-8") as f:
            json.dump(_longest_first(secrets), f)
        script = os.path.join(tmp_dir, "tree_filter.py")
        with open(script, "w", encoding="utf-8", newline="\n") as f:
            f.write(_TREE_FILTER_SCRIPT)

        tree_filter = " ".join(
            shlex.quote(a) for a in (sys.executable or "python3", "-I", script, secrets_file)
        )
        cmd = [
            "git",
            "filter-branch",
            "-f",
            "-d",
            os.path.join(tmp_dir, "rewrite"),
            "--tree-filter",
            tree_filter,
            "--tag-name-filter",
            "cat",
            "--",
            "--all",
        ]

        subprocess.run(
            cmd,
            cwd=work_dir,
            check=True,
            timeout=_NO_TIME_LIMIT,
            env=dict(os.environ, FILTER_BRANCH_SQUELCH_WARNING="1"),
        )

    @staticmethod
    def load_secrets_from_jsonl(path: str) -> LoadSecretsResult:
        """Load secrets from a stream scan (JSONL) file and detect the source.

        Like the Go LoadSecretsFromJSONL, only the lines whose value is
        cleanable (_is_cleanable) give a secret, a file and a source; the
        commit of a line gives its source (_commit_source): "current" (Go)
        or "HEAD" (Python scan_current_stream) for the working tree, a hash
        for history. Unlike Go, a line that is not JSON raises instead of
        being skipped: the clean must not run on part of a damaged file.

        Raises ValueError when a line is not JSON, or when the file has
        lines but none is a scan entry (a JSON object with a "value"): the
        file was not understood. An empty file is a scan that found nothing.
        """
        values: List[str] = []
        file_paths: List[str] = []
        file_map: Dict[str, int] = {}
        sources = set()
        lines = 0
        entries = 0

        with open(path, "r", encoding="utf-8") as f:
            for number, line in enumerate(f, 1):
                if not line.strip():
                    continue
                lines += 1
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as e:
                    raise ValueError(
                        f"{path} was not understood: line {number} is not JSON ({e})"
                    ) from e
                if not isinstance(item, dict) or "value" not in item:
                    continue
                entries += 1
                if not _is_cleanable(item["value"]):
                    continue
                values.append(item["value"])
                _add_file(file_paths, file_map, item.get("file"))
                source = _commit_source(item.get("commit"))
                if source:
                    sources.add(source)

        if lines and not entries:
            raise ValueError(
                f"{path} was not understood: none of its {lines} lines is a "
                'scan entry (a JSON object with a "value")'
            )

        return LoadSecretsResult(
            secrets=_longest_first(values),
            file_paths=file_paths,
            file_map=file_map,
            source=_source_of(sources),
        )

    @staticmethod
    def load_secrets_from_json(path: str) -> LoadSecretsResult:
        """Load secrets from a full scan (JSON) file and detect the source.

        The scan writes ScanResult.to_dict(), the format of the Go
        saveResultToFile: {"branch": ..., "secrets": [{"file", "key",
        "history": [{"value", "commits", ...}]}]}. It is read like the Go
        LoadSecretsFromJSON: the secrets are the cleanable values
        (_is_cleanable) of every history entry, the files those of every
        secret, and each commit gives a source (_commit_source). Two more
        signs of the working tree, for the Python output: a value with no
        commit (Python scan_current records none), and a branch ending with
        " + current files" (Python scan_both keeps only the history commits
        of a value that is also in the working tree).

        The flat format {"results": [{"file", "value", "commit"}]}, or a
        bare list of such entries, is still read, each entry like a JSONL
        line; no writer of this project produced it.

        Raises ValueError when the file is empty, is not JSON, is in neither
        format, or lists entries none of which holds a "value": the file was
        not understood, and the clean must say so instead of reporting that
        there is nothing to clean.
        """
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
        if not text.strip():
            raise ValueError(f"{path} was not understood: it is empty")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"{path} was not understood: it is not JSON ({e})") from e

        values: List[str] = []
        file_paths: List[str] = []
        file_map: Dict[str, int] = {}
        sources = set()
        listed = 0  # secrets (scan format) or entries (flat format)
        entries = 0  # value entries among them
        kind = "entries"

        if isinstance(data, dict) and isinstance(data.get("secrets"), list):
            kind = "secrets"
            branch = data.get("branch")
            if isinstance(branch, str) and branch.endswith(_BOTH_SOURCES_BRANCH_SUFFIX):
                sources.add("current")
            for secret in data["secrets"]:
                listed += 1
                if not isinstance(secret, dict):
                    continue
                _add_file(file_paths, file_map, secret.get("file"))
                history = secret.get("history")
                for value_entry in history if isinstance(history, list) else []:
                    if not isinstance(value_entry, dict) or "value" not in value_entry:
                        continue
                    entries += 1
                    if _is_cleanable(value_entry["value"]):
                        values.append(value_entry["value"])
                    commits = value_entry.get("commits")
                    if not isinstance(commits, list) or not commits:
                        sources.add("current")
                        continue
                    for commit in commits:
                        source = _commit_source(commit)
                        if source:
                            sources.add(source)
        else:
            if isinstance(data, dict) and isinstance(data.get("results"), list):
                results = data["results"]
            elif isinstance(data, list):
                results = data
            else:
                raise ValueError(
                    f"{path} was not understood: it is not a scan result "
                    '(no "secrets" list, nor the older "results" list)'
                )
            for item in results:
                listed += 1
                if not isinstance(item, dict) or "value" not in item:
                    continue
                entries += 1
                if not _is_cleanable(item["value"]):
                    continue
                values.append(item["value"])
                _add_file(file_paths, file_map, item.get("file"))
                source = _commit_source(item.get("commit"))
                if source:
                    sources.add(source)

        if listed and not entries:
            raise ValueError(
                f"{path} was not understood: it lists {listed} {kind} but "
                'none holds a "value"'
            )

        return LoadSecretsResult(
            secrets=_longest_first(values),
            file_paths=file_paths,
            file_map=file_map,
            source=_source_of(sources),
        )

    def _group_secrets_into_patterns(self, secrets: List[str]) -> List[str]:
        """Group secrets into regex patterns (batches of 100)."""
        patterns = []
        batch = []

        for secret in secrets:
            batch.append(re.escape(secret))

            if len(batch) >= 100:
                patterns.append("|".join(batch))
                batch = []

        if batch:
            patterns.append("|".join(batch))

        return patterns

    def _select_best_tool(self) -> str:
        """Select the best available tool."""
        if has_filter_repo():
            return "filter-repo"
        elif has_bfg():
            return "bfg"
        else:
            return "filter-branch"


# Module-level convenience functions (delegates to Cleaner static methods)
def load_secrets_from_jsonl(path: str) -> LoadSecretsResult:
    """Load secrets from a JSONL file and detect source."""
    return Cleaner.load_secrets_from_jsonl(path)


def load_secrets_from_json(path: str) -> LoadSecretsResult:
    """Load secrets from a JSON scan result file and detect source."""
    return Cleaner.load_secrets_from_json(path)
