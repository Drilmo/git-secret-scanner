import json
import os
import re
import stat
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Callable
from concurrent.futures import ThreadPoolExecutor

from .config import Config


# Data Classes

@dataclass
class SecretValue:
    """Represents a single secret value found in repository."""
    value: str
    masked_value: str
    commits: List[str] = field(default_factory=list)
    authors: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self):
        """Convert to JSON-serializable dict with camelCase keys."""
        return {
            "value": self.value,
            "maskedValue": self.masked_value,
            "commits": self.commits,
            "authors": list(set(self.authors)),
            "firstSeen": self.first_seen,
            "lastSeen": self.last_seen,
        }


@dataclass
class Secret:
    """Represents a secret found across repository."""
    file: str
    key: str
    type: str
    change_count: int = 0
    total_occurrences: int = 0
    authors: List[str] = field(default_factory=list)
    history: List[SecretValue] = field(default_factory=list)

    def to_dict(self):
        """Convert to JSON-serializable dict with camelCase keys."""
        return {
            "file": self.file,
            "key": self.key,
            "type": self.type,
            "changeCount": self.change_count,
            "totalOccurrences": self.total_occurrences,
            "authors": list(set(self.authors)),
            "history": [v.to_dict() for v in self.history],
        }


@dataclass
class ScanResult:
    """Result of a repository scan."""
    repository: str
    branch: str
    secrets_found: int
    total_values: int
    secrets: List[Secret] = field(default_factory=list)
    scan_date: str = ""

    def to_dict(self):
        """Convert to JSON-serializable dict with camelCase keys."""
        return {
            "repository": self.repository,
            "branch": self.branch,
            "secretsFound": self.secrets_found,
            "totalValues": self.total_values,
            "secrets": [s.to_dict() for s in self.secrets],
            "scanDate": self.scan_date,
        }


@dataclass
class StreamEntry:
    """Single entry in JSONL stream output."""
    file: str
    key: str
    value: str
    masked_value: str
    type: str
    commit: str
    author: str
    date: str

    def to_dict(self):
        """Convert to JSON-serializable dict with camelCase keys."""
        return {
            "file": self.file,
            "key": self.key,
            "value": self.value,
            "maskedValue": self.masked_value,
            "type": self.type,
            "commit": self.commit,
            "author": self.author,
            "date": self.date,
        }


@dataclass
class ScanOptions:
    """Options for scan operations."""
    branch: str = "--all"
    config_path: str = ""
    max_concurrent: int = 4
    on_progress: Optional[Callable[[str], None]] = None


# Helper Functions

def open_private(path: str, encoding: Optional[str] = None, newline: Optional[str] = None):
    """open(path, "w", encoding=encoding, newline=newline), for a file that
    holds secret values in clear (a scan output file): created with mode
    0600, and set to 0600 when it already existed with other permissions
    (0644 from an earlier run). The file is truncated before the mode is
    changed, so the old content is never exposed longer than it already was
    and the new one is only written once the file is private. A file that is
    not a regular file (a pipe, /dev/null) is left as it is; no mode on
    Windows. Raises OSError, and then closes what it opened.
    """
    # O_BINARY: on Windows os.open translates "\n" itself, and the text layer
    # of os.fdopen would translate it a second time.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod") and stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "w", encoding=encoding, newline=newline)


def mask_secret(value: str) -> str:
    """Mask a secret value: show first 2 and last 2 chars, replace middle with asterisks."""
    if len(value) <= 4:
        return "****"

    first_two = value[:2]
    last_two = value[-2:]
    num_asterisks = min(len(value) - 4, 16)

    return first_two + ("*" * num_asterisks) + last_two


def _instant(date: str) -> datetime:
    """Parse an ISO 8601 date into a comparable instant.

    git's %aI dates carry each author's UTC offset, so comparing them as
    strings can misorder them (10:00+05:00 is before 08:00+00:00). Naive
    dates are taken as UTC; unparsable or empty ones sort first.
    """
    try:
        parsed = datetime.fromisoformat(date)
    except (TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


# POSIX extended regex special characters. Before one of them a backslash
# makes it literal; before any other character its meaning is undefined, and
# GNU regex reads \< \> \b \w and others as operators. re.escape is not used
# for that reason: it also escapes "-", "#", "&", "~", "]", "}", spaces and
# other characters that are ordinary in an ERE.
_ERE_SPECIAL_CHARS = frozenset("\\.[()*+?{|^$")


def _escape_ere(text: str) -> str:
    """Return a POSIX extended regex that matches text literally (git log -G)."""
    return "".join("\\" + ch if ch in _ERE_SPECIAL_CHARS else ch for ch in text)


def _git_log_env(keyword: str, case_sensitive: bool) -> Dict[str, str]:
    """Environment of the git log subprocess: os.environ, with LC_ALL=C unless
    that would change what git matches.

    Under a UTF-8 locale, git -G on macOS skips a changed line that holds a
    non-UTF-8 byte before the keyword (git -S did not). In the C locale the
    regex matches bytes, which loses nothing for a case-sensitive search or
    an ASCII keyword. A non-ASCII keyword searched with -i (case-insensitive
    config) keeps the user's locale instead: only a locale-aware git folds
    the case of its letters (clé finds CLÉ), as git -S -i did. The macOS skip
    of such a line then remains.
    """
    env = dict(os.environ)
    if case_sensitive or keyword.isascii():
        env["LC_ALL"] = "C"
    return env


# What follows a backslash in a path that git C-quotes (git's quote_c_style):
# the control characters that have a letter, the double quote and the
# backslash. Any other special byte is written as three octal digits.
_C_ESCAPES = {
    "a": 0x07, "b": 0x08, "t": 0x09, "n": 0x0A, "v": 0x0B, "f": 0x0C,
    "r": 0x0D, '"': 0x22, "\\": 0x5C,
}
# Three octal digits, the first at most 3: one byte, \000 to \377.
_OCTAL_ESCAPE = re.compile(r"[0-3][0-7]{2}")


def _c_unquote(quoted: str) -> Optional[str]:
    """Decode a path that git C-quoted ("we\\"ird.env", "t\\tab.env", with the
    surrounding double quotes), or return None when quoted is not one.

    An octal escape is one byte, not one character: git writes a path byte by
    byte, so the escapes of a multi-byte character (\\303\\251) are put back
    into bytes and the whole path is decoded as UTF-8, with errors="replace"
    like the rest of the git output.
    """
    if len(quoted) < 2 or quoted[0] != '"' or quoted[-1] != '"':
        return None
    body = quoted[1:-1]
    raw = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        i += 1
        if ch == '"':
            # A double quote inside the path is always escaped.
            return None
        if ch != "\\":
            raw += ch.encode("utf-8", errors="replace")
            continue
        if i >= len(body):
            # A lone backslash: the closing quote was escaped.
            return None
        octal = _OCTAL_ESCAPE.match(body, i)
        if octal:
            raw.append(int(octal.group(), 8))
            i += 3
        elif body[i] in _C_ESCAPES:
            raw.append(_C_ESCAPES[body[i]])
            i += 1
        else:
            return None
    return bytes(raw).decode("utf-8", errors="replace")


def _same_sides_path(rest: str) -> Optional[str]:
    """Return p when rest is "a/" + p + " b/" + p, the end of the "diff --git"
    header of a file that keeps its path, or None. Both sides have the same
    length, so the middle of rest is the one place where they can split."""
    n, odd = divmod(len(rest) - len("a/ b/"), 2)
    if n <= 0 or odd or not rest.startswith("a/"):
        return None
    path = rest[2:2 + n]
    if rest[2 + n:5 + n] != " b/" or rest[5 + n:] != path:
        return None
    return path


def _parse_diff_path(line: str) -> Optional[str]:
    """Return the path of a "diff --git" header line, or None when it has none.

    The path is read from the "b/" side. git quotes a path that holds a
    double quote, a backslash or a control character (a tab...), even with
    core.quotePath=false: the header is then 'diff --git "a/x" "b/x"' and the
    path is C-unquoted. Otherwise the header is 'diff --git a/<old> b/<new>',
    and a path may hold " b/" itself (plan b/x.env). When old and new are the
    same, the path is the one for which both halves match (_same_sides_path):
    both sides have the same length, so only the middle split can match, and
    git apply reaches the same answer by trying each space. Otherwise (a
    rename or a copy) it is read up to the end of the line from the first
    " b/", which is wrong when the old path holds " b/": the "+++ " line that
    follows corrects it (_parse_new_path). A rename can also match
    _same_sides_path (q -> 'q b/q b/q' prints 'a/q b/q b/q b/q', read as
    'q b/q'); its "+++ " line corrects it too.
    """
    idx = line.find(' "b/')
    if idx != -1:
        path = _c_unquote(line[idx + 1:])
        if path is None or len(path) <= len("b/"):
            return None
        return path[len("b/"):]
    if line.startswith("diff --git "):
        path = _same_sides_path(line[len("diff --git "):])
        if path is not None:
            return path
    match = re.search(r" b/(.+)$", line)
    return match.group(1) if match else None


def _parse_new_path(line: str) -> Optional[str]:
    """Return the path of the "+++ " line of a diff header, or None for a
    deleted file (+++ /dev/null) or a line that cannot be read.

    git prints this line after the "diff --git" one and before the first
    hunk of every file that has a hunk, so it names the file of every "+"
    line, renamed or not, whatever the header holds. git ends it with a tab
    when the path holds a space ('+++ b/plan b/x.env\\t'); an unquoted path
    cannot hold a tab, which git would quote. A quoted path is C-unquoted as
    in _parse_diff_path.
    """
    name = line[len("+++ "):]
    if name.endswith("\t"):
        name = name[:-1]
    if name.startswith('"'):
        name = _c_unquote(name)
        if name is None:
            return None
    if not name.startswith("b/") or len(name) <= len("b/"):
        return None
    return name[len("b/"):]


# Scanner Class

class Scanner:
    """Scanner performs Git history and current filesystem scanning for secrets."""

    MAX_FILE_SIZE = 1024 * 1024  # 1MB

    def __init__(self, cfg: Config):
        """Initialize scanner with configuration."""
        self.config = cfg
        self.compiled_patterns = cfg.get_compiled_patterns()

    def extract_key_value(self, line: str) -> Tuple[Optional[str], Optional[str], bool]:
        """Try all patterns to extract key-value pair from line.

        Returns:
            Tuple of (key, value, found) where found is True if extraction succeeded.
        """
        for compiled_pattern in self.compiled_patterns:
            match = compiled_pattern.regex.search(line)
            if match:
                groups = match.groups()
                if len(groups) >= compiled_pattern.value_group:
                    # Group indices are 1-based in the compiled_pattern.value_group
                    key = groups[0]
                    value_index = compiled_pattern.value_group - 1
                    if value_index < len(groups):
                        value = groups[value_index]

                        # Skip ignored values
                        if self.config.should_ignore_value(value):
                            continue

                        return key, value, True

        return None, None, False

    def _git_log_cmd(self, keyword: str, branch: str) -> List[str]:
        """Build the git log command that prints, with their diff, the
        commits adding or removing a line that contains keyword.

        -G, not -S: -S only lists commits that change how many times keyword
        occurs, so replacing DB_PASSWORD=old by DB_PASSWORD=new was
        invisible. -G lists every commit with an added or removed line that
        matches, and prints only the matching files of each commit. git
        always compiles the -G pattern as a POSIX extended regex
        (--basic-regexp and --extended-regexp only apply to --grep, --author
        and --committer), hence _escape_ere and no flavour option. -i makes
        it honour settings.case_sensitive == False, like _keyword_in_line.

        -c core.quotePath=false makes git print a non-ASCII path as it is
        (é.env) instead of a quoted name with octal escapes. A path with a
        double quote, a backslash or a control character is still quoted:
        _parse_diff_path reads it. All exclusion pathspecs follow a single
        "--": git reads a second "--" as a literal path and then returns no
        commit.

        --no-color, --src-prefix=a/ and --dst-prefix=b/ pin the diff format
        the parsers read, whatever the user's git config says: color.ui=always
        wraps the "+" and "diff --git" lines in ANSI codes, and
        diff.noprefix=true drops the " b/" that precedes the file name.
        --root shows the root commit as a diff whatever log.showRoot says:
        with log.showRoot=false, a secret added by the first commit of a
        branch would never be listed.
        """
        cmd = ["git", "-c", "core.quotePath=false", "log", branch,
               "-G" + _escape_ere(keyword)]
        if not self.config.settings.case_sensitive:
            cmd.append("-i")
        cmd.extend(["--pretty=format:COMMIT_START|%H|%an|%aI", "-p",
                    "--no-color", "--root",
                    "--src-prefix=a/", "--dst-prefix=b/"])
        if self.config.exclude_binary_extensions:
            cmd.append("--")
            cmd.extend(f":!*{ext}" for ext in self.config.exclude_binary_extensions)
        return cmd

    def _keyword_in_line(self, keyword: str, line: str) -> bool:
        """Line filter matching the pickaxe: case-insensitive unless configured."""
        if self.config.settings.case_sensitive:
            return keyword in line
        return keyword.lower() in line.lower()

    def scan(self, repo_path: str, opts: ScanOptions) -> ScanResult:
        """Full scan using git log -G per keyword (see _git_log_cmd), in parallel.

        Args:
            repo_path: Path to git repository
            opts: Scan options including branch and concurrency

        Returns:
            ScanResult containing found secrets
        """
        repo_path = str(Path(repo_path).resolve())

        # Collect all keywords from config
        keywords = self.config.get_all_keywords()

        # Shared index: file -> key -> value -> SecretValue
        index: Dict[str, Dict[str, Dict[str, SecretValue]]] = {}
        lock = threading.Lock()

        # Parallel processing
        with ThreadPoolExecutor(max_workers=opts.max_concurrent) as executor:
            futures = []
            for i, keyword in enumerate(keywords):
                future = executor.submit(
                    self._search_keyword,
                    repo_path,
                    keyword,
                    opts.branch,
                    index,
                    lock
                )
                futures.append(future)

                if opts.on_progress:
                    opts.on_progress(f"Searching keyword {i+1}/{len(keywords)}: {keyword}")

            # Wait for all to complete
            for future in futures:
                try:
                    future.result()
                except Exception:
                    pass

        # Build result
        secrets = self._build_secrets(index)
        # One per distinct (file, key, value), like the Go countTotalValues.
        total_values = sum(s.change_count for s in secrets)

        result = ScanResult(
            repository=repo_path,
            branch=opts.branch,
            secrets_found=len(secrets),
            total_values=total_values,
            secrets=secrets,
            scan_date=datetime.now().isoformat()
        )

        return result

    def _search_keyword(
        self,
        repo_path: str,
        keyword: str,
        branch: str,
        index: Dict,
        lock: threading.Lock
    ) -> None:
        """Run git log for keyword and extract secrets.

        This method is called in parallel for each keyword. It:
        1. Runs git log -G (see _git_log_cmd) to find the commits adding or
           removing a line that contains keyword
        2. Parses output to extract file paths, commits, and content
        3. Uses regex patterns to extract key-value pairs
        4. Stores results in thread-safe shared index

        An empty keyword is skipped: it would match every line.
        """
        if not keyword:
            return

        try:
            # Build git command
            git_cmd = self._git_log_cmd(keyword, branch)

            # Run git command. stderr is discarded: nobody reads it, and an
            # unread PIPE could fill up and block git. The with block closes the
            # pipes and reaps the process, also when parsing raises.
            # git prints file contents as raw bytes: strict UTF-8 decoding
            # raised UnicodeDecodeError on the first non-UTF-8 byte, and the
            # except below then dropped the rest of the output. "replace"
            # turns such bytes into U+FFFD, as Go's json.Marshal does.
            # LC_ALL=C where it loses no match: see _git_log_env.
            with subprocess.Popen(
                git_cmd,
                cwd=repo_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                env=_git_log_env(keyword, self.config.settings.case_sensitive),
            ) as process:
                current_file = None
                # From a "diff --git" line to the first hunk ("@@") of its
                # file. A "+++ " line there gives the path; in a hunk it is
                # an added line that starts with "++".
                in_header = False
                current_commit = None
                current_author = None
                current_date = None

                for line in process.stdout:
                    line = line.rstrip('\n')

                    # Parse commit header
                    if line.startswith("COMMIT_START|"):
                        parts = line.split("|", 3)  # Split on first 3 pipes only
                        if len(parts) >= 4:
                            current_commit = parts[1]
                            current_author = parts[2]
                            current_date = parts[3]
                        # A new commit: the file of the previous one no longer
                        # applies, whatever its first diff header looks like.
                        current_file = None
                        in_header = False

                    # Parse file path
                    elif line.startswith("diff --git"):
                        # None when the header holds no readable path: the
                        # "+" lines that follow belong to no known file, not
                        # to the previous one.
                        current_file = _parse_diff_path(line)
                        in_header = True

                    elif in_header and line.startswith("+++ "):
                        current_file = _parse_new_path(line)

                    elif line.startswith("@@"):
                        in_header = False

                    # Parse content lines
                    elif line.startswith("+"):
                        if current_file and self._keyword_in_line(keyword, line):
                            content = line[1:]  # Remove leading +

                            # Extract key-value pair
                            key, value, found = self.extract_key_value(content)
                            if found and key and value:
                                # Check ignored files
                                if self.config.should_ignore_file(current_file):
                                    continue

                                masked = mask_secret(value)

                                with lock:
                                    if current_file not in index:
                                        index[current_file] = {}

                                    file_index = index[current_file]

                                    if key not in file_index:
                                        file_index[key] = {}

                                    # One SecretValue per distinct value, like
                                    # the Go index: a key whose value changes
                                    # keeps all its values, each with its own
                                    # commits.
                                    key_values = file_index[key]

                                    if value not in key_values:
                                        key_values[value] = SecretValue(
                                            value=value,
                                            masked_value=masked,
                                            commits=[],
                                            authors=[],
                                            first_seen="",
                                            last_seen=""
                                        )

                                    secret_value = key_values[value]
                                    if current_commit not in secret_value.commits:
                                        secret_value.commits.append(current_commit)
                                    if current_author not in secret_value.authors:
                                        secret_value.authors.append(current_author)

                                    if not secret_value.first_seen or _instant(current_date) < _instant(secret_value.first_seen):
                                        secret_value.first_seen = current_date
                                    if not secret_value.last_seen or _instant(current_date) > _instant(secret_value.last_seen):
                                        secret_value.last_seen = current_date

        except Exception:
            pass

    def _build_secrets(self, index: Dict[str, Dict[str, Dict[str, SecretValue]]]) -> List[Secret]:
        """Convert index dict to sorted Secret list.

        index maps file -> key -> value -> SecretValue. Like the Go
        buildSecrets, each distinct value is one history entry, oldest
        first; change_count is the number of values and total_occurrences
        the number of commits over all of them.
        """
        secrets = []

        for file_path, key_values in index.items():
            for key, values in key_values.items():
                # Determine type from config
                secret_type = "unknown"
                for keyword_group in self.config.keywords:
                    if key in keyword_group.patterns:
                        secret_type = keyword_group.name
                        break

                history = sorted(values.values(), key=lambda v: _instant(v.first_seen))

                authors: List[str] = []
                for secret_value in history:
                    for author in secret_value.authors:
                        if author not in authors:
                            authors.append(author)

                secret = Secret(
                    file=file_path,
                    key=key,
                    type=secret_type,
                    change_count=len(history),
                    total_occurrences=sum(len(v.commits) for v in history),
                    authors=authors,
                    history=history
                )
                secrets.append(secret)

        # Sort by file, then key
        secrets.sort(key=lambda s: (s.file, s.key))

        return secrets

    def scan_stream(
        self,
        repo_path: str,
        output_path: str,
        opts: ScanOptions
    ) -> None:
        """Sequential JSONL streaming per keyword.

        Args:
            repo_path: Path to git repository
            output_path: Output JSONL file path
            opts: Scan options
        """
        repo_path = str(Path(repo_path).resolve())

        # Collect all keywords
        keywords = self.config.get_all_keywords()
        seen: Set[str] = set()

        with open_private(output_path) as f:
            for i, keyword in enumerate(keywords):
                self._stream_keyword(repo_path, keyword, opts.branch, f, seen)

                if opts.on_progress:
                    opts.on_progress(f"Streaming keyword {i+1}/{len(keywords)}: {keyword}")

    def _stream_keyword(
        self,
        repo_path: str,
        keyword: str,
        branch: str,
        file,
        seen: Set[str]
    ) -> None:
        """Stream keyword results to JSONL file.

        Args:
            repo_path: Path to git repository
            keyword: Keyword to search for
            branch: Git branch to search
            file: Open file handle to write JSONL entries
            seen: Set to track already-written entries for deduplication

        An empty keyword is skipped: it would match every line.
        """
        if not keyword:
            return

        try:
            git_cmd = self._git_log_cmd(keyword, branch)

            # stderr is discarded: nobody reads it, and an unread PIPE could
            # fill up and block git. The with block closes the pipes and reaps
            # the process, also when parsing raises. Non-UTF-8 bytes become
            # U+FFFD instead of stopping the scan (see _search_keyword).
            # LC_ALL=C where it loses no match: see _git_log_env.
            with subprocess.Popen(
                git_cmd,
                cwd=repo_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                env=_git_log_env(keyword, self.config.settings.case_sensitive),
            ) as process:
                current_file = None
                in_header = False  # see _search_keyword
                current_commit = None
                current_author = None
                current_date = None

                for line in process.stdout:
                    line = line.rstrip('\n')

                    if line.startswith("COMMIT_START|"):
                        parts = line.split("|", 3)
                        if len(parts) >= 4:
                            current_commit = parts[1]
                            current_author = parts[2]
                            current_date = parts[3]
                        # A new commit: forget the previous commit's file
                        # (see _search_keyword).
                        current_file = None
                        in_header = False

                    elif line.startswith("diff --git"):
                        current_file = _parse_diff_path(line)
                        in_header = True

                    elif in_header and line.startswith("+++ "):
                        current_file = _parse_new_path(line)

                    elif line.startswith("@@"):
                        in_header = False

                    elif line.startswith("+"):
                        if current_file and self._keyword_in_line(keyword, line):
                            content = line[1:]

                            key, value, found = self.extract_key_value(content)
                            if found and key and value:
                                if self.config.should_ignore_file(current_file):
                                    continue

                                # Dedup by file|key|value
                                dedup_key = f"{current_file}|{key}|{value}"
                                if dedup_key in seen:
                                    continue
                                seen.add(dedup_key)

                                # Determine type
                                secret_type = "unknown"
                                for keyword_group in self.config.keywords:
                                    if key in keyword_group.patterns:
                                        secret_type = keyword_group.name
                                        break

                                masked = mask_secret(value)

                                entry = StreamEntry(
                                    file=current_file,
                                    key=key,
                                    value=value,
                                    masked_value=masked,
                                    type=secret_type,
                                    commit=current_commit,
                                    author=current_author,
                                    date=current_date
                                )

                                file.write(json.dumps(entry.to_dict()) + "\n")

        except Exception:
            pass

    def scan_current(self, repo_path: str) -> ScanResult:
        """Walk filesystem and search files for keywords.

        Args:
            repo_path: Path to scan

        Returns:
            ScanResult containing secrets found in current working tree
        """
        repo_path = str(Path(repo_path).resolve())

        index: Dict[str, Dict[str, Dict[str, SecretValue]]] = {}

        # Collect keywords
        keywords = self.config.get_all_keywords()

        # Walk filesystem
        for root, dirs, files in os.walk(repo_path):
            # Skip .git directory
            if ".git" in dirs:
                dirs.remove(".git")

            for filename in files:
                file_path = os.path.join(root, filename)
                rel_path = os.path.relpath(file_path, repo_path)

                # Skip ignored files
                if self.config.should_ignore_file(rel_path):
                    continue

                # Skip binary files
                if any(filename.endswith(ext) for ext in self.config.exclude_binary_extensions):
                    continue

                # Only a regular file, or a link to one, is read: a FIFO would
                # block the open and a device such as /dev/zero has no end.
                if not os.path.isfile(file_path):
                    continue

                # Skip large files
                try:
                    if os.path.getsize(file_path) > self.MAX_FILE_SIZE:
                        continue
                except OSError:
                    continue

                # Read and search file
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        for line_num, line in enumerate(f, 1):
                            for keyword in keywords:
                                if self._keyword_in_line(keyword, line):
                                    key, value, found = self.extract_key_value(line)
                                    if found and key and value:
                                        if rel_path not in index:
                                            index[rel_path] = {}

                                        if key not in index[rel_path]:
                                            index[rel_path][key] = {}

                                        if value not in index[rel_path][key]:
                                            now_iso = datetime.now().isoformat()
                                            index[rel_path][key][value] = SecretValue(
                                                value=value,
                                                masked_value=mask_secret(value),
                                                commits=[],
                                                authors=[],
                                                first_seen=now_iso,
                                                last_seen=now_iso
                                            )
                except Exception:
                    continue

        secrets = self._build_secrets(index)
        total_values = sum(s.change_count for s in secrets)

        return ScanResult(
            repository=repo_path,
            branch="HEAD",
            secrets_found=len(secrets),
            total_values=total_values,
            secrets=secrets,
            scan_date=datetime.now().isoformat()
        )

    def scan_current_stream(self, repo_path: str, output_path: str) -> None:
        """Stream current files to JSONL.

        Args:
            repo_path: Path to scan
            output_path: Output JSONL file path
        """
        repo_path = str(Path(repo_path).resolve())

        # Collect keywords
        keywords = self.config.get_all_keywords()

        seen: Set[str] = set()

        with open_private(output_path) as f:
            for root, dirs, files in os.walk(repo_path):
                if ".git" in dirs:
                    dirs.remove(".git")

                for filename in files:
                    file_path = os.path.join(root, filename)
                    rel_path = os.path.relpath(file_path, repo_path)

                    if self.config.should_ignore_file(rel_path):
                        continue

                    if any(filename.endswith(ext) for ext in self.config.exclude_binary_extensions):
                        continue

                    # Only a regular file, or a link to one, is read: a FIFO would
                    # block the open and a device such as /dev/zero has no end.
                    if not os.path.isfile(file_path):
                        continue

                    try:
                        if os.path.getsize(file_path) > self.MAX_FILE_SIZE:
                            continue
                    except OSError:
                        continue

                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
                            for line in file:
                                for keyword in keywords:
                                    if self._keyword_in_line(keyword, line):
                                        key, value, found = self.extract_key_value(line)
                                        if found and key and value:
                                            dedup_key = f"{rel_path}|{key}|{value}"
                                            if dedup_key in seen:
                                                continue
                                            seen.add(dedup_key)

                                            secret_type = "unknown"
                                            for keyword_group in self.config.keywords:
                                                if key in keyword_group.patterns:
                                                    secret_type = keyword_group.name
                                                    break

                                            entry = StreamEntry(
                                                file=rel_path,
                                                key=key,
                                                value=value,
                                                masked_value=mask_secret(value),
                                                type=secret_type,
                                                commit="HEAD",
                                                author="",
                                                date=datetime.now().isoformat()
                                            )

                                            f.write(json.dumps(entry.to_dict()) + "\n")
                    except Exception:
                        continue

    def scan_both(self, repo_path: str, opts: ScanOptions) -> ScanResult:
        """Combine current + history results, like the Go ScanBoth.

        A (file, key) found in history and in the working tree is one Secret
        whose history holds the values of both: the history values, oldest
        first, then the values found only in the working tree. A value found
        in both keeps its history entry (commits, authors, dates):
        scan_current records no commit for its values, so keeping the
        working-tree entry, as Go does, would drop them. Authors are merged
        without duplicates, change_count is the number of values,
        total_occurrences the number of commits over all values (as in
        _build_secrets) and total_values the sum of change_count, like the
        Go countTotalValues.

        Args:
            repo_path: Path to git repository
            opts: Scan options

        Returns:
            ScanResult combining both history and current findings
        """
        history_result = self.scan(repo_path, opts)
        current_result = self.scan_current(repo_path)

        merged: Dict[Tuple[str, str], Secret] = {}
        for secret in history_result.secrets:
            merged[(secret.file, secret.key)] = secret

        for secret in current_result.secrets:
            existing = merged.get((secret.file, secret.key))
            if existing is None:
                merged[(secret.file, secret.key)] = secret
                continue
            known = {v.value for v in existing.history}
            for secret_value in secret.history:
                if secret_value.value not in known:
                    existing.history.append(secret_value)
                    known.add(secret_value.value)
            for author in secret.authors:
                if author not in existing.authors:
                    existing.authors.append(author)
            existing.change_count = len(existing.history)
            existing.total_occurrences = sum(len(v.commits) for v in existing.history)

        merged_secrets = sorted(merged.values(), key=lambda s: (s.file, s.key))

        return ScanResult(
            repository=repo_path,
            branch=f"{opts.branch} + current files",
            secrets_found=len(merged_secrets),
            total_values=sum(s.change_count for s in merged_secrets),
            secrets=merged_secrets,
            scan_date=datetime.now().isoformat()
        )

    def scan_both_stream(self, repo_path: str, output_path: str, opts: ScanOptions) -> None:
        """Stream the working tree, then history, to one JSONL file.

        The working-tree lines (scan_current_stream, commit "HEAD") come
        first, as in the Go ScanBothStream, then the history lines
        (scan_stream). Each pass is deduplicated on its own (file|key|value).
        A value that is in the working tree and in history therefore gets a
        "HEAD" line and a line with the commit that added it:
        load_secrets_from_jsonl gives "both", and the clean rewrites history
        too. With one set over both passes, as in Go, a .env committed once
        and never changed gave only "HEAD" lines, loaded as "current", and
        its clean left every commit as it was.

        output_path is opened (emptied) first: a file that cannot be written
        fails before the scan, and an older output in the repository is not
        read by the working-tree pass. Each pass writes to a file of its own
        in a temp directory outside the repository, removed at the end: next
        to output_path, often inside the repository, the working-tree pass
        would read it.

        Args:
            repo_path: Path to git repository
            output_path: Output JSONL file path
            opts: Scan options
        """
        seen_current: Set[str] = set()
        seen_history: Set[str] = set()

        with open_private(output_path) as f, tempfile.TemporaryDirectory(prefix="gitsecret-scan-") as tmp:
            current_part = os.path.join(tmp, "current.jsonl")
            history_part = os.path.join(tmp, "history.jsonl")
            self.scan_current_stream(repo_path, current_part)
            self.scan_stream(repo_path, history_part, opts)

            for part, seen in ((current_part, seen_current), (history_part, seen_history)):
                with open(part, 'r') as lines:
                    for line in lines:
                        entry = json.loads(line)
                        dedup = f"{entry['file']}|{entry['key']}|{entry['value']}"
                        if dedup not in seen:
                            seen.add(dedup)
                            f.write(line)

    @staticmethod
    def get_all_values(scan_result: ScanResult) -> List[str]:
        """Extract unique values sorted by length descending.

        Args:
            scan_result: ScanResult to extract values from

        Returns:
            List of unique secret values sorted by length (descending)
        """
        values = set()
        for secret in scan_result.secrets:
            for secret_value in secret.history:
                values.add(secret_value.value)

        return sorted(list(values), key=lambda x: len(x), reverse=True)
