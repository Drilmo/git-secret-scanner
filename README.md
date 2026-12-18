# Git Secret Scanner & Cleaner

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.21+-00ADD8?style=for-the-badge&logo=go" alt="Go">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Charm-TUI-FF69B4?style=for-the-badge" alt="Charm">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
</p>

Interactive terminal tool to scan, analyze, and clean passwords/secrets from Git history.

Available in **two versions**:

| Version | Requirements | Interface | Dependencies |
|---------|-------------|-----------|-------------|
| **Go** (original) | Go 1.21+ | Rich TUI (Bubbletea) | Charm ecosystem |
| **Python** (enterprise) | Python 3.10+ | Interactive CLI | **Zero** (standard library only) |

The Python version is designed for **enterprise environments** where Go or pre-built binaries are not available. See [ENTERPRISE.md](ENTERPRISE.md) for deployment details.

## Features

- **Interactive interface** — No CLI flags to remember
- **Optimized scanning** — Uses `git log -G` to list only the commits that add or remove a line holding a keyword, value changes included (case-insensitive by default)
- **3 scan modes** — Full, Fast, Stream for different repo sizes
- **3 scan sources** — Current files, Git history, or both
- **Configurable patterns** — Multiple regex formats for key-value extraction
- **Smart analysis** — See who changes secrets, frequency, CSV export
- **Safe cleaning** — Supports git-filter-repo, BFG, and filter-branch
- **Memory efficient** — Streaming mode for multi-GB repositories

## Screenshot

```
   _____ _ _     _____                     _
  / ____(_) |   / ____|                   | |
 | |  __ _| |_ | (___   ___  ___ _ __ ___ | |_
 | | |_ | | __|\___ \ / _ \/ __| '__/ _ \| __|
 | |__| | | |_ ____) |  __/ (__| | |  __/| |_
  \_____|_|\__|_____/ \___|\___|_|  \___| \__|
                                Scanner & Cleaner

  ▸ Scan Repository
    Search for passwords and secrets in git history

    Analyze Results
    View statistics, authors, and frequency of changes

    Clean History
    Remove secrets from git history (rewrite commits)

    Check Tools
    Verify and install cleaning tools (git-filter-repo, BFG)

    Quit
    Exit the application

  ↑/↓: navigate • enter: select • esc: quit
```

## Installation

### Go version (from source)

```bash
git clone https://github.com/Drilmo/git-secret-scanner.git
cd git-secret-scanner

# Build
go build -o gitsecret ./cmd/gitsecret

# Run
./gitsecret
```

### Python version (no build needed)

```bash
git clone https://github.com/Drilmo/git-secret-scanner.git
cd git-secret-scanner/python

# Run directly
python3 gitsecret.py

# Or as a module
python3 -m gitsecret
```

No `pip install`, no compilation, no internet access required. Python 3.10+ only.

### Install git-filter-repo (optional, recommended for cleaning)

`git-filter-repo` is an **external git tool** used by the cleaning feature. It is **not** a dependency of this project — the built-in `git-filter-branch` always works as a fallback.

```bash
# macOS (Homebrew)
brew install git-filter-repo

# Ubuntu/Debian
sudo apt install git-filter-repo

# pip (if available)
pip install git-filter-repo

# Manual: git-filter-repo is a single Python script
# https://github.com/newren/git-filter-repo
```

---

## Usage

### Go version

```bash
./gitsecret
```

Navigate with arrow keys, select with Enter, go back with Esc.

### Python version

```bash
python3 gitsecret.py
```

Navigate with numbered menus, type values at prompts.

---

## Main Menu

The main menu provides 5 options:

| # | Option | Description |
|---|--------|-------------|
| 1 | **Scan Repository** | Search for passwords and secrets in git history |
| 2 | **Analyze Results** | View statistics, authors, and frequency of changes |
| 3 | **Clean History** | Remove secrets from git history (rewrite commits) |
| 4 | **Check Tools** | Verify and install cleaning tools |
| 5 | **Quit** | Exit the application |

---

## 1. Scan Repository

Scans a git repository for secrets (passwords, tokens, API keys, etc.) using `git log -G`, which lists every commit that adds or removes a line holding a keyword, so a changed value (`DB_PASSWORD=old` → `DB_PASSWORD=new`) is found too.

### Scan Form Options

| Option | Default | Description |
|--------|---------|-------------|
| **Repository Path** | `.` | Path to the git repository to scan. Can be relative or absolute. |
| **Scan Mode** | `full` | How to perform the scan (see table below). |
| **Source** | `both` | What to scan (see table below). |
| **Branch** | `--all` | Git branch or ref to scan. Use `--all` for all branches, `main` for a single branch. |
| **Output File** | `secrets.json` | Where to save scan results. Extension determines format (`.json` or `.jsonl`). |
| **Configuration** | Built-in defaults | Pattern configuration to use. Press `Ctrl+E` (Go) or enter a path (Python) to change. |

### Scan Modes

| Mode | Description | Memory | Speed | Output Format |
|------|-------------|--------|-------|---------------|
| **Full** | Scans all history, aggregates and deduplicates results into a single structured JSON file. Best for most repositories. | Moderate | Medium | `.json` |
| **Stream** | Writes each finding immediately to file as JSONL (one JSON object per line). Best for very large repositories where full mode runs out of memory. | Minimal | Medium | `.jsonl` |
| **Fast** | Quick check of current files only, no history traversal. Useful for a rapid assessment. | Low | Fast | `.json` |

### Scan Sources

| Source | What is scanned | Use case |
|--------|----------------|----------|
| **Both** | Current files (HEAD + untracked) **and** full git history (all commits) | Most thorough, recommended default |
| **Current** | Only files currently in the working directory (HEAD + untracked) | Quick check of current state |
| **History** | Only git commit history (all branches, all commits) | Find secrets that were removed from current files but still exist in history |

### Scan Output

**JSON format** (`.json`) — Aggregated results:
```json
{
  "repository": ".",
  "branch": "--all",
  "secretsFound": 42,
  "totalValues": 156,
  "secrets": [
    {
      "file": "config/database.yml",
      "key": "password",
      "type": "password",
      "changeCount": 5,
      "totalOccurrences": 12,
      "authors": ["Alice", "Bob"],
      "history": [...]
    }
  ],
  "scanDate": "2024-01-15T10:30:00Z"
}
```

**JSONL format** (`.jsonl`) — One entry per line:
```json
{"file":"config/db.yml","key":"password","value":"secret123","maskedValue":"se******23","type":"password","commit":"abc1234","author":"Alice","date":"2024-01-15T10:30:00Z"}
```

The results file holds the secret values in clear text. The Go TUI writes it readable by you only (mode `0600`, also when the file already existed), and its results screen warns when the file is in a git work tree that does not ignore it (`git check-ignore`), since a `git add` could then commit it: add it to `.gitignore`, or write it outside the repository.

### How Scanning Works

1. For each keyword group (password, secret, token, api_key, etc.), runs:
   ```
   git log --all -G<keyword> -i --pretty=format:COMMIT_START|%H|%an|%aI -p
   ```
   `-G` lists every commit that adds or removes a line matching the keyword (escaped to match literally), so a changed value is found even when the number of occurrences stays the same. `-i` makes the search case-insensitive, the default; it is dropped when `caseSensitive` is `true`.
2. Parses the diff output to find lines containing the keyword
3. Applies extraction patterns (regex) to extract key-value pairs
4. Filters out false positives (code patterns, URLs, common placeholders)
5. Deduplicates and aggregates results

---

## 2. Analyze Results

Loads scan results and computes statistics: who commits secrets, which files are most impacted, and how often secrets change.

### Analyze Form Options

| Option | Default | Description |
|--------|---------|-------------|
| **Input File** | `secrets.json` | Path to scan results file. Accepts `.json` (full scan) or `.jsonl` (stream scan). |
| **CSV Output File** | `secrets_analysis.csv` | Where to export the detailed CSV report for spreadsheet analysis. |

### Analysis Output

Displays:

- **Global statistics** — Total entries, unique secrets, unique values
- **Top 10 authors** — Who commits/modifies secrets most frequently, with bar chart
- **Top 10 files** — Files containing the most secrets
- **Type breakdown** — Distribution by secret type (password, token, api_key, etc.)
- **Detailed secrets** — Each secret with change count, authors, date range, masked values

### CSV Export

The CSV file uses semicolon (`;`) separator with UTF-8 BOM for Excel compatibility.

**Columns:**

| Column | Description |
|--------|-------------|
| `File` | File path containing the secret |
| `Key` | The key/variable name (e.g., `password`, `api_key`) |
| `Type` | Secret type category (e.g., `password`, `token`, `aws`) |
| `ChangeCount` | Number of different values this secret has had |
| `TotalOccurrences` | Total number of times this secret appears across commits |
| `Authors` | Comma-separated list of authors who touched this secret |
| `AuthorCount` | Number of distinct authors |
| `FirstSeen` | Date of earliest commit containing this secret |
| `LastSeen` | Date of most recent commit containing this secret |
| `DaysActive` | Number of days between first and last seen |
| `Values` | Pipe-separated masked values (e.g., `se****23 \| xK****jL`) |

---

## 3. Clean History

Removes secrets from git history and/or current files by replacing them with `***REMOVED***`.

### Clean Form Options

| Option | Default | Description |
|--------|---------|-------------|
| **Scan Results File** | `secrets.json` | JSON or JSONL file containing secrets to remove (output from Scan). |
| **Repository Path** | `.` | Path to the git repository to clean. |
| **History Tool** | `auto` | Tool to use for rewriting git history (see table below). |
| **Dry Run** | `Yes` | Simulate the operation without making changes. Always recommended first. |
| **Proceed** | `Cancel` | Final confirmation before starting. |

If **Dry Run = No**, a second confirmation prompt appears:

> **WARNING: This will rewrite git history!**
> Every branch and tag is rewritten. A backup of the repository (a git bundle, next to it) is written first: it holds the secrets.
> A force push is needed afterwards: `git push --force --all && git push --force --tags`
> git-filter-repo also removes the `origin` remote; the results screen shows how to add it back.
> All collaborators will need to re-clone the repository.

In the Go TUI, this confirmation lets git-filter-repo rewrite a repository that is not a fresh clone (`--force`). Before any history rewrite, the clean checks the repository. It stops, and changes nothing, when:

- the repository path is a subfolder: give the top level of the repository;
- a tracked file has uncommitted changes (staged or not). With source **both**, files that are in the scan results are allowed (see below). Untracked files, such as the scan results file, do not matter;
- a tracked file is marked assume-unchanged or skip-worktree, since `git status` hides its changes;
- a merge, cherry-pick, revert or rebase is in progress, or a file has unresolved conflicts;
- there are stash entries, which the rewrite would drop: apply or drop them first;
- HEAD is detached and the tool is BFG or git-filter-branch, which would leave HEAD on the old commits;
- the repository is a shallow clone (`git clone --depth`): the rewrite would cut its history at the shallow boundary, and its backup could not be restored. Fetch the whole history first (`git fetch --unshallow`);
- the history tool cannot run (git-filter-repo not installed, or neither `bfg` nor a working `bfg.jar` with `java`): this is checked before the backup is written.

With source **both**, uncommitted changes to files that are in the scan results are kept: they are set aside during the rewrite, then put back with the secrets replaced (staged changes come back unstaged). Until they are back, a copy stays in `.git/gitsecret-setaside/`, so that an interrupted clean loses nothing; Ctrl+C is ignored while the clean runs.

With source **both**, the history is rewritten first. The current files are cleaned only if that worked, and the clean reports a failure if a listed file still holds a secret afterwards.

If a tool fails after it has rewritten some refs, the clean says so, and resets the index to the new HEAD. A bare repository, such as a `git clone --mirror` copy, can be cleaned too: only its history is rewritten, as it has no current files.

**Backup (Go TUI).** Once these checks pass, and before anything is changed, the clean writes a backup of the whole repository: a `git bundle` of every branch, tag and other ref with all their history (`git bundle create --all`), checked with `git bundle verify`. It goes in the folder that holds the repository (for a linked work tree inside the main one, the folder that holds the main one), or in the temp folder when that folder is not writable, under a name such as `myrepo-before-clean-20240115-103000.bundle`, readable by you only. It is never written inside a work tree or a git directory, where `git add -A` would pick it up: when the folder that holds the repository is itself in one (a submodule, a bare repository that holds its work trees, a repository inside a dotfiles repository), the bundle goes to the nearest folder above that is in none, or to the temp folder. If no folder is outside a repository and writable, or the backup cannot be written for another reason, the clean stops and changes nothing. The results screen gives its path. To get the repository back as it was before the clean: `git clone <bundle> <folder>` (`git clone --mirror <bundle> <folder>` restores every ref as it was). The bundle holds commits only, not uncommitted changes, and **it still holds the secrets**: delete it once you have checked the clean. When the tool fails without changing any ref, the bundle is deleted, since the repository is as it was. A clean of the current files only rewrites no history, and writes no bundle.

### Cleaning Tools

| Tool | Installation | Speed | Recommendation |
|------|-------------|-------|----------------|
| **git-filter-repo** | `brew install git-filter-repo` or `pip install git-filter-repo` | Fast | **Recommended**. Modern, safe, well-maintained. |
| **BFG Repo Cleaner** | `brew install bfg`, or a `bfg.jar` in the folder gitsecret is started from (run with `java -jar`) | Fast | Good alternative. Requires Java. |
| **git-filter-branch** | Built-in (no install; the Go TUI needs `perl`, present on macOS and Linux) | Slow | **Always available** as fallback. |

When set to `auto`, the tool selects the best available: filter-repo > BFG > filter-branch.

### Cleaning Source (auto-detected)

The cleaner auto-detects the source from the scan results file:

| Source | What happens | When detected |
|--------|-------------|---------------|
| **current** | Replaces secrets in working directory files only. No history rewrite. | Scan was "current files only" |
| **history** | Rewrites git commit history. Tracked files follow the cleaned HEAD; untracked files are left as they are. | Scan was "history only" |
| **both** | Replaces in current files **and** rewrites history. | Scan included both sources |

### What Cleaning Preserves and Modifies

**Preserved:**
- All commits, messages, authors, dates
- Branches and tags structure
- File structure and non-secret content

**Modified:**
- Secret values replaced with `***REMOVED***`
- Commit SHA hashes change (unavoidable consequence of history rewriting)

### Cleaning Example

```diff
# Before
db.password=Sup3rS3cr3t!2024
api.secret=sk_live_a1b2c3d4e5f6g7h8i9j0

# After
db.password=***REMOVED***
api.secret=***REMOVED***
```

### Dry Run Output

When dry run is enabled, the tool shows:
- Target (current/history/both)
- Tool that would be used
- Number of secrets to remove
- Number of regex patterns
- Preview of first 10 secret values (masked)

### Post-Clean Next Steps

**After cleaning current files only:**
1. Review changes: `git diff`
2. Commit: `git commit -a -m 'Remove secrets'` (not `git add -A`: it would also commit untracked files such as `.env`, or the scan results file, which holds the secrets)
3. Push: `git push`
4. Rotate all exposed credentials

**After cleaning git history:**
1. Verify: `git log -p -S 'secret_value'`
2. If git-filter-repo removed the `origin` remote, add it back: `git remote add origin <url>` (the Go TUI's results screen shows the URL)
3. Force push: `git push --force --all`
4. Force push tags: `git push --force --tags`
5. Notify collaborators to re-clone
6. Once all is checked, delete the backup bundle (Go TUI): it still holds the secrets
7. Rotate all exposed credentials

---

## 4. Check Tools

Shows the installation status of cleaning tools and provides installation instructions.

### Tool Status Display

| Tool | Status | Description |
|------|--------|-------------|
| **git-filter-repo** | Installed / Not installed | Recommended — Fast and safe |
| **BFG Repo Cleaner** | Installed / Not installed | Alternative — Java based |
| **git-filter-branch** | Always available | Built-in — Slow but always works |

### Installation Methods (Go TUI)

In the Go version, selecting a non-installed tool shows installation methods:

**git-filter-repo:**
| Method | Command |
|--------|---------|
| Homebrew (macOS) | `brew install git-filter-repo` |
| pip (Python) | `pip install git-filter-repo` |
| pip3 (Python 3) | `pip3 install git-filter-repo` |
| apt (Ubuntu/Debian) | `sudo apt install -y git-filter-repo` |

**BFG:**
| Method | Command |
|--------|---------|
| Homebrew (macOS) | `brew install bfg` |

---

## Keyboard Shortcuts (Go TUI)

| Key | Action |
|-----|--------|
| `↑/↓` or `j/k` | Navigate menus |
| `Enter` | Select / Confirm |
| `Esc` | Go back / Cancel |
| `Ctrl+E` | Open configuration (in Scan form) |
| `Backspace` | Go up one directory (in file browser) |
| `Ctrl+C` | Quit (ignored while a clean runs) |

---

## Configuration

The scanner looks for configuration in this order:

1. Custom path (via `Ctrl+E` in Go TUI or input in Python)
2. `./patterns.json`
3. `./config/patterns.json`
4. `~/.config/git-secret-scanner/patterns.json`
5. Built-in defaults

### Configuration Management (Go TUI)

The configuration menu (accessible via `Ctrl+E` from the Scan form or from the main menu) provides:

| Option | Description |
|--------|-------------|
| **View Current** | Shows loaded keyword groups, settings (min/max length, case sensitivity), and first 5 ignored values |
| **Create New** | Creates a new `patterns.json` file with all built-in defaults, at a path you specify |
| **Select Config** | Choose from discovered config files (built-in defaults, local `.json` files, home directory config) or browse the filesystem |

### Example patterns.json

```json
{
  "extractionPatterns": [
    {
      "name": "key_equals_value",
      "pattern": "^\\s*([a-zA-Z_][\\w.$/-]*)\\s*=\\s*(.+)$",
      "valueGroup": 2,
      "description": "Standard key=value format"
    },
    {
      "name": "yaml_colon",
      "pattern": "^\\s*([a-zA-Z_][\\w._-]*)\\s*:\\s+['\"]?([^'\"\\n=]+)['\"]?\\s*$",
      "valueGroup": 2,
      "description": "YAML key: value format"
    },
    {
      "name": "json_quoted",
      "pattern": "\"([a-zA-Z_][\\w._]*)\"\\s*:\\s*\"([^\"]+)\"",
      "valueGroup": 2,
      "description": "JSON \"key\": \"value\" format"
    },
    {
      "name": "export_env",
      "pattern": "^\\s*export\\s+([A-Z_][A-Z0-9_]*)\\s*=\\s*['\"]?([^'\"\\n]+)['\"]?",
      "valueGroup": 2,
      "description": "Shell export KEY=value format"
    }
  ],
  "keywords": [
    {
      "name": "password",
      "patterns": ["password", "passwd", "pwd", "pass", "mot_de_passe"],
      "description": "Passwords"
    },
    {
      "name": "secret",
      "patterns": ["secret", "client_secret", "app_secret", "api_secret"],
      "description": "Application secrets"
    },
    {
      "name": "api_key",
      "patterns": ["api_key", "apikey", "api-key"],
      "description": "API keys"
    },
    {
      "name": "token",
      "patterns": ["token", "access_token", "auth_token", "bearer"],
      "description": "Authentication tokens"
    }
  ],
  "ignoredValues": ["<empty>", "null", "PLACEHOLDER", "example", "TODO"],
  "ignoredFiles": ["*.md", "*.go", "*.js", "node_modules/**", ".git/**"],
  "excludeBinaryExtensions": [".jar", ".zip", ".png", ".jpg", ".exe"],
  "settings": {
    "minSecretLength": 3,
    "maxSecretLength": 500,
    "caseSensitive": false
  }
}
```

### Extraction Patterns

The scanner supports multiple value formats via configurable regex patterns:

| Format | Example | Default Pattern |
|--------|---------|-----------------|
| Key=Value | `password=secret123` | `key_equals_value` |
| YAML | `password: secret123` | `yaml_colon` |
| JSON | `"password": "secret123"` | `json_quoted` |
| Export | `export PASSWORD=secret123` | `export_env` |

Each pattern specifies:
- `name`: Identifier for the pattern
- `pattern`: Regex with capture groups
- `valueGroup`: Which capture group (1-indexed) contains the secret value
- `description`: Human-readable description

### Default Keyword Groups

| Group | Patterns | Description |
|-------|----------|-------------|
| `password` | password, passwd, pwd, pass, mot_de_passe | Passwords |
| `secret` | secret, client_secret, app_secret, api_secret | Application secrets |
| `api_key` | api_key, apikey, api-key | API keys |
| `token` | token, access_token, auth_token, bearer | Authentication tokens |
| `credentials` | credential, credentials, auth | Credentials |
| `private_key` | private_key, privatekey, private-key, rsa_private | Private keys |
| `connection_string` | connection_string, connectionstring, conn_str, database_url, db_url | Connection strings |
| `oauth` | oauth, client_id, client_secret, refresh_token | OAuth tokens |
| `aws` | aws_access_key, aws_secret, aws_key | AWS credentials |
| `encryption` | encryption_key, encrypt_key, aes_key, cipher | Encryption keys |

### False Positive Filtering

The scanner automatically filters out:

| Filter | Examples |
|--------|---------|
| **Too short/long** | Values < 3 or > 500 characters |
| **Code patterns** | `append(foo)`, `config.Value`, `entry.Date`, `make([]byte)` |
| **URLs** | `https://example.com`, `ssh://git@...` |
| **Exact keyword match** | Value is literally "password", "secret", "token" |
| **Placeholders** | `<empty>`, `null`, `${VAR}`, `{{template}}`, `PLACEHOLDER`, `TODO` |
| **Ignored files** | `*.md`, `*.go`, `*.js`, `*.py`, `node_modules/**`, `.git/**` |
| **Binary files** | `.jar`, `.png`, `.exe`, `.pdf`, etc. |

### Settings

| Setting | Default | Description |
|---------|---------|-------------|
| `minSecretLength` | `3` | Minimum character length for a value to be considered a secret |
| `maxSecretLength` | `500` | Maximum character length |
| `caseSensitive` | `false` | Whether keyword searches are case-sensitive |

---

## Workflow

The recommended workflow is:

```
1. Scan → 2. Analyze → 3. Clean
```

1. **Scan** your repository to find secrets
2. **Analyze** the results to understand scope and impact
3. **Clean** to remove secrets (dry run first, then for real)
4. **Rotate** all exposed credentials

---

## Project Structure

```
.
├── cmd/gitsecret/              # Go: main entry point
├── internal/
│   ├── tui/                    # Go: Terminal UI (bubbletea, huh, lipgloss)
│   │   ├── tui.go              # Main TUI logic, navigation, state machine
│   │   ├── views.go            # View rendering and update handlers
│   │   ├── forms.go            # Huh form definitions
│   │   └── styles.go           # Lipgloss styles and colors
│   ├── scanner/                # Go: Git history scanning
│   ├── analyzer/               # Go: Results analysis & CSV export
│   ├── cleaner/                # Go: History cleaning
│   └── config/                 # Go: Configuration handling
├── python/                     # Python version (enterprise)
│   ├── gitsecret.py            # Launcher: python3 gitsecret.py
│   └── gitsecret/
│       ├── __init__.py         # Package metadata
│       ├── __main__.py         # python3 -m gitsecret
│       ├── config.py           # Configuration management
│       ├── scanner.py          # Git history scanning
│       ├── analyzer.py         # Results analysis & CSV export
│       ├── cleaner.py          # History cleaning
│       ├── tui.py              # Interactive CLI
│       └── styles.py           # ANSI colors and formatting
├── config/                     # Default pattern files
│   ├── patterns.default.json   # Default configuration schema
│   └── patterns.schema.json    # JSON Schema validation
├── ENTERPRISE.md               # Enterprise deployment guide (French)
├── CLAUDE.md                   # Developer guidelines
├── go.mod
└── README.md
```

---

## License

MIT
