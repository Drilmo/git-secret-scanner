package cleaner

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// gitLocalEnvVars are the variables that point git at a repository (git
// rev-parse --local-env-vars, as in internal/scanner/scanner_test.go). Set
// by a git hook, they would send the test's git calls, and those of the
// cleaning tools, to another repository.
var gitLocalEnvVars = []string{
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
}

// testSecrets are the values committed by newTestRepo.
var testSecrets = []string{"OldPass2023!", "NewPass2024!", "MailP4ss!"}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeFile(t *testing.T, repo, name, content string) {
	t.Helper()
	path := filepath.Join(repo, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, repo, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(repo, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// needProgram skips the test when program is not on PATH.
func needProgram(t *testing.T, program string) {
	t.Helper()
	if _, err := exec.LookPath(program); err != nil {
		t.Skipf("%s not installed", program)
	}
}

// newTestRepo returns a repository with two commits (so not a fresh clone),
// isolated from the user's and the system git configuration (git-filter-repo
// crashes on some global configurations) and from gitLocalEnvVars:
//
//	app.go    package main
//	.env      DB_PASSWORD=OldPass2023!, then NewPass2024!
//	web/.env  SMTP_PASSWORD=MailP4ss!
func newTestRepo(t *testing.T) string {
	t.Helper()
	needProgram(t, "git")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// git reads the global ignore file $XDG_CONFIG_HOME/git/ignore (else
	// ~/.config/git/ignore) even with GIT_CONFIG_GLOBAL=/dev/null.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, k := range gitLocalEnvVars {
		if _, ok := os.LookupEnv(k); ok {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}

	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "config", "user.name", "Test")
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "commit.gpgsign", "false")
	writeFile(t, repo, "app.go", "package main\n")
	writeFile(t, repo, ".env", "DB_PASSWORD=OldPass2023!\n")
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=MailP4ss!\n")
	runGit(t, repo, "add", "-f", "app.go", ".env", "web/.env")
	runGit(t, repo, "commit", "-q", "-m", "add env")
	writeFile(t, repo, ".env", "DB_PASSWORD=NewPass2024!\n")
	runGit(t, repo, "commit", "-q", "-a", "-m", "rotate")
	return repo
}

// listed is a CleanOptions.FilePaths.
func listed(paths ...string) map[string]bool {
	files := make(map[string]bool, len(paths))
	for _, p := range paths {
		files[p] = true
	}
	return files
}

// snapshot describes the refs, HEAD, the status and every file of repo.
func snapshot(t *testing.T, repo string) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(runGit(t, repo, "for-each-ref", "--format=%(refname) %(objectname)"))
	sb.WriteString(runGit(t, repo, "rev-parse", "HEAD"))
	sb.WriteString(runGit(t, repo, "status", "--porcelain=v1", "--untracked-files=all"))
	err := filepath.WalkDir(repo, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repo, path)
		fmt.Fprintf(&sb, "== %s\n%s", filepath.ToSlash(rel), content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

// assertNotInHistory fails if one of values is in git log --all -p.
func assertNotInHistory(t *testing.T, repo string, values ...string) {
	t.Helper()
	history := runGit(t, repo, "log", "--all", "-p")
	for _, v := range values {
		if strings.Contains(history, v) {
			t.Errorf("%q is still in git log --all -p", v)
		}
	}
}

// assertRefused fails unless res is a refusal that names every one of want,
// and repo is still as before (refs, HEAD, status and files).
func assertRefused(t *testing.T, repo, before string, res *CleanResult, err error, want ...string) {
	t.Helper()
	if err != nil {
		t.Fatalf("Clean: %v", err)
	}
	if res.Success {
		t.Fatalf("Clean succeeded: %+v", res)
	}
	for _, w := range append([]string{"Nothing was changed"}, want...) {
		if !strings.Contains(res.Message, w) {
			t.Errorf("message has no %q: %q", w, res.Message)
		}
	}
	if after := snapshot(t, repo); after != before {
		t.Errorf("Clean changed the repository:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// setAsideDir is the folder where Clean keeps a copy of what it set aside.
func setAsideDir(t *testing.T, repo string) string {
	t.Helper()
	dir, err := gitPath(repo, setAsideDirName)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCleanRefusesUncommittedChanges(t *testing.T) {
	editApp := func(t *testing.T, repo string) {
		writeFile(t, repo, "app.go", "package main\n\n// work in progress\n")
	}
	editListed := func(t *testing.T, repo string) {
		writeFile(t, repo, "web/.env", "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=wip-edit\n")
	}
	stageNew := func(t *testing.T, repo string) {
		writeFile(t, repo, "notes.txt", "staged, not committed\n")
		runGit(t, repo, "add", "notes.txt")
	}
	stageRename := func(t *testing.T, repo string) {
		runGit(t, repo, "mv", "app.go", "main.go")
	}
	for _, tc := range []struct {
		name   string
		tool   string
		source string
		dirty  func(t *testing.T, repo string)
		want   []string // files the message must name
	}{
		// The check comes before any tool runs: none needs to be installed.
		{"unstaged edit, filter-repo", "filter-repo", "both", editApp, []string{"app.go"}},
		{"unstaged edit, bfg", "bfg", "both", editApp, []string{"app.go"}},
		{"unstaged edit, filter-branch", "filter-branch", "both", editApp, []string{"app.go"}},
		{"unstaged edit, history only", "filter-repo", "history", editApp, []string{"app.go"}},
		{"staged new file", "filter-repo", "both", stageNew, []string{"notes.txt"}},
		{"staged rename", "filter-repo", "both", stageRename, []string{"app.go", "main.go"}},
		// Source history does not clean the current files: a listed file
		// would come back with its secrets.
		{"listed file, history only", "filter-repo", "history", editListed, []string{"web/.env"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newTestRepo(t)
			tc.dirty(t, repo)
			// Untracked, like the scan results file: it must not matter.
			writeFile(t, repo, "secrets.json", "untracked\n")
			before := snapshot(t, repo)

			res, err := New().Clean(repo, testSecrets, CleanOptions{
				Tool:      tc.tool,
				Source:    tc.source,
				FilePaths: listed(".env", "web/.env"),
				Force:     true,
			})
			if err != nil {
				t.Fatalf("Clean: %v", err)
			}
			if res.Success {
				t.Fatalf("Clean succeeded over uncommitted changes: %+v", res)
			}
			if !strings.Contains(res.Message, "uncommitted changes") {
				t.Errorf("message does not say why: %q", res.Message)
			}
			for _, f := range tc.want {
				if !strings.Contains(res.Message, f) {
					t.Errorf("message does not name %s: %q", f, res.Message)
				}
			}
			if strings.Contains(res.Message, "secrets.json") {
				t.Errorf("message names an untracked file: %q", res.Message)
			}
			// Same refs, HEAD, status and files.
			if after := snapshot(t, repo); after != before {
				t.Errorf("Clean changed the repository:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

func TestCleanCurrentIgnoresUncommittedChanges(t *testing.T) {
	repo := newTestRepo(t)
	writeFile(t, repo, "app.go", "package main\n\n// work in progress\n")
	head := runGit(t, repo, "rev-parse", "HEAD")

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Source:    "current",
		FilePaths: listed(".env", "web/.env"),
	})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	if got := readFile(t, repo, ".env"); got != "DB_PASSWORD=***REMOVED***\n" {
		t.Errorf(".env = %q", got)
	}
	if got := readFile(t, repo, "app.go"); got != "package main\n\n// work in progress\n" {
		t.Errorf("app.go = %q", got)
	}
	if got := runGit(t, repo, "rev-parse", "HEAD"); got != head {
		t.Errorf("HEAD moved from %s to %s", head, got)
	}
}

// makeListedFilesDirty gives newTestRepo uncommitted changes in files of the
// clean's list (an unstaged edit of web/.env, a staged new conf/app.env)
// and an untracked file outside it.
func makeListedFilesDirty(t *testing.T, repo string) {
	t.Helper()
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=wip-edit\n")
	writeFile(t, repo, "conf/app.env", "API_KEY=abcd1234efgh\n")
	runGit(t, repo, "add", "conf/app.env")
	writeFile(t, repo, "notes.txt", "remember MailP4ss!\n")
}

var dirtyListed = listed(".env", "web/.env", "conf/app.env")

func TestCleanKeepsUncommittedChangesInListedFiles(t *testing.T) {
	for _, tc := range []struct{ tool, program string }{
		{"filter-repo", "git-filter-repo"},
		{"filter-branch", "perl"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			repo := newTestRepo(t)
			needProgram(t, tc.program)
			makeListedFilesDirty(t, repo)
			secrets := append([]string{"abcd1234efgh"}, testSecrets...)

			res, err := New().Clean(repo, secrets, CleanOptions{
				Tool:      tc.tool,
				Source:    "both",
				FilePaths: dirtyListed,
				Force:     true,
			})
			if err != nil || !res.Success {
				t.Fatalf("Clean: %v %+v", err, res)
			}
			assertNotInHistory(t, repo, secrets...)
			for name, want := range map[string]string{
				".env":         "DB_PASSWORD=***REMOVED***\n",
				"web/.env":     "SMTP_PASSWORD=***REMOVED***\nSMTP_USER=wip-edit\n",
				"conf/app.env": "API_KEY=***REMOVED***\n",
				"notes.txt":    "remember MailP4ss!\n", // untracked, not listed
			} {
				if got := readFile(t, repo, name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			// The copy on disk is deleted once the changes are back.
			if _, err := os.Lstat(setAsideDir(t, repo)); !os.IsNotExist(err) {
				t.Errorf("%s is still there: %v", setAsideDir(t, repo), err)
			}
		})
	}
}

func TestSetAsideKeepsACopyOnDisk(t *testing.T) {
	repo := newTestRepo(t)
	makeListedFilesDirty(t, repo)
	indexPath, err := gitPath(repo, "index")
	if err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}

	s, err := setAside(repo, []string{"web/.env", "conf/app.env", "gone.txt"})
	if err != nil {
		t.Fatalf("setAside: %v", err)
	}
	// Reset to HEAD, while the copy holds the changes, for whoever has to
	// recover them after an interrupted clean.
	if got := readFile(t, repo, "web/.env"); got != "SMTP_PASSWORD=MailP4ss!\n" {
		t.Errorf("web/.env after setAside = %q", got)
	}
	dir := setAsideDir(t, repo)
	for name, want := range map[string]string{
		"files/web/.env":     "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=wip-edit\n",
		"files/conf/app.env": "API_KEY=abcd1234efgh\n",
		"index":              string(index),
	} {
		if got := readFile(t, dir, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := readFile(t, dir, "README.txt"); !strings.Contains(got, "gone.txt") {
		t.Errorf("README.txt does not name the absent gone.txt:\n%s", got)
	}

	if err := s.restore(true); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := readFile(t, repo, "web/.env"); got != "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=wip-edit\n" {
		t.Errorf("web/.env after restore = %q", got)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Errorf("%s is still there after restore: %v", dir, err)
	}
}

func TestCleanRefusesWhenAnEarlierCleanWasInterrupted(t *testing.T) {
	repo := newTestRepo(t)
	dir := setAsideDir(t, repo)
	writeFile(t, dir, "files/web/.env", "the only copy of some work\n")
	before := snapshot(t, repo)

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
	})
	assertRefused(t, repo, before, res, err, dir)
	if got := readFile(t, dir, "files/web/.env"); got != "the only copy of some work\n" {
		t.Errorf("the earlier copy changed: %q", got)
	}
}

func TestCleanLeavesRepositoryAsItWasWhenHistoryFails(t *testing.T) {
	repo := newTestRepo(t)
	needProgram(t, "git-filter-repo")
	makeListedFilesDirty(t, repo)
	before := snapshot(t, repo)

	// Without Force, git-filter-repo refuses a repository that is not a
	// fresh clone.
	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: dirtyListed,
		NoBackup:  true,
	})
	if err != nil {
		t.Fatalf("Clean: %v", err)
	}
	if res.Success {
		t.Fatalf("Clean succeeded without Force: %+v", res)
	}
	for _, want := range []string{"git-filter-repo failed", "fresh clone", "Current files were not changed"} {
		if !strings.Contains(res.Message, want) {
			t.Errorf("message has no %q: %q", want, res.Message)
		}
	}
	// Same refs, HEAD, status (index included) and files.
	if after := snapshot(t, repo); after != before {
		t.Errorf("Clean changed the repository:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if _, err := os.Lstat(setAsideDir(t, repo)); !os.IsNotExist(err) {
		t.Errorf("%s is still there: %v", setAsideDir(t, repo), err)
	}
}

func TestCleanReportsAPartlyRewrittenHistory(t *testing.T) {
	repo := newTestRepo(t)
	makeListedFilesDirty(t, repo)
	const url = "https://example.invalid/team/repo.git"
	runGit(t, repo, "remote", "add", "origin", url)

	// A tool that rewrites the branch and removes origin, as
	// git-filter-repo does, then fails.
	fakeHistoryTool(t, func(c *Cleaner, repoPath, tool string, secrets, patterns []string, opts CleanOptions) (*CleanResult, error) {
		writeFile(t, repoPath, ".env", "DB_PASSWORD=***REMOVED***\n")
		runGit(t, repoPath, "commit", "-q", "-a", "-m", "rewritten")
		runGit(t, repoPath, "remote", "remove", "origin")
		return &CleanResult{Message: "fake-tool failed: exit status 1"}, nil
	})

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: dirtyListed,
		Force:     true,
		NoBackup:  true,
	})
	if err != nil {
		t.Fatalf("Clean: %v", err)
	}
	if res.Success {
		t.Fatalf("Clean succeeded: %+v", res)
	}
	if want := "History was partly rewritten with filter-repo, then it failed: fake-tool failed"; !strings.HasPrefix(res.Message, want) {
		t.Errorf("message does not start with %q: %q", want, res.Message)
	}
	if strings.Contains(res.Message, "not changed") {
		t.Errorf("message says something was not changed: %q", res.Message)
	}
	if res.OriginURL != url {
		t.Errorf("OriginURL = %q, want %q", res.OriginURL, url)
	}
	// The uncommitted changes are back on disk, and the index matches the
	// new HEAD: the old index would stage the old .env, secret included.
	for name, want := range map[string]string{
		"web/.env":     "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=wip-edit\n",
		"conf/app.env": "API_KEY=abcd1234efgh\n",
	} {
		if got := readFile(t, repo, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := runGit(t, repo, "diff", "--cached", "--name-only"); got != "" {
		t.Errorf("the index differs from HEAD in: %s", got)
	}
	if _, err := os.Lstat(setAsideDir(t, repo)); !os.IsNotExist(err) {
		t.Errorf("%s is still there: %v", setAsideDir(t, repo), err)
	}
}

func TestCleanRefusesARepositorySubfolder(t *testing.T) {
	repo := newTestRepo(t)
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=wip-edit\n")
	before := snapshot(t, repo)
	top, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}

	for _, source := range []string{"history", "both"} {
		res, err := New().Clean(filepath.Join(repo, "web"), testSecrets, CleanOptions{
			Tool:      "filter-repo",
			Source:    source,
			FilePaths: listed(".env", "web/.env"),
			Force:     true,
		})
		if err == nil {
			res.Message = filepath.ToSlash(res.Message)
		}
		assertRefused(t, repo, before, res, err, "subfolder", filepath.ToSlash(top))
	}
}

func TestCleanRefusesStashEntries(t *testing.T) {
	// The check comes before any tool runs: none needs to be installed.
	for _, tool := range []string{"filter-repo", "bfg", "filter-branch"} {
		t.Run(tool, func(t *testing.T) {
			repo := newTestRepo(t)
			for _, wip := range []string{"first", "second"} {
				writeFile(t, repo, "app.go", "package main\n\n// "+wip+"\n")
				runGit(t, repo, "stash", "-q")
			}
			stashes := runGit(t, repo, "stash", "list")
			before := snapshot(t, repo)

			res, err := New().Clean(repo, testSecrets, CleanOptions{
				Tool:      tool,
				Source:    "both",
				FilePaths: listed(".env", "web/.env"),
				Force:     true,
			})
			assertRefused(t, repo, before, res, err, "stash")
			if got := runGit(t, repo, "stash", "list"); got != stashes {
				t.Errorf("git stash list = %q, want %q", got, stashes)
			}
		})
	}
}

func TestCleanRefusesADetachedHEAD(t *testing.T) {
	// git-filter-repo moves a detached HEAD; the other tools do not.
	for _, tool := range []string{"filter-branch", "bfg"} {
		t.Run(tool, func(t *testing.T) {
			repo := newTestRepo(t)
			runGit(t, repo, "checkout", "-q", "--detach")
			before := snapshot(t, repo)

			res, err := New().Clean(repo, testSecrets, CleanOptions{
				Tool:      tool,
				Source:    "both",
				FilePaths: listed(".env", "web/.env"),
				Force:     true,
			})
			assertRefused(t, repo, before, res, err, "detached")
		})
	}
}

func TestCleanRefusesAStoppedRebaseWithTheRightAdvice(t *testing.T) {
	// A rebase stopped on a conflict also detaches HEAD, but "git switch"
	// is refused during a rebase: the message must be about the rebase.
	repo := newTestRepo(t)
	branch := strings.TrimSpace(runGit(t, repo, "symbolic-ref", "--short", "HEAD"))
	runGit(t, repo, "checkout", "-q", "-b", "other")
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=Other1!\n")
	runGit(t, repo, "commit", "-q", "-a", "-m", "other")
	runGit(t, repo, "checkout", "-q", branch)
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=Mine2!\n")
	runGit(t, repo, "commit", "-q", "-a", "-m", "mine")
	runGit(t, repo, "checkout", "-q", "other")
	if exec.Command("git", "-C", repo, "rebase", "-q", branch).Run() == nil {
		t.Fatal("the rebase did not stop on a conflict")
	}
	if _, err := gitOutput(repo, "symbolic-ref", "-q", "HEAD"); err == nil {
		t.Fatal("HEAD is not detached during the rebase")
	}
	before := snapshot(t, repo)

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-branch",
		Source:    "both",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
	})
	assertRefused(t, repo, before, res, err, "rebase", "git rebase --abort")
	if strings.Contains(res.Message, "git switch") {
		t.Errorf("message advises git switch during a rebase: %q", res.Message)
	}
}

func TestCleanRefusesFlaggedFiles(t *testing.T) {
	repo := newTestRepo(t)
	runGit(t, repo, "update-index", "--assume-unchanged", "app.go")
	writeFile(t, repo, "app.go", "package main\n\n// local only\n")
	runGit(t, repo, "update-index", "--skip-worktree", "web/.env")
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=MailP4ss!\nSMTP_USER=local\n")
	flags := runGit(t, repo, "ls-files", "-v")
	before := snapshot(t, repo)

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
	})
	assertRefused(t, repo, before, res, err,
		"app.go (assume-unchanged)", "web/.env (skip-worktree)", "git update-index --no-assume-unchanged")
	if got := runGit(t, repo, "ls-files", "-v"); got != flags {
		t.Errorf("git ls-files -v = %q, want %q", got, flags)
	}
}

func TestCleanRefusesAMergeInProgress(t *testing.T) {
	repo := newTestRepo(t)
	branch := strings.TrimSpace(runGit(t, repo, "symbolic-ref", "--short", "HEAD"))
	runGit(t, repo, "checkout", "-q", "-b", "other")
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=Other1!\n")
	runGit(t, repo, "commit", "-q", "-a", "-m", "other")
	runGit(t, repo, "checkout", "-q", branch)
	writeFile(t, repo, "web/.env", "SMTP_PASSWORD=Mine2!\n")
	runGit(t, repo, "commit", "-q", "-a", "-m", "mine")
	if exec.Command("git", "-C", repo, "merge", "-q", "other").Run() == nil {
		t.Fatal("the merge did not conflict")
	}
	mergeHead, err := gitPath(repo, "MERGE_HEAD")
	if err != nil {
		t.Fatal(err)
	}
	opts := CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: listed(".env", "web/.env"), // the conflicted file is listed
		Force:     true,
	}

	before := snapshot(t, repo)
	res, err := New().Clean(repo, testSecrets, opts)
	assertRefused(t, repo, before, res, err, "merge is in progress", "git merge --abort")
	if _, err := os.Stat(mergeHead); err != nil {
		t.Errorf("MERGE_HEAD is gone: %v", err)
	}

	// Conflicts left without a merge in progress.
	if err := os.Remove(mergeHead); err != nil {
		t.Fatal(err)
	}
	before = snapshot(t, repo)
	res, err = New().Clean(repo, testSecrets, opts)
	assertRefused(t, repo, before, res, err, "unresolved conflicts", "web/.env")
}

func TestCleanLeavesNoBackupWhenItCannotSetChangesAside(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	repo := newTestRepo(t)
	// A listed file turned into a symlink: setAside only keeps regular files.
	if err := os.Remove(filepath.Join(repo, "web/.env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../app.go", filepath.Join(repo, "web/.env")); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, repo)
	backups := t.TempDir()
	// The tool is probed first: it does not need to be installed here.
	fakeToolsInstalled(t)

	res, err := New().Clean(repo, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
		BackupDir: backups,
	})
	assertRefused(t, repo, before, res, err, "Cannot set aside", "web/.env is not a regular file")
	// The bundle written first is deleted: nothing was changed.
	assertNoBundle(t, backups)
}

func TestCleanBareMirror(t *testing.T) {
	repo := newTestRepo(t)
	needProgram(t, "git-filter-repo")
	mirror := filepath.Join(t.TempDir(), "mirror.git")
	runGit(t, repo, "clone", "-q", "--mirror", "--no-local", repo, mirror)

	res, err := New().Clean(mirror, testSecrets, CleanOptions{
		Tool:      "filter-repo",
		Source:    "both",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
	})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	if res.FilesModified != 0 {
		t.Errorf("FilesModified = %d in a bare repository", res.FilesModified)
	}
	assertNotInHistory(t, mirror, testSecrets...)
}

func TestCleanBFGOnBareMirror(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script as a fake bfg")
	}
	repo := newTestRepo(t)
	mirror := filepath.Join(t.TempDir(), "mirror.git")
	runGit(t, repo, "clone", "-q", "--mirror", "--no-local", repo, mirror)

	// A fake bfg that changes a ref of the repository given last, as a real
	// run does. BFG is not needed: what is tested is what Clean does around
	// it (no git reset --hard without a work tree).
	dir := t.TempDir()
	script := "#!/bin/sh\n[ \"$1\" = --version ] && exit 0\nfor a; do repo=$a; done\nexec git -C \"$repo\" update-ref refs/heads/rewritten HEAD\n"
	if err := os.WriteFile(filepath.Join(dir, "bfg"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, err := New().Clean(mirror, testSecrets, CleanOptions{
		Tool:      "bfg",
		Source:    "history",
		FilePaths: listed(".env", "web/.env"),
		Force:     true,
	})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	if _, err := gitOutput(mirror, "rev-parse", "-q", "--verify", "refs/heads/rewritten"); err != nil {
		t.Errorf("the fake bfg did not run: %v", err)
	}
}

func TestCleanFilterRepoAfterAnOldRun(t *testing.T) {
	repo := newTestRepo(t)
	needProgram(t, "git-filter-repo")
	opts := CleanOptions{Tool: "filter-repo", Source: "history", Force: true}
	if res, err := New().Clean(repo, testSecrets, opts); err != nil || !res.Success {
		t.Fatalf("first Clean: %v %+v", err, res)
	}

	// A previous run more than a day old: git-filter-repo asks on stdin
	// whether to continue it.
	ran, err := gitPath(repo, "filter-repo/already_ran")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ran); err != nil {
		t.Skipf("this git-filter-repo leaves no %s", ran)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(ran, old, old); err != nil {
		t.Fatal(err)
	}

	writeFile(t, repo, ".env", "DB_PASSWORD=Third2025!\n")
	runGit(t, repo, "commit", "-q", "-a", "-m", "rotate again")
	if res, err := New().Clean(repo, []string{"Third2025!"}, opts); err != nil || !res.Success {
		t.Fatalf("second Clean: %v %+v", err, res)
	}
	assertNotInHistory(t, repo, "Third2025!")
}

func TestCleanReportsTheOriginRemoteRemovedByFilterRepo(t *testing.T) {
	repo := newTestRepo(t)
	needProgram(t, "git-filter-repo")
	const url = "https://example.invalid/team/repo.git"
	runGit(t, repo, "remote", "add", "origin", url)

	res, err := New().Clean(repo, testSecrets, CleanOptions{Tool: "filter-repo", Source: "history", Force: true})
	if err != nil || !res.Success {
		t.Fatalf("Clean: %v %+v", err, res)
	}
	removed := exec.Command("git", "-C", repo, "config", "--get", "remote.origin.url").Run() != nil
	switch {
	case removed && res.OriginURL != url:
		t.Errorf("origin was removed, OriginURL = %q, want %q", res.OriginURL, url)
	case !removed && res.OriginURL != "":
		t.Errorf("origin is still there, OriginURL = %q, want empty", res.OriginURL)
	}
}

func TestCleanHistoryWithSpecialCharacters(t *testing.T) {
	values := []string{
		`p.a$s/w0rd`, `quote'and"dq`, "back`tick", `back\slash`, `pipe|bar`,
		`x==>y`, `(x)[y]{z}`, `^caret$`, `a+b*c?d`, `dollar$1end`, `at@sign`,
		`pct%s`, `ünïcödé-pw`,
	}
	for _, tc := range []struct{ tool, program string }{
		{"filter-repo", "git-filter-repo"},
		{"filter-branch", "perl"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			repo := newTestRepo(t)
			needProgram(t, tc.program)
			var content strings.Builder
			for i, v := range values {
				fmt.Fprintf(&content, "K%d=%s\n", i, v)
			}
			writeFile(t, repo, "tricky.txt", content.String())
			runGit(t, repo, "add", "tricky.txt")
			symlink := runtime.GOOS != "windows"
			if symlink {
				if err := os.Symlink("tricky.txt", filepath.Join(repo, "link.txt")); err != nil {
					t.Fatal(err)
				}
				runGit(t, repo, "add", "link.txt")
			}
			runGit(t, repo, "commit", "-q", "-m", "tricky values")
			runGit(t, repo, "tag", "light")
			runGit(t, repo, "tag", "-a", "-m", "annotated", "annotated")

			res, err := New().Clean(repo, values, CleanOptions{
				Tool:      tc.tool,
				Source:    "history",
				FilePaths: listed("tricky.txt"),
				Force:     true,
			})
			if err != nil || !res.Success {
				t.Fatalf("Clean: %v %+v", err, res)
			}
			assertNotInHistory(t, repo, values...)
			for _, tag := range []string{"light", "annotated"} {
				if got := runGit(t, repo, "show", tag+":tricky.txt"); strings.Count(got, "=***REMOVED***\n") != len(values) {
					t.Errorf("tag %s, tricky.txt:\n%s", tag, got)
				}
			}
			if symlink {
				if got := runGit(t, repo, "ls-tree", "HEAD", "link.txt"); !strings.HasPrefix(got, "120000 ") {
					t.Errorf("link.txt is no longer a symlink: %s", got)
				}
			}
		})
	}
}

// fakePrograms puts on PATH only programs named names that exit with code.
func fakePrograms(t *testing.T, code int, names ...string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		script := fmt.Sprintf("#!/bin/sh\nexit %d\n", code)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

func TestToolChecksUseExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts as fake programs")
	}
	// No bfg.jar in the current folder: java is not tried (TestBFGCommand
	// covers a java that fails).
	chdir(t, t.TempDir())
	fakePrograms(t, 1, "git", "bfg", "java")
	if HasFilterRepo() {
		t.Error("HasFilterRepo is true when git filter-repo --version exits 1")
	}
	if HasBFG() {
		t.Error("HasBFG is true when bfg exits 1 and there is no bfg.jar")
	}
	fakePrograms(t, 0, "git", "bfg")
	if !HasFilterRepo() {
		t.Error("HasFilterRepo is false when git filter-repo --version exits 0")
	}
	if !HasBFG() {
		t.Error("HasBFG is false when bfg --version exits 0")
	}
}
