package tui

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Drilmo/git-secret-scanner/internal/cleaner"
	"github.com/Drilmo/git-secret-scanner/internal/config"
	"github.com/Drilmo/git-secret-scanner/internal/scanner"
)

// e2eGitLocalEnvVars are the variables that point git at a repository (git
// rev-parse --local-env-vars, as in internal/scanner/scanner_test.go). Set
// by a git hook, they would send the test's git calls, and those of the
// scanner and of the cleaning tools, to another repository.
var e2eGitLocalEnvVars = []string{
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

// e2eValues are the secret values planted in the test repository.
var e2eValues = []string{"OldPass2023!", "NewPass2024!", "abcd1234efgh", "tok_9f8e7d6c", "MailP4ss!"}

// e2eIsolateGit isolates git, and the tools it runs, from the user's and
// the system configuration: git-filter-repo crashes on some global
// configurations (a key without a value).
func e2eIsolateGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// git reads the global ignore file $XDG_CONFIG_HOME/git/ignore (else
	// ~/.config/git/ignore) even with GIT_CONFIG_GLOBAL=/dev/null.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, k := range e2eGitLocalEnvVars {
		if _, ok := os.LookupEnv(k); ok {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
}

func e2eGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func e2eWrite(t *testing.T, repo, name, content string) {
	t.Helper()
	path := filepath.Join(repo, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// e2eWorkingRepo builds a repository that is not a fresh clone: four
// commits, so four reflog entries for HEAD. .env has uppercase keys and its
// password changes between two commits; it is then removed from the index
// but kept on disk, untracked. web/.env stays tracked.
func e2eWorkingRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	e2eGit(t, repo, "init", "-q")
	e2eGit(t, repo, "config", "user.name", "Test")
	e2eGit(t, repo, "config", "user.email", "test@example.com")
	e2eGit(t, repo, "config", "commit.gpgsign", "false")

	e2eWrite(t, repo, "app.go", "package main\n")
	e2eGit(t, repo, "add", "app.go")
	e2eGit(t, repo, "commit", "-q", "-m", "init")

	e2eWrite(t, repo, ".env", "DB_PASSWORD=OldPass2023!\nAPI_KEY=abcd1234efgh\nSECRET_TOKEN=tok_9f8e7d6c\nDB_HOST=localhost\n")
	e2eWrite(t, repo, "web/.env", "SMTP_PASSWORD=MailP4ss!\n")
	e2eGit(t, repo, "add", "-f", ".env", "web/.env")
	e2eGit(t, repo, "commit", "-q", "-m", "add env")

	e2eWrite(t, repo, ".env", "DB_PASSWORD=NewPass2024!\nAPI_KEY=abcd1234efgh\nSECRET_TOKEN=tok_9f8e7d6c\nDB_HOST=localhost\n")
	e2eGit(t, repo, "commit", "-q", "-a", "-m", "rotate")

	e2eGit(t, repo, "rm", "-q", "--cached", ".env")
	e2eGit(t, repo, "commit", "-q", "-m", "stop tracking .env")
	return repo
}

// TestCleanE2EOnWorkingRepo runs the whole flow of the TUI on a repository
// that is not a fresh clone: scan Both, the scan file written by the TUI's
// saveResultToFile, then the clean that startClean runs once the user has
// confirmed (ViewCleanConfirm). Nothing may be left in the history, in the
// files, or for a new scan.
func TestCleanE2EOnWorkingRepo(t *testing.T) {
	for _, tc := range []struct {
		tool    string
		program string // the program the tool needs
	}{
		// git filter-repo runs the git-filter-repo program found on PATH.
		{"filter-repo", "git-filter-repo"},
		// The tree filter of git filter-branch runs perl.
		{"filter-branch", "perl"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			e2eIsolateGit(t)
			if _, err := exec.LookPath(tc.program); err != nil {
				t.Skipf("%s not installed", tc.program)
			}
			repo := e2eWorkingRepo(t)
			if n := strings.Count(e2eGit(t, repo, "reflog", "HEAD"), "\n"); n < 2 {
				t.Fatalf("the test repository must not look like a fresh clone: %d reflog entries", n)
			}

			s := scanner.New(config.DefaultConfig())
			scan, err := s.ScanBoth(repo, scanner.ScanOptions{Branch: "--all"})
			if err != nil {
				t.Fatalf("ScanBoth: %v", err)
			}
			found := map[string]bool{}
			for _, v := range scanner.GetAllValues(scan) {
				found[v] = true
			}
			for _, v := range e2eValues {
				if !found[v] {
					t.Fatalf("scan did not find %q; found %v", v, scanner.GetAllValues(scan))
				}
			}

			// Outside the repository: the scan file holds the values.
			scanFile := filepath.Join(t.TempDir(), "secrets.json")
			if err := saveResultToFile(scan, scanFile); err != nil {
				t.Fatalf("saveResultToFile: %v", err)
			}
			loaded, err := cleaner.LoadSecretsFromJSON(scanFile)
			if err != nil {
				t.Fatalf("LoadSecretsFromJSON: %v", err)
			}
			if loaded.Source != "both" {
				t.Fatalf("source = %q, want both", loaded.Source)
			}

			// The form values after "No, clean directly", then the
			// confirmation: the clean that the TUI starts.
			inputPath, repoPath, tool, dryRun := scanFile, repo, tc.tool, false
			m := Model{
				cleanInputPath: &inputPath,
				cleanRepoPath:  &repoPath,
				cleanTool:      &tool,
				cleanDryRun:    &dryRun,
			}
			msg, ok := m.startClean()().(cleanDoneMsg)
			if !ok {
				t.Fatal("startClean did not return a cleanDoneMsg")
			}
			if msg.err != nil {
				t.Fatalf("clean: %v", msg.err)
			}
			if msg.result == nil || !msg.result.Success {
				t.Fatalf("clean failed: %+v", msg.result)
			}
			if msg.result.Tool != tc.tool {
				t.Errorf("tool = %q, want %q", msg.result.Tool, tc.tool)
			}

			// The backup, outside the repository, still holds the secrets:
			// the results screen gives its path and says so.
			bundle := msg.result.BackupBundle
			if bundle == "" {
				t.Fatalf("no backup bundle: %+v", msg.result)
			}
			top, err := filepath.EvalSymlinks(repo)
			if err != nil {
				t.Fatal(err)
			}
			if rel, err := filepath.Rel(top, bundle); err == nil && !strings.HasPrefix(rel, "..") {
				t.Errorf("the bundle %s is inside the repository", bundle)
			}
			e2eGit(t, repo, "bundle", "verify", bundle)
			view := Model{cleanResult: msg.result}.viewCleanResults()
			for _, want := range []string{bundle, "git clone", "holds the secrets"} {
				if !strings.Contains(view, want) {
					t.Errorf("the results screen has no %q:\n%s", want, view)
				}
			}

			history := e2eGit(t, repo, "log", "--all", "-p")
			for _, v := range e2eValues {
				if strings.Contains(history, v) {
					t.Errorf("%q is still in git log --all -p", v)
				}
			}
			if !strings.Contains(history, "***REMOVED***") {
				t.Errorf("git log --all -p has no ***REMOVED***:\n%s", history)
			}
			// Nor in any object of the repository, reachable or not.
			objects := e2eGit(t, repo, "cat-file", "--batch-all-objects", "--batch")
			for _, v := range e2eValues {
				if strings.Contains(objects, v) {
					t.Errorf("%q is still in an object of the repository", v)
				}
			}

			err = filepath.WalkDir(repo, func(path string, d fs.DirEntry, err error) error {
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
				for _, v := range e2eValues {
					if strings.Contains(string(content), v) {
						t.Errorf("%q is still in %s", v, path)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			again, err := s.ScanBoth(repo, scanner.ScanOptions{Branch: "--all"})
			if err != nil {
				t.Fatalf("ScanBoth after clean: %v", err)
			}
			if again.SecretsFound != 0 {
				t.Errorf("new scan found %d secrets: %+v", again.SecretsFound, again.Secrets)
			}
		})
	}
}
