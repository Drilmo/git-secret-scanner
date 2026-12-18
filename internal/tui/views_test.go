package tui

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Drilmo/git-secret-scanner/internal/cleaner"
	tea "github.com/charmbracelet/bubbletea"
)

// While a clean runs, it may hold uncommitted changes set aside: no key may
// quit, or leave the screen.
func TestCleanProgressIgnoresQuitKeys(t *testing.T) {
	for _, key := range []tea.KeyMsg{{Type: tea.KeyCtrlC}, {Type: tea.KeyEsc}} {
		next, cmd := Model{view: ViewCleanProgress}.Update(key)
		if view := next.(Model).view; view != ViewCleanProgress {
			t.Errorf("%s: view = %v, want ViewCleanProgress", key, view)
		}
		if cmd != nil {
			if _, quit := cmd().(tea.QuitMsg); quit {
				t.Errorf("%s quits during a clean", key)
			}
		}
	}
}

func TestCleanFailureShowsTheOriginURL(t *testing.T) {
	const url = "https://example.invalid/team/repo.git"
	m := Model{cleanResult: &cleaner.CleanResult{
		Message:   "History was partly rewritten with filter-repo, then it failed: ...",
		OriginURL: url,
	}}
	if view := m.viewCleanResults(); !strings.Contains(view, "git remote add origin "+url) {
		t.Errorf("the failure screen does not show how to add origin back:\n%s", view)
	}
}

func TestCleanResultsShowTheBackup(t *testing.T) {
	const bundle = "/work/app-before-clean-20240115-103000.bundle"
	m := Model{cleanResult: &cleaner.CleanResult{
		Success:      true,
		Source:       "history",
		Tool:         "filter-repo",
		BackupBundle: bundle,
	}}
	view := m.viewCleanResults()
	for _, want := range []string{
		"Backup of the repository before the clean: " + bundle,
		"git clone " + bundle,
		"It still holds the secrets",
		"delete the backup above",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("the results screen has no %q:\n%s", want, view)
		}
	}
}

// The scan results hold the secret values in clear text: the results screen
// warns when git could commit them, not when git ignores them.
func TestScanResultsWarnWhenGitDoesNotIgnoreTheOutputFile(t *testing.T) {
	e2eIsolateGit(t)
	repo := t.TempDir()
	e2eGit(t, repo, "init", "-q")
	e2eWrite(t, repo, ".gitignore", "ignored.json\n")
	e2eWrite(t, repo, ".env", "DB_PASSWORD=Hunter2Pass!\n")

	for _, tc := range []struct {
		file string
		warn bool
	}{
		{"exposed.json", true},
		{"ignored.json", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			out := filepath.Join(repo, tc.file)
			// Earlier results that everyone can read.
			e2eWrite(t, repo, tc.file, "{}\n")
			if err := os.Chmod(out, 0o644); err != nil {
				t.Fatal(err)
			}

			repoPath, outputPath, mode, source := repo, out, "full", "current"
			m := Model{
				view:           ViewScanProgress,
				scanRepoPath:   &repoPath,
				scanOutputPath: &outputPath,
				scanMode:       &mode,
				scanSource:     &source,
			}
			msg, ok := m.startScan()().(scanDoneMsg)
			if !ok {
				t.Fatal("startScan did not return a scanDoneMsg")
			}
			if msg.err != nil {
				t.Fatalf("scan: %v", msg.err)
			}
			next, _ := m.Update(msg)
			view := next.(Model).View()
			if warned := strings.Contains(view, "git does not ignore it"); warned != tc.warn {
				t.Errorf("warning shown = %v, want %v:\n%s", warned, tc.warn, view)
			}
			if !strings.Contains(view, out) {
				t.Errorf("the results screen does not name %s:\n%s", out, view)
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(out)
				if err != nil {
					t.Fatal(err)
				}
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Errorf("%s has mode %o, want 600", out, perm)
				}
			}
		})
	}
}
