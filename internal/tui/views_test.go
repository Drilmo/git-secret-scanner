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
// warns when git could commit them, not when git ignores them. Every scan
// mode wires the warning on its own.
func TestScanResultsWarnWhenGitDoesNotIgnoreTheOutputFile(t *testing.T) {
	e2eIsolateGit(t)
	repo := t.TempDir()
	e2eGit(t, repo, "init", "-q")
	e2eWrite(t, repo, ".gitignore", "ignored.json\nignored.jsonl\n")
	e2eWrite(t, repo, ".env", "DB_PASSWORD=Hunter2Pass!\n")

	for _, mode := range []string{"full", "fast", "stream"} {
		t.Run(mode, func(t *testing.T) {
			for _, tc := range []struct {
				file string
				warn bool
			}{
				{"exposed.json", true},
				{"ignored.json", false},
			} {
				t.Run(tc.file, func(t *testing.T) {
					out := filepath.Join(repo, tc.file)
					// The file the scan writes: the stream mode sets the .jsonl
					// extension.
					written := out
					if mode == "stream" {
						written = strings.TrimSuffix(out, ".json") + ".jsonl"
					}
					// Earlier results that everyone can read.
					e2eWrite(t, repo, filepath.Base(written), "{}\n")
					if err := os.Chmod(written, 0o644); err != nil {
						t.Fatal(err)
					}

					repoPath, outputPath, scanMode, source := repo, out, mode, "current"
					m := Model{
						view:           ViewScanProgress,
						scanRepoPath:   &repoPath,
						scanOutputPath: &outputPath,
						scanMode:       &scanMode,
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
					if !strings.Contains(view, written) {
						t.Errorf("the results screen does not name %s:\n%s", written, view)
					}
					if runtime.GOOS != "windows" {
						info, err := os.Stat(written)
						if err != nil {
							t.Fatal(err)
						}
						if perm := info.Mode().Perm(); perm != 0o600 {
							t.Errorf("%s has mode %o, want 600", written, perm)
						}
					}
				})
			}
		})
	}
}

// Esc does not leave a running scan: it goes on writing its results file, and
// the warning about that file shows on the results screen that follows.
func TestScanProgressIgnoresEscAndStillWarnsAboutTheOutputFile(t *testing.T) {
	next, cmd := Model{view: ViewScanProgress}.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if view := next.(Model).view; view != ViewScanProgress {
		t.Fatalf("after esc: view = %v, want ViewScanProgress", view)
	}
	if cmd != nil {
		if _, quit := cmd().(tea.QuitMsg); quit {
			t.Error("esc quits during a scan")
		}
	}

	next, _ = next.Update(scanDoneMsg{outputPath: "/repo/secrets.json", workTree: "/repo"})
	m := next.(Model)
	if m.view != ViewScanResults {
		t.Fatalf("after the scan ended: view = %v, want ViewScanResults", m.view)
	}
	if view := m.View(); !strings.Contains(view, "git does not ignore it") {
		t.Errorf("the results screen does not warn about the output file:\n%s", view)
	}
}
