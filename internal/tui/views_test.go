package tui

import (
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
