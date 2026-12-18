package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Drilmo/git-secret-scanner/internal/config"
)

// writeOldResults writes, at path, earlier scan results that everyone can
// read.
func writeOldResults(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("old results\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

// assertUserOnly fails unless path has mode 0600.
func assertUserOnly(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("%s has mode %o, want 600", path, perm)
	}
}

// The scan results hold the secret values in clear text.
func TestStreamScansWriteAFileOnlyTheUserCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix file modes")
	}
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{".env": "DB_PASSWORD=Sup3rS3cret!\n"}, "add env")
	s := New(config.DefaultConfig())

	for _, tc := range []struct {
		name string
		scan func(out string) error
	}{
		{"ScanStream", func(out string) error {
			_, err := s.ScanStream(repo, out, ScanOptions{})
			return err
		}},
		{"ScanCurrentStream", func(out string) error {
			_, err := s.ScanCurrentStream(repo, out)
			return err
		}},
		{"ScanBothStream", func(out string) error {
			_, err := s.ScanBothStream(repo, out, ScanOptions{})
			return err
		}},
	} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, existing file %v", tc.name, existing), func(t *testing.T) {
				out := filepath.Join(t.TempDir(), "secrets.jsonl")
				if existing {
					writeOldResults(t, out)
				}
				if err := tc.scan(out); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				assertUserOnly(t, out)
				// Fails on a line of the old results left behind.
				if entries := readStreamEntries(t, out); len(entries) == 0 {
					t.Errorf("%s wrote no entry", tc.name)
				}
			})
		}
	}
}

func TestExposedInWorkTree(t *testing.T) {
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{
		".gitignore":   "ignored.json\nbuild/\ntracked.json\n",
		"tracked.json": "{}\n",
	}, "add")
	for _, dir := range []string{"web", filepath.Join("build", "deep")} {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outside := t.TempDir()

	for _, tc := range []struct {
		path    string
		exposed bool
	}{
		{filepath.Join(repo, "secrets.json"), true},
		{filepath.Join(repo, "web", "secrets.json"), true},
		{filepath.Join(repo, "ignored.json"), false},
		{filepath.Join(repo, "build", "deep", "secrets.json"), false}, // in an ignored folder
		{filepath.Join(repo, "tracked.json"), true},                   // tracked, so never ignored
		{filepath.Join(repo, ".git", "secrets.json"), false},
		{filepath.Join(outside, "secrets.json"), false},
	} {
		got := ExposedInWorkTree(tc.path)
		if (got != "") != tc.exposed {
			t.Errorf("ExposedInWorkTree(%s) = %q, want exposed %v", tc.path, got, tc.exposed)
			continue
		}
		if got == "" {
			continue
		}
		gotInfo, err := os.Stat(got)
		if err != nil {
			t.Fatal(err)
		}
		repoInfo, err := os.Stat(repo)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(gotInfo, repoInfo) {
			t.Errorf("ExposedInWorkTree(%s) = %q, want the work tree %s", tc.path, got, repo)
		}
	}
}
