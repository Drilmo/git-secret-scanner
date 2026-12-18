package scanner

import (
	"fmt"
	"io"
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

// A reader that opened the old results file, while everyone could read it,
// must not see the new results through its descriptor.
func TestCreateOutputFileDoesNotShowTheNewResultsToAnOldReader(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix file modes")
	}
	out := filepath.Join(t.TempDir(), "secrets.json")
	writeOldResults(t, out)
	// Someone opened the old file while everyone could read it.
	old, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	f, err := CreateOutputFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("DB_PASSWORD=Sup3rS3cret!\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	assertUserOnly(t, out)
	seen, err := io.ReadAll(old)
	if err != nil {
		t.Fatal(err)
	}
	if string(seen) != "old results\n" {
		t.Errorf("the descriptor opened on the old file reads %q, want only the old results", seen)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "DB_PASSWORD=Sup3rS3cret!\n" {
		t.Errorf("%s holds %q, want only the new results", out, got)
	}
}

// A folder the user cannot write to forbids the removal of the old file, but
// the user's own file in it can still be replaced in place.
func TestCreateOutputFileReusesTheUsersOwnFileInAReadOnlyFolder(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix file modes and a user who is not root")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "secrets.json")
	writeOldResults(t, out)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })

	f, err := CreateOutputFile(out)
	if err != nil {
		t.Fatalf("CreateOutputFile in a read-only folder: %v", err)
	}
	if _, err := f.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	assertUserOnly(t, out)
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new\n" {
		t.Errorf("%s holds %q, want only the new results", out, got)
	}
}

// Only a regular file gets a new mode: a link to a device must keep working.
func TestCreateOutputFileLeavesADeviceAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/null")
	}
	link := filepath.Join(t.TempDir(), "nothing.json")
	if err := os.Symlink(os.DevNull, link); err != nil {
		t.Skip("cannot create a symbolic link:", err)
	}
	f, err := CreateOutputFile(link)
	if err != nil {
		t.Fatalf("CreateOutputFile on a link to %s: %v", os.DevNull, err)
	}
	f.Close()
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

	type exposedCase struct {
		path    string
		exposed bool
	}
	tests := []exposedCase{
		{filepath.Join(repo, "secrets.json"), true},
		{filepath.Join(repo, "web", "secrets.json"), true},
		{filepath.Join(repo, "ignored.json"), false},
		{filepath.Join(repo, "build", "deep", "secrets.json"), false}, // in an ignored folder
		{filepath.Join(repo, "tracked.json"), true},                   // tracked, so never ignored
		{filepath.Join(repo, ".git", "secrets.json"), false},
		{filepath.Join(outside, "secrets.json"), false},
	}
	if runtime.GOOS != "windows" {
		// A link outside the repository to a file inside it: the data lands
		// in the repository.
		target := filepath.Join(repo, "web", "target.json")
		if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		inward := filepath.Join(outside, "inward.json")
		if err := os.Symlink(target, inward); err != nil {
			t.Fatal(err)
		}
		// A link inside the repository to a file outside it: a git add would
		// only commit the link, the data lands outside.
		elsewhere := filepath.Join(outside, "elsewhere.json")
		if err := os.WriteFile(elsewhere, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		outward := filepath.Join(repo, "outward.json")
		if err := os.Symlink(elsewhere, outward); err != nil {
			t.Fatal(err)
		}
		tests = append(tests, exposedCase{inward, true}, exposedCase{outward, false})
	}

	for _, tc := range tests {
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

// A git hook exports GIT_DIR: inherited, it would make every folder look like
// part of the hook's repository.
func TestExposedInWorkTreeIgnoresTheGitDirVariable(t *testing.T) {
	repo := initTestRepo(t)
	commitFiles(t, repo, map[string]string{"README.md": "# test\n"}, "add")
	excluded := filepath.Join(repo, "excl")
	if err := os.MkdirAll(excluded, 0o755); err != nil {
		t.Fatal(err)
	}
	exclude := filepath.Join(repo, ".git", "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(exclude), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exclude, []byte("excl/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()

	// After the repository is set up: the git calls above must not see it.
	t.Setenv("GIT_DIR", filepath.Join(repo, ".git"))

	if got := ExposedInWorkTree(filepath.Join(outside, "secrets.json")); got != "" {
		t.Errorf("a path in no repository is exposed in %q", got)
	}
	if got := ExposedInWorkTree(filepath.Join(excluded, "secrets.json")); got != "" {
		t.Errorf("a path in a folder git ignores is exposed in %q", got)
	}
	if got := ExposedInWorkTree(filepath.Join(repo, "secrets.json")); got == "" {
		t.Error("a path git does not ignore is not exposed")
	}
}
