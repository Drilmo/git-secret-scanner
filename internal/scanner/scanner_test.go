package scanner

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Drilmo/git-secret-scanner/internal/config"
)

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestScanFindsUppercaseKeysInHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	repo := t.TempDir()
	gitRun(t, repo, "init", "-q")
	gitRun(t, repo, "config", "user.name", "Test")
	gitRun(t, repo, "config", "user.email", "test@example.com")
	gitRun(t, repo, "config", "commit.gpgsign", "false")

	content := "DB_PASSWORD=Sup3rS3cret!\nAPI_KEY=abcd1234efgh\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, repo, "add", "-f", ".env")
	gitRun(t, repo, "commit", "-q", "-m", "add env")

	s := New(config.DefaultConfig())
	want := map[string]string{"DB_PASSWORD": "Sup3rS3cret!", "API_KEY": "abcd1234efgh"}

	// Full mode
	res, err := s.Scan(repo, ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for key, val := range want {
		found := false
		for _, sec := range res.Secrets {
			if sec.File != ".env" || sec.Key != key {
				continue
			}
			for _, h := range sec.History {
				if h.Value == val {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("Scan: secret %s=%s not found; got %d secrets: %+v", key, val, len(res.Secrets), res.Secrets)
		}
	}

	// Stream mode
	out := filepath.Join(t.TempDir(), "scan.jsonl")
	if _, err := s.ScanStream(repo, out, ScanOptions{}); err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var entries []StreamEntry
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e StreamEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad JSONL line %q: %v", line, err)
		}
		entries = append(entries, e)
	}
	for key, val := range want {
		found := false
		for _, e := range entries {
			if e.File == ".env" && e.Key == key && e.Value == val {
				found = true
			}
		}
		if !found {
			t.Errorf("ScanStream: secret %s=%s not found; got entries: %+v", key, val, entries)
		}
	}
}

func TestPickaxeArgs(t *testing.T) {
	cfg := config.DefaultConfig()
	got := New(cfg).pickaxeArgs("password")
	if want := []string{"-Spassword", "-i"}; !reflect.DeepEqual(got, want) {
		t.Errorf("case-insensitive: got %v, want %v", got, want)
	}

	cfg2 := config.DefaultConfig()
	cfg2.Settings.CaseSensitive = true
	got = New(cfg2).pickaxeArgs("password")
	if want := []string{"-Spassword"}; !reflect.DeepEqual(got, want) {
		t.Errorf("case-sensitive: got %v, want %v", got, want)
	}
}
