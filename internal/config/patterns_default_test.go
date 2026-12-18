package config

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// patternsDefaultPath is config/patterns.default.json, relative to this package
// (go test runs with the package directory as working directory).
const patternsDefaultPath = "../../config/patterns.default.json"

// TestPatternsDefaultJSONLoads checks that the template loads with the real
// loader and that every extraction pattern it declares compiles.
func TestPatternsDefaultJSONLoads(t *testing.T) {
	cfg, err := Load(patternsDefaultPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	raw := loadRawPatternsDefault(t)
	if len(raw.ExtractionPatterns) == 0 {
		t.Fatal("patterns.default.json declares no extractionPatterns")
	}
	// GetCompiledPatterns silently skips a regex that does not compile.
	if got, want := len(cfg.GetCompiledPatterns()), len(raw.ExtractionPatterns); got != want {
		t.Errorf("%d of %d extraction patterns compile", got, want)
	}
}

// TestPatternsDefaultJSONKeywords checks that the keyword groups were not
// damaged by the cleaner (***REMOVED***) and still search for "password".
func TestPatternsDefaultJSONKeywords(t *testing.T) {
	// Load merges the file into DefaultConfig(), so a missing "keywords" key or
	// a missing group field would be filled from the defaults: check the file alone.
	raw := loadRawPatternsDefault(t)
	if len(raw.Keywords) == 0 {
		t.Fatal("patterns.default.json declares no keywords")
	}

	hasPassword := false
	for i, group := range raw.Keywords {
		if group.Name == "" {
			t.Errorf("keywords[%d]: empty name", i)
		}
		if strings.Contains(group.Name, "REMOVED") {
			t.Errorf("keywords[%d]: name %q contains REMOVED", i, group.Name)
		}
		if len(group.Patterns) == 0 {
			t.Errorf("keywords[%d] (%s): no patterns", i, group.Name)
		}
		for _, p := range group.Patterns {
			if strings.Contains(p, "REMOVED") {
				t.Errorf("keywords[%d] (%s): pattern %q contains REMOVED", i, group.Name, p)
			}
			if p == "password" {
				hasPassword = true
			}
		}
	}
	if !hasPassword {
		t.Error(`no keyword group has the pattern "password"`)
	}

	cfg, err := Load(patternsDefaultPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	found := false
	for _, kw := range cfg.GetAllKeywords() {
		if kw == "password" {
			found = true
			break
		}
	}
	if !found {
		t.Error(`Load(patterns.default.json): GetAllKeywords() lacks "password"`)
	}
}

// loadRawPatternsDefault decodes the file into an empty Config, without the
// built-in defaults. Unknown keys ($schema, _comment...) are ignored.
func loadRawPatternsDefault(t *testing.T) *Config {
	t.Helper()
	data, err := os.ReadFile(patternsDefaultPath)
	if err != nil {
		t.Fatalf("Failed to read %s: %v", patternsDefaultPath, err)
	}
	var raw Config
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("%s is not valid JSON for Config: %v", patternsDefaultPath, err)
	}
	return &raw
}
