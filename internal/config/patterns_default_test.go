package config

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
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

// TestPatternsDefaultJSONMatchesDefaults checks that the template holds the
// values of DefaultConfig(), in the same order, so that copying it to
// patterns.json keeps the built-in behaviour. Description texts are not
// compared (the template keeps its own wording), but each item needs one.
func TestPatternsDefaultJSONMatchesDefaults(t *testing.T) {
	raw := loadRawPatternsDefault(t)
	def := DefaultConfig()

	compareStringLists(t, "extractionPatterns (names)", patternNames(raw.ExtractionPatterns), patternNames(def.ExtractionPatterns))
	for i := 0; i < len(raw.ExtractionPatterns) && i < len(def.ExtractionPatterns); i++ {
		got, want := raw.ExtractionPatterns[i], def.ExtractionPatterns[i]
		if got.Name != want.Name {
			continue // reported by the names check above
		}
		if got.Pattern != want.Pattern {
			t.Errorf("extractionPatterns[%d] (%s).pattern = %q, want %q", i, want.Name, got.Pattern, want.Pattern)
		}
		if got.ValueGroup != want.ValueGroup {
			t.Errorf("extractionPatterns[%d] (%s).valueGroup = %d, want %d", i, want.Name, got.ValueGroup, want.ValueGroup)
		}
		if got.Description == "" {
			t.Errorf("extractionPatterns[%d] (%s): empty description", i, want.Name)
		}
	}

	compareStringLists(t, "keywords (group names)", groupNames(raw.Keywords), groupNames(def.Keywords))
	for i := 0; i < len(raw.Keywords) && i < len(def.Keywords); i++ {
		got, want := raw.Keywords[i], def.Keywords[i]
		if got.Name != want.Name {
			continue // reported by the names check above
		}
		compareStringLists(t, fmt.Sprintf("keywords[%d] (%s).patterns", i, want.Name), got.Patterns, want.Patterns)
		if got.Description == "" {
			t.Errorf("keywords[%d] (%s): empty description", i, want.Name)
		}
	}

	compareStringLists(t, "ignoredValues", raw.IgnoredValues, def.IgnoredValues)
	compareStringLists(t, "ignoredFiles", raw.IgnoredFiles, def.IgnoredFiles)
	compareStringLists(t, "excludeBinaryExtensions", raw.ExcludeBinaryExtensions, def.ExcludeBinaryExtensions)

	if raw.Settings != def.Settings {
		t.Errorf("settings = %+v, want %+v", raw.Settings, def.Settings)
	}
}

// TestPatternsDefaultJSONKnownKeys checks the template's top-level keys: each
// Config field is present, and any other key is "$schema" or a "_..." comment,
// since the loaders silently ignore an unknown (misspelt) key. Go matches keys
// case-insensitively but the Python loader does not, so the case must match.
func TestPatternsDefaultJSONKnownKeys(t *testing.T) {
	data, err := os.ReadFile(patternsDefaultPath)
	if err != nil {
		t.Fatalf("Failed to read %s: %v", patternsDefaultPath, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatalf("%s is not a JSON object: %v", patternsDefaultPath, err)
	}
	fields := reflect.TypeOf(Config{})
	known := make(map[string]bool, fields.NumField())
	for i := 0; i < fields.NumField(); i++ {
		key := strings.Split(fields.Field(i).Tag.Get("json"), ",")[0]
		known[key] = true
		if _, ok := top[key]; !ok {
			t.Errorf("missing top-level key %q", key)
		}
	}
	for key := range top {
		if !known[key] && !strings.HasPrefix(key, "$") && !strings.HasPrefix(key, "_") {
			t.Errorf("unknown top-level key %q (the loaders ignore it)", key)
		}
	}
}

// compareStringLists reports the entries of want missing from got, the entries
// of got not in want, or, when both hold the same entries, the order.
func compareStringLists(t *testing.T, field string, got, want []string) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	inGot := make(map[string]bool, len(got))
	for _, s := range got {
		inGot[s] = true
	}
	inWant := make(map[string]bool, len(want))
	for _, s := range want {
		inWant[s] = true
	}
	var missing, extra []string
	for _, s := range want {
		if !inGot[s] {
			missing = append(missing, s)
		}
	}
	for _, s := range got {
		if !inWant[s] {
			extra = append(extra, s)
		}
	}
	if len(missing) > 0 {
		t.Errorf("%s: missing %q", field, missing)
	}
	if len(extra) > 0 {
		t.Errorf("%s: not in DefaultConfig() %q", field, extra)
	}
	if len(missing) == 0 && len(extra) == 0 {
		t.Errorf("%s: same entries, different order or duplicates\n got: %q\nwant: %q", field, got, want)
	}
}

// patternNames lists the extraction pattern names, in order.
func patternNames(ps []ExtractionPattern) []string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.Name
	}
	return names
}

// groupNames lists the keyword group names, in order.
func groupNames(gs []KeywordGroup) []string {
	names := make([]string, len(gs))
	for i, g := range gs {
		names[i] = g.Name
	}
	return names
}
