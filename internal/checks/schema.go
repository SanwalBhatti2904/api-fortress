package checks

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// DiffKind classifies one schema difference.
type DiffKind string

const (
	DiffTypeMismatch    DiffKind = "type-mismatch"    // documented type != observed JSON type
	DiffMissingField    DiffKind = "missing-field"    // documented required field absent
	DiffUnexpectedField DiffKind = "unexpected-field" // observed field not in schema
	DiffMissingSchema   DiffKind = "missing-schema"   // response has no documented schema
)

// Diff is one difference between a documented schema and observed JSON.
type Diff struct {
	Kind       DiffKind
	Path       string
	Documented string
	Observed   string
}

func (d Diff) String() string {
	switch d.Kind {
	case DiffTypeMismatch:
		return fmt.Sprintf("%s: documented %s, observed %s", d.Path, d.Documented, d.Observed)
	case DiffMissingField:
		return fmt.Sprintf("%s: required field missing from response", d.Path)
	case DiffUnexpectedField:
		return fmt.Sprintf("%s: field present in response but not documented", d.Path)
	case DiffMissingSchema:
		return "no schema documented for this response"
	}
	return fmt.Sprintf("%s: %s", d.Path, d.Kind)
}

// jsonType maps a JSON value to a schema type name.
func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", x)
	}
}

// DiffSchema compares an OpenAPI schema with an observed JSON body.
// Additional properties are allowed by default (OpenAPI semantics) unless
// additionalProperties=false; required fields must be present.
func DiffSchema(schema map[string]any, body []byte) []Diff {
	var observed any
	if err := json.Unmarshal(body, &observed); err != nil {
		return []Diff{{Kind: DiffTypeMismatch, Path: "$", Documented: "JSON", Observed: "unparseable body: " + err.Error()}}
	}
	var diffs []Diff
	diffNode(schema, observed, "$", &diffs)
	return diffs
}

func diffNode(schema map[string]any, observed any, path string, diffs *[]Diff) {
	if schema == nil {
		return
	}
	st, _ := schema["type"].(string)
	if st == "" {
		if _, hasProps := schema["properties"]; hasProps {
			st = "object"
		} else if _, hasItems := schema["items"]; hasItems {
			st = "array"
		}
	}
	ot := jsonType(observed)

	if st != "" && st != ot {
		// integer vs number is tolerated
		if !(st == "integer" && ot == "number") && !(st == "number" && ot == "integer") {
			*diffs = append(*diffs, Diff{Kind: DiffTypeMismatch, Path: path, Documented: st, Observed: ot})
			return
		}
	}

	switch st {
	case "object":
		obj, ok := observed.(map[string]any)
		if !ok {
			return
		}
		props, _ := schema["properties"].(map[string]any)
		required, _ := schema["required"].([]any)
		reqSet := map[string]bool{}
		for _, r := range required {
			if s, ok := r.(string); ok {
				reqSet[s] = true
			}
		}
		additional := true
		if ap, ok := schema["additionalProperties"].(bool); ok && !ap {
			additional = false
		}
		for name, val := range obj {
			ps, _ := props[name].(map[string]any)
			if ps == nil {
				if !additional {
					*diffs = append(*diffs, Diff{Kind: DiffUnexpectedField, Path: path + "." + name, Documented: "-", Observed: jsonType(val)})
				}
				continue
			}
			diffNode(ps, val, path+"."+name, diffs)
		}
		for name := range reqSet {
			if _, present := obj[name]; !present {
				*diffs = append(*diffs, Diff{Kind: DiffMissingField, Path: path + "." + name, Documented: "required", Observed: "absent"})
			}
		}
	case "array":
		arr, ok := observed.([]any)
		if !ok {
			return
		}
		items, _ := schema["items"].(map[string]any)
		limit := len(arr)
		if limit > 20 { // sample to bound work on huge arrays
			limit = 20
		}
		for i := 0; i < limit; i++ {
			diffNode(items, arr[i], fmt.Sprintf("%s[%d]", path, i), diffs)
		}
	}
}

// MissingSchemaDiffs is the sentinel used when a success response has no
// documented schema at all.
func MissingSchemaDiffs(status string) []Diff {
	return []Diff{{Kind: DiffMissingSchema, Path: "$response." + status, Documented: "none", Observed: "body present"}}
}

// SortDiffs orders diffs deterministically (stable output for tests/reports).
func SortDiffs(diffs []Diff) {
	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].Kind != diffs[j].Kind {
			return diffs[i].Kind < diffs[j].Kind
		}
		return diffs[i].Path < diffs[j].Path
	})
}

// TrimDiffs caps a diff list to n entries with a summary marker.
func TrimDiffs(diffs []Diff, n int) []Diff {
	if len(diffs) <= n {
		SortDiffs(diffs)
		return diffs
	}
	SortDiffs(diffs)
	trimmed := diffs[:n]
	trimmed = append(trimmed, Diff{Kind: "info", Path: "...", Documented: "", Observed: fmt.Sprintf("%d more differences", len(diffs)-n)})
	return trimmed
}

// unused helper kept for future severity classification
var _ = strings.ToLower
