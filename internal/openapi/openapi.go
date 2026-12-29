// Package openapi parses OpenAPI 3.x and Swagger 2.0 documents into
// endpoint inventories, and validates documents structurally.
package openapi

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// Doc is the normalized result of parsing either spec flavor.
type Doc struct {
	Title        string
	Version      string
	Description  string
	SpecFlavor   string // "openapi3" | "swagger2"
	Hosts        []string
	ServerScheme string // scheme of the first server URL ("" when unknown)
	Operations   []Operation
	Warnings     []string
}

// Operation is one API operation extracted from a spec.
type Operation struct {
	Method      string
	Path        string
	OperationID string
	Summary     string
	Tags        []string
	Security    []string // scheme names that may protect it
	Responses   []ResponseDef
	HasBody     bool
	Params      []Param
}

// ResponseDef is a documented response with its schema reference.
type ResponseDef struct {
	Status      string
	ContentType string
	Schema      map[string]any // normalized schema tree
	SchemaRef   string         // original $ref, if any
}

// Param is a documented parameter.
type Param struct {
	Name     string
	In       string
	Required bool
	Type     string
}

// Parse auto-detects the flavor (openapi vs swagger) and parses.
func Parse(data []byte) (*Doc, error) {
	var probe struct {
		OpenAPI string `json:"openapi"`
		Swagger string `json:"swagger"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	switch {
	case probe.OpenAPI != "":
		return parseV3(data)
	case probe.Swagger != "":
		return parseV2(data)
	default:
		return nil, fmt.Errorf("document is neither OpenAPI 3.x nor Swagger 2.0 (missing openapi/swagger version field)")
	}
}

// ---------- OpenAPI 3.x ----------

func parseV3(data []byte) (*Doc, error) {
	var raw struct {
		OpenAPI string          `json:"openapi"`
		Info    json.RawMessage `json:"info"`
		Servers []struct {
			URL         string `json:"url"`
			Description string `json:"description"`
		} `json:"servers"`
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `json:"type"`
			} `json:"securitySchemes"`
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
		Security []map[string][]string `json:"security"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid OpenAPI 3.x: %w", err)
	}
	doc := &Doc{SpecFlavor: "openapi3", Title: "Untitled API", Version: "unknown"}

	var info struct {
		Title       string `json:"title"`
		Version     string `json:"version"`
		Description string `json:"description"`
	}
	if len(raw.Info) > 0 {
		if err := json.Unmarshal(raw.Info, &info); err == nil {
			doc.Title = orDefault(info.Title, doc.Title)
			doc.Version = orDefault(info.Version, doc.Version)
			doc.Description = info.Description
		}
	}

	globalSecurity := flattenSecurity(raw.Security)
	seenHost := map[string]bool{}
	for _, sv := range raw.Servers {
		host := hostOf(sv.URL)
		if host != "" && !seenHost[host] {
			seenHost[host] = true
			doc.Hosts = append(doc.Hosts, host)
		}
		if doc.ServerScheme == "" {
			if u, err := url.Parse(sv.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
				doc.ServerScheme = u.Scheme
			}
		}
	}

	schemas := raw.Components.Schemas

	for path, item := range raw.Paths {
		for method, opRaw := range item {
			if !isMethod(method) {
				continue
			}
			var op struct {
				OperationID string                `json:"operationId"`
				Summary     string                `json:"summary"`
				Tags        []string              `json:"tags"`
				Security    []map[string][]string `json:"security"`
				RequestBody struct {
					Content map[string]struct {
						Schema map[string]any `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
				Parameters []struct {
					Name     string `json:"name"`
					In       string `json:"in"`
					Required bool   `json:"required"`
					Schema   struct {
						Type string `json:"type"`
					} `json:"schema"`
				} `json:"parameters"`
				Responses map[string]struct {
					Description string `json:"description"`
					Content     map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			}
			if err := json.Unmarshal(opRaw, &op); err != nil {
				doc.Warnings = append(doc.Warnings, fmt.Sprintf("path %s %s: %v", strings.ToUpper(method), path, err))
				continue
			}
			opOut := Operation{
				Method:      strings.ToUpper(method),
				Path:        path,
				OperationID: op.OperationID,
				Summary:     op.Summary,
				Tags:        op.Tags,
				HasBody:     op.RequestBody.Content != nil,
			}
			for _, p := range op.Parameters {
				opOut.Params = append(opOut.Params, Param{Name: p.Name, In: p.In, Required: p.Required, Type: p.Schema.Type})
			}
			if len(op.Security) > 0 {
				opOut.Security = flattenSecurity(op.Security)
			} else {
				opOut.Security = globalSecurity
			}
			for status, r := range op.Responses {
				rd := ResponseDef{Status: status}
				for ct, c := range r.Content {
					rd.ContentType = ct
					rd.Schema = resolveSchema(c.Schema, schemas, 0)
					var ref struct {
						Ref string `json:"$ref"`
					}
					if json.Unmarshal(c.Schema, &ref) == nil && ref.Ref != "" {
						rd.SchemaRef = ref.Ref
					}
					break
				}
				opOut.Responses = append(opOut.Responses, rd)
			}
			doc.Operations = append(doc.Operations, opOut)
		}
	}
	// A spec without servers is common; endpoints get host "" resolved later.
	if len(doc.Operations) == 0 && len(raw.Paths) == 0 {
		doc.Warnings = append(doc.Warnings, "document has no paths")
	}
	return doc, nil
}

// ---------- Swagger 2.0 ----------

func parseV2(data []byte) (*Doc, error) {
	var raw struct {
		Swagger string `json:"swagger"`
		Info    struct {
			Title       string `json:"title"`
			Version     string `json:"version"`
			Description string `json:"description"`
		} `json:"info"`
		Host                string                                `json:"host"`
		BasePath            string                                `json:"basePath"`
		Schemes             []string                              `json:"schemes"`
		Paths               map[string]map[string]json.RawMessage `json:"paths"`
		Definitions         map[string]json.RawMessage            `json:"definitions"`
		SecurityDefinitions map[string]struct {
			Type string `json:"type"`
		} `json:"securityDefinitions"`
		Security []map[string][]string `json:"security"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid Swagger 2.0: %w", err)
	}
	doc := &Doc{SpecFlavor: "swagger2", Title: orDefault(raw.Info.Title, "Untitled API"), Version: orDefault(raw.Info.Version, "unknown"), Description: raw.Info.Description}
	if raw.Host != "" {
		doc.Hosts = append(doc.Hosts, strings.ToLower(raw.Host))
	}
	for _, s := range raw.Schemes {
		if s == "https" || s == "http" {
			doc.ServerScheme = s
			if s == "https" {
				break
			}
		}
	}
	globalSecurity := flattenSecurity(raw.Security)
	schemas := raw.Definitions

	for path, item := range raw.Paths {
		for method, opRaw := range item {
			if !isMethod(method) {
				continue
			}
			var op struct {
				OperationID string                `json:"operationId"`
				Summary     string                `json:"summary"`
				Tags        []string              `json:"tags"`
				Security    []map[string][]string `json:"security"`
				Parameters  []struct {
					Name     string `json:"name"`
					In       string `json:"in"`
					Required bool   `json:"required"`
					Type     string `json:"type"`
				} `json:"parameters"`
				Responses map[string]struct {
					Description string          `json:"description"`
					Schema      json.RawMessage `json:"schema"`
				} `json:"responses"`
			}
			if err := json.Unmarshal(opRaw, &op); err != nil {
				doc.Warnings = append(doc.Warnings, fmt.Sprintf("path %s %s: %v", strings.ToUpper(method), path, err))
				continue
			}
			fullPath := joinPaths(raw.BasePath, path)
			opOut := Operation{
				Method:      strings.ToUpper(method),
				Path:        fullPath,
				OperationID: op.OperationID,
				Summary:     op.Summary,
				Tags:        op.Tags,
				HasBody:     hasBodyParam(op.Parameters),
			}
			for _, p := range op.Parameters {
				opOut.Params = append(opOut.Params, Param{Name: p.Name, In: p.In, Required: p.Required, Type: p.Type})
			}
			if len(op.Security) > 0 {
				opOut.Security = flattenSecurity(op.Security)
			} else {
				opOut.Security = globalSecurity
			}
			for status, r := range op.Responses {
				rd := ResponseDef{Status: status}
				if len(r.Schema) > 0 {
					rd.Schema = resolveSchema(r.Schema, schemas, 0)
					var ref struct {
						Ref string `json:"$ref"`
					}
					if json.Unmarshal(r.Schema, &ref) == nil && ref.Ref != "" {
						rd.SchemaRef = ref.Ref
					}
				}
				opOut.Responses = append(opOut.Responses, rd)
			}
			doc.Operations = append(doc.Operations, opOut)
		}
	}
	return doc, nil
}

func hasBodyParam(params []struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Type     string `json:"type"`
}) bool {
	for _, p := range params {
		if p.In == "body" {
			return true
		}
	}
	return false
}

// resolveSchema expands local $ref pointers up to depth 8 to a normalized
// schema tree usable by the schema-diff check.
func resolveSchema(raw json.RawMessage, schemas map[string]json.RawMessage, depth int) map[string]any {
	if depth > 8 || len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	if ref, ok := m["$ref"].(string); ok && strings.HasPrefix(ref, "#/components/schemas/") || ok && strings.HasPrefix(ref, "#/definitions/") {
		name := strings.TrimPrefix(strings.TrimPrefix(ref, "#/components/schemas/"), "#/definitions/")
		if def, exists := schemas[name]; exists {
			resolved := resolveSchema(def, schemas, depth+1)
			if resolved != nil {
				resolved["x-ref-name"] = name
				return resolved
			}
		}
		return map[string]any{"$ref": ref, "x-unresolved": true}
	}
	// resolve nested properties and items
	if props, ok := m["properties"].(map[string]any); ok {
		fixed := map[string]any{}
		for k, v := range props {
			if vm, ok := v.(map[string]any); ok {
				vb, _ := json.Marshal(vm)
				fixed[k] = resolveSchema(vb, schemas, depth+1)
			} else {
				fixed[k] = v
			}
		}
		m["properties"] = fixed
	}
	if items, ok := m["items"].(map[string]any); ok {
		ib, _ := json.Marshal(items)
		m["items"] = resolveSchema(ib, schemas, depth+1)
	}
	return m
}

func flattenSecurity(sec []map[string][]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range sec {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

func isMethod(m string) bool {
	switch strings.ToLower(m) {
	case "get", "post", "put", "patch", "delete", "head", "options":
		return true
	}
	return false
}

func hostOf(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// server URLs may be relative like "/api/v1"
		return ""
	}
	// keep host:port so assessments hit the right service
	if u.Port() != "" {
		return strings.ToLower(u.Host)
	}
	return strings.ToLower(u.Hostname())
}

func joinPaths(base, path string) string {
	if base == "" || base == "/" {
		return path
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// Validate performs structural validation and returns a list of issues.
func (d *Doc) Validate() []string {
	var issues []string
	if d.Title == "Untitled API" {
		issues = append(issues, "info.title is missing")
	}
	if len(d.Hosts) == 0 {
		issues = append(issues, "no servers/host defined; endpoint hosts will be unknown until you set a base URL")
	}
	seen := map[string]bool{}
	for _, op := range d.Operations {
		key := op.Method + " " + op.Path
		if seen[key] {
			issues = append(issues, "duplicate operation "+key)
		}
		seen[key] = true
		if len(op.Responses) == 0 {
			issues = append(issues, key+": no responses documented")
		}
	}
	if len(d.Operations) == 0 {
		issues = append(issues, "no operations found")
	}
	return issues
}
