package openapi

import (
	"encoding/json"
	"testing"
)

const v3Spec = `{
  "openapi": "3.0.3",
  "info": {"title": "Test API", "version": "2.1.0"},
  "servers": [{"url": "https://api.test.example/v2"}],
  "paths": {
    "/users": {
      "get": {
        "summary": "List users",
        "tags": ["users"],
        "security": [{"bearerAuth": []}],
        "responses": {
          "200": {"description": "ok", "content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/User"}}}}}
        }
      },
      "post": {
        "summary": "Create user",
        "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
        "responses": {"201": {"description": "created"}}
      }
    },
    "/health": {
      "get": {"summary": "Health", "security": [], "responses": {"200": {"description": "ok"}}}
    }
  },
  "components": {
    "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
    "schemas": {
      "User": {"type": "object", "required": ["id", "email"], "properties": {"id": {"type": "integer"}, "email": {"type": "string"}, "role": {"type": "string"}}}
    }
  }
}`

const v2Spec = `{
  "swagger": "2.0",
  "info": {"title": "Legacy API", "version": "1.0.0"},
  "host": "legacy.test.example",
  "basePath": "/api",
  "schemes": ["https"],
  "securityDefinitions": {"apiKey": {"type": "apiKey", "in": "header", "name": "X-Key"}},
  "paths": {
    "/items": {
      "get": {
        "security": [{"apiKey": []}],
        "parameters": [{"name": "limit", "in": "query", "type": "integer"}],
        "responses": {"200": {"description": "ok", "schema": {"$ref": "#/definitions/Item"}}}
      }
    }
  },
  "definitions": {"Item": {"type": "object", "properties": {"sku": {"type": "string"}}}}
}`

func TestParseV3(t *testing.T) {
	doc, err := Parse([]byte(v3Spec))
	if err != nil {
		t.Fatal(err)
	}
	if doc.SpecFlavor != "openapi3" {
		t.Errorf("flavor = %s", doc.SpecFlavor)
	}
	if doc.Title != "Test API" || doc.Version != "2.1.0" {
		t.Errorf("title/version = %s/%s", doc.Title, doc.Version)
	}
	if len(doc.Hosts) != 1 || doc.Hosts[0] != "api.test.example" {
		t.Errorf("hosts = %v", doc.Hosts)
	}
	if doc.ServerScheme != "https" {
		t.Errorf("server scheme = %s", doc.ServerScheme)
	}
	if len(doc.Operations) != 3 {
		t.Fatalf("operations = %d, want 3", len(doc.Operations))
	}
	byKey := map[string]Operation{}
	for _, op := range doc.Operations {
		byKey[op.Method+" "+op.Path] = op
	}
	get := byKey["GET /users"]
	if len(get.Security) != 1 || get.Security[0] != "bearerAuth" {
		t.Errorf("GET /users security = %v", get.Security)
	}
	if get.HasBody {
		t.Error("GET must not have a body")
	}
	post := byKey["POST /users"]
	if !post.HasBody {
		t.Error("POST /users should have a body")
	}
	health := byKey["GET /health"]
	if len(health.Security) != 0 {
		t.Errorf("GET /health should be public, got %v", health.Security)
	}
	// schema resolution: the array response must expand $ref into items
	var schema map[string]any
	for _, rd := range get.Responses {
		if rd.Schema != nil {
			schema = rd.Schema
			break
		}
	}
	if schema == nil {
		t.Fatal("GET /users 200 schema missing")
	}
	items, ok := schema["items"].(map[string]any)
	if !ok {
		t.Fatalf("array items not resolved: %#v", schema)
	}
	props, ok := items["properties"].(map[string]any)
	if !ok {
		t.Fatalf("User properties not resolved: %#v", items)
	}
	if _, ok := props["id"]; !ok {
		t.Error("User.id not resolved from $ref")
	}
	if items["x-ref-name"] != "User" {
		t.Errorf("ref name = %v", items["x-ref-name"])
	}
}

func TestParseV2(t *testing.T) {
	doc, err := Parse([]byte(v2Spec))
	if err != nil {
		t.Fatal(err)
	}
	if doc.SpecFlavor != "swagger2" {
		t.Errorf("flavor = %s", doc.SpecFlavor)
	}
	if len(doc.Hosts) != 1 || doc.Hosts[0] != "legacy.test.example" {
		t.Errorf("hosts = %v", doc.Hosts)
	}
	if len(doc.Operations) != 1 {
		t.Fatalf("operations = %d", len(doc.Operations))
	}
	op := doc.Operations[0]
	if op.Path != "/api/items" {
		t.Errorf("basePath join failed: %s", op.Path)
	}
	if op.Security[0] != "apiKey" {
		t.Errorf("security = %v", op.Security)
	}
	if len(op.Params) != 1 || op.Params[0].In != "query" {
		t.Errorf("params = %#v", op.Params)
	}
	if doc.ServerScheme != "https" {
		t.Errorf("scheme = %s", doc.ServerScheme)
	}
}

func TestParseRejectsUnknown(t *testing.T) {
	if _, err := Parse([]byte(`{"not":"a spec"}`)); err == nil {
		t.Error("expected error for non-spec document")
	}
	if _, err := Parse([]byte(`not json`)); err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestValidate(t *testing.T) {
	doc, err := Parse([]byte(v3Spec))
	if err != nil {
		t.Fatal(err)
	}
	issues := doc.Validate()
	if len(issues) != 0 {
		t.Errorf("valid spec should have no issues, got %v", issues)
	}
	// spec with no paths
	bad, _ := Parse([]byte(`{"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{}}`))
	if issues := bad.Validate(); len(issues) == 0 {
		t.Error("empty spec should report issues")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	// specs must be pure JSON documents
	var v map[string]any
	if err := json.Unmarshal([]byte(v3Spec), &v); err != nil {
		t.Fatal(err)
	}
}
