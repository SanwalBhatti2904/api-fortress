//! Shared IPC types between Go and Rust.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalyzeRequest {
    /// Analyze response headers for security signals.
    #[serde(default)]
    pub analyze_headers: bool,
    /// Diff an observed JSON body against a documented schema.
    #[serde(default)]
    pub analyze_schema: bool,
    /// Scan body text for information-disclosure markers.
    #[serde(default)]
    pub analyze_disclosure: bool,
    pub response: Option<HttpResponse>,
    /// Documented OpenAPI schema (already resolved) when analyze_schema.
    pub schema: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HttpResponse {
    pub status_code: i64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalyzeResponse {
    /// Header observations: name -> observation (e.g. "missing", "weak", value summary).
    #[serde(default)]
    pub header_notes: Vec<HeaderNote>,
    /// Schema differences (empty when in sync).
    #[serde(default)]
    pub schema_diffs: Vec<SchemaDiff>,
    /// Disclosure markers found in the body.
    #[serde(default)]
    pub disclosure_hits: Vec<DisclosureHit>,
    /// Body statistics.
    #[serde(default)]
    pub body_stats: Option<BodyStats>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderNote {
    pub header: String,
    pub observation: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDiff {
    pub kind: String, // type-mismatch | missing-field | unexpected-field | missing-schema
    pub path: String,
    pub documented: String,
    pub observed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisclosureHit {
    pub marker: String,
    pub label: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyStats {
    pub bytes: usize,
    pub json_valid: bool,
    pub json_type: Option<String>,
    pub field_count: usize,
    pub array_length: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_minimal_request() {
        let raw = r#"{"analyze_headers":true,"response":{"status_code":404,"headers":{},"body":""}}"#;
        let req: AnalyzeRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.response.unwrap().status_code, 404);
    }

    #[test]
    fn deserialize_schema_request() {
        let raw = r#"{
            "analyze_schema": true,
            "response": {"status_code": 200, "body": "{\"a\":1}"},
            "schema": {"type":"object","required":["a","b"],"properties":{"a":{"type":"integer"},"b":{"type":"string"}}}
        }"#;
        let req: AnalyzeRequest = serde_json::from_str(raw).unwrap();
        assert!(req.analyze_schema);
        assert!(req.schema.is_some());
    }
}
