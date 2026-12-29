//! JSON schema diffing: compares an observed JSON body with a documented
//! OpenAPI schema. Mirrors the Go implementation's semantics so both sides
//! produce identical results (verified by cross-language tests).

use crate::types::SchemaDiff;
use serde_json::Value;

/// Diff a documented schema against an observed JSON body.
pub fn diff(schema: &Value, body: &str) -> Vec<SchemaDiff> {
    let observed: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return vec![SchemaDiff {
                kind: "type-mismatch".into(),
                path: "$".into(),
                documented: "JSON".into(),
                observed: format!("unparseable body: {e}"),
            }]
        }
    };
    let mut diffs = Vec::new();
    diff_node(schema, &observed, "$", &mut diffs);
    diffs
}

fn diff_node(schema: &Value, observed: &Value, path: &str, diffs: &mut Vec<SchemaDiff>) {
    let obj = match schema.as_object() {
        Some(o) => o,
        None => return,
    };
    let mut st = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if st.is_empty() {
        if obj.contains_key("properties") {
            st = "object";
        } else if obj.contains_key("items") {
            st = "array";
        }
    }
    let ot = json_type(observed);

    if !st.is_empty() && st != ot {
        // integer/number interop is tolerated like in the Go engine.
        let num_ok = (st == "integer" && ot == "number") || (st == "number" && ot == "integer");
        if !num_ok {
            diffs.push(SchemaDiff {
                kind: "type-mismatch".into(),
                path: path.into(),
                documented: st.into(),
                observed: ot.into(),
            });
            return;
        }
    }

    match st {
        "object" => {
            let Some(obs) = observed.as_object() else { return };
            let props = obj.get("properties").and_then(|v| v.as_object());
            let additional = obj
                .get("additionalProperties")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let required: Vec<&str> = obj
                .get("required")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();

            for (name, val) in obs {
                let ps = props.and_then(|p| p.get(name)).filter(|p| p.is_object());
                match ps {
                    Some(p) => diff_node(p, val, &format!("{path}.{name}"), diffs),
                    None => {
                        if !additional {
                            diffs.push(SchemaDiff {
                                kind: "unexpected-field".into(),
                                path: format!("{path}.{name}"),
                                documented: "-".into(),
                                observed: json_type(val).into(),
                            });
                        }
                    }
                }
            }
            for r in required {
                if !obs.contains_key(r) {
                    diffs.push(SchemaDiff {
                        kind: "missing-field".into(),
                        path: format!("{path}.{r}"),
                        documented: "required".into(),
                        observed: "absent".into(),
                    });
                }
            }
        }
        "array" => {
            let Some(arr) = observed.as_array() else { return };
            let items = obj.get("items");
            let limit = arr.len().min(20);
            for (i, item) in arr.iter().enumerate().take(limit) {
                if let Some(items) = items {
                    diff_node(items, item, &format!("{path}[{i}]"), diffs);
                }
            }
        }
        _ => {}
    }
}

fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn in_sync_no_diffs() {
        let schema = json!({"type":"object","required":["id"],"properties":{"id":{"type":"integer"},"name":{"type":"string"}}});
        let body = r#"{"id":7,"name":"x"}"#;
        assert!(diff(&schema, body).is_empty());
    }

    #[test]
    fn type_mismatch() {
        let schema = json!({"type":"object","properties":{"id":{"type":"string"}}});
        let body = r#"{"id":7}"#;
        let d = diff(&schema, body);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, "type-mismatch");
        assert_eq!(d[0].path, "$.id");
    }

    #[test]
    fn missing_required_field() {
        let schema = json!({"type":"object","required":["token"],"properties":{"token":{"type":"string"}}});
        let body = r#"{"other":1}"#;
        let d = diff(&schema, body);
        assert!(d.iter().any(|x| x.kind == "missing-field" && x.path == "$.token"));
    }

    #[test]
    fn unexpected_field_only_when_no_additional() {
        let closed = json!({"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"}}});
        assert_eq!(diff(&closed, r#"{"a":1,"b":2}"#).len(), 1);
        let open = json!({"type":"object","properties":{"a":{"type":"integer"}}});
        assert_eq!(diff(&open, r#"{"a":1,"b":2}"#).len(), 0);
    }

    #[test]
    fn array_items() {
        let schema = json!({"type":"array","items":{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}}});
        let body = r#"[{"id":1},{"id":"x"}]"#;
        let d = diff(&schema, body);
        assert!(d.iter().any(|x| x.path == "$[1].id" && x.kind == "type-mismatch"));
    }

    #[test]
    fn invalid_json_reported() {
        let schema = json!({"type":"object"});
        let d = diff(&schema, "not json");
        assert_eq!(d.len(), 1);
        assert!(d[0].observed.contains("unparseable"));
    }

    #[test]
    fn integer_number_tolerance() {
        let schema = json!({"type":"object","properties":{"n":{"type":"number"}}});
        assert!(diff(&schema, r#"{"n":3}"#).is_empty());
    }
}
