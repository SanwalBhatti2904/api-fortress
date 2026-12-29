//! Request dispatch and analysis implementations.

use crate::schemadiff;
use crate::types::*;

/// Handle one analysis request.
pub fn handle(req: AnalyzeRequest) -> AnalyzeResponse {
    let mut out = AnalyzeResponse::default();
    let Some(resp) = req.response.clone() else {
        out.error = Some("no response provided".into());
        return out;
    };
    if req.analyze_headers {
        out.header_notes = analyze_headers(&resp);
    }
    if req.analyze_disclosure {
        out.disclosure_hits = analyze_disclosure(&resp);
    }
    if req.analyze_schema {
        if let Some(schema) = req.schema.clone() {
            out.schema_diffs = schemadiff::diff(&schema, &resp.body);
        }
    }
    out.body_stats = Some(body_stats(&resp));
    out
}

/// Header security analysis: presence and quality of security-relevant headers.
fn analyze_headers(resp: &HttpResponse) -> Vec<HeaderNote> {
    let mut notes = Vec::new();
    let get = |name: &str| -> Option<String> {
        resp.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    // Missing recommended security headers.
    let recommended: &[(&str, &str)] = &[
        ("strict-transport-security", "enforces HTTPS on repeat visits"),
        ("x-content-type-options", "prevents MIME sniffing"),
        ("x-frame-options", "prevents clickjacking"),
        ("content-security-policy", "restricts embedded content"),
        ("cache-control", "controls caching of sensitive data"),
    ];
    for (name, why) in recommended {
        if get(name).is_none() {
            notes.push(HeaderNote {
                header: name.to_string(),
                observation: "missing".into(),
                detail: format!("Recommended header absent ({why})."),
            });
        }
    }

    // Cookie attributes.
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            let lower = v.to_ascii_lowercase();
            let mut missing = Vec::new();
            if !lower.contains("secure") {
                missing.push("Secure");
            }
            if !lower.contains("httponly") {
                missing.push("HttpOnly");
            }
            if !lower.contains("samesite") {
                missing.push("SameSite");
            }
            if !missing.is_empty() {
                notes.push(HeaderNote {
                    header: "set-cookie".into(),
                    observation: "weak-attributes".into(),
                    detail: format!("Cookie missing: {}", missing.join(", ")),
                });
            }
        }
    }

    // CORS quality.
    let acao = get("access-control-allow-origin");
    let acac = get("access-control-allow-credentials");
    if let Some(origin) = &acao {
        if origin.trim() == "*" && acac.as_deref().map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) {
            notes.push(HeaderNote {
                header: "access-control-allow-origin".into(),
                observation: "unsafe-cors".into(),
                detail: "Wildcard origin combined with credentials is a dangerous CORS policy.".into(),
            });
        }
    }

    // Server version disclosure.
    for name in ["server", "x-powered-by", "x-aspnet-version", "x-runtime"] {
        if let Some(v) = get(name) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                notes.push(HeaderNote {
                    header: name.to_string(),
                    observation: "version-disclosure".into(),
                    detail: format!("Value reveals technology/version: {v}"),
                });
            }
        }
    }

    // Rate limit signals.
    let has_rate = resp
        .headers
        .keys()
        .any(|k| k.to_ascii_lowercase().contains("ratelimit"));
    if !has_rate && resp.status_code != 429 {
        notes.push(HeaderNote {
            header: "ratelimit-*".into(),
            observation: "no-rate-limit-headers".into(),
            detail: "No rate limit headers observed on this response.".into(),
        });
    }

    notes
}

/// Disclosure markers in the body.
fn analyze_disclosure(resp: &HttpResponse) -> Vec<DisclosureHit> {
    let body = &resp.body;
    let markers: &[(&str, &str)] = &[
        ("Traceback (most recent call last)", "Python traceback"),
        ("at java.", "Java stack trace"),
        ("SQL syntax", "SQL error"),
        ("PDOException", "PHP database error"),
        ("Fatal error", "fatal error message"),
        ("Warning:", "interpreter warning"),
        ("stack trace", "stack trace"),
        ("/usr/lib", "filesystem path"),
        ("/home/", "filesystem path"),
        ("C:\\\\inetpub", "Windows filesystem path"),
    ];
    let mut hits = Vec::new();
    for (pat, label) in markers {
        if let Some(pos) = find_case_insensitive(body, pat) {
            hits.push(DisclosureHit {
                marker: pat.to_string(),
                label: label.to_string(),
                excerpt: excerpt(&body[pos..], 160),
            });
        }
    }
    hits
}

fn find_case_insensitive(hay: &str, needle: &str) -> Option<usize> {
    let h: Vec<char> = hay.chars().collect();
    let n: Vec<char> = needle.chars().collect();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()]
            .iter()
            .zip(&n)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
    }
    None
}

fn excerpt(s: &str, n: usize) -> String {
    let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > n {
        let cut: String = collapsed.chars().take(n).collect();
        format!("{cut}…")
    } else {
        collapsed
    }
}

fn body_stats(resp: &HttpResponse) -> BodyStats {
    let bytes = resp.body.len();
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&resp.body);
    let (json_valid, json_type, field_count, array_length) = match parsed {
        Ok(v) => {
            let t = match &v {
                serde_json::Value::Object(_) => Some("object".to_string()),
                serde_json::Value::Array(_) => {
                    field_count_of(&v);
                    Some("array".to_string())
                }
                _ => None,
            };
            let mut array_length = None;
            if let serde_json::Value::Array(a) = &v {
                array_length = Some(a.len());
            }
            (true, t, field_count_of(&v), array_length)
        }
        Err(_) => (false, None, 0, None),
    };
    BodyStats {
        bytes,
        json_valid,
        json_type,
        field_count,
        array_length,
    }
}

fn field_count_of(v: &serde_json::Value) -> usize {
    match v {
        serde_json::Value::Object(m) => m.len(),
        serde_json::Value::Array(a) => a.first().map(field_count_of).unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn resp(status: i64, headers: Vec<(&str, &str)>, body: &str) -> HttpResponse {
        let mut h = HashMap::new();
        for (k, v) in headers {
            h.insert(k.to_string(), v.to_string());
        }
        HttpResponse {
            status_code: status,
            status: format!("{status} OK"),
            headers: h,
            body: body.to_string(),
            url: "https://api.example.test/v1/x".into(),
            elapsed_ms: 12.0,
        }
    }

    #[test]
    fn flags_missing_security_headers() {
        let r = resp(200, vec![("content-type", "application/json")], "{}");
        let notes = analyze_headers(&r);
        assert!(notes.iter().any(|n| n.header == "strict-transport-security" && n.observation == "missing"));
        assert!(notes.iter().any(|n| n.observation == "no-rate-limit-headers"));
    }

    #[test]
    fn flags_unsafe_cors() {
        let r = resp(
            200,
            vec![
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true"),
            ],
            "{}",
        );
        let notes = analyze_headers(&r);
        assert!(notes.iter().any(|n| n.observation == "unsafe-cors"));
    }

    #[test]
    fn flags_version_disclosure() {
        let r = resp(200, vec![("server", "nginx/1.24.0")], "{}");
        let notes = analyze_headers(&r);
        assert!(notes.iter().any(|n| n.observation == "version-disclosure" && n.header == "server"));
    }

    #[test]
    fn no_rate_note_when_429() {
        let r = resp(429, vec![], "{}");
        let notes = analyze_headers(&r);
        assert!(!notes.iter().any(|n| n.observation == "no-rate-limit-headers"));
    }

    #[test]
    fn detects_disclosure_markers() {
        let body = "{\"error\":\"Traceback (most recent call last): File \\\"/usr/lib/app.py\\\"\"}";
        let r = resp(500, vec![], body);
        let hits = analyze_disclosure(&r);
        assert!(hits.iter().any(|h| h.label == "Python traceback"));
        assert!(hits.iter().any(|h| h.label == "filesystem path"));
    }

    #[test]
    fn body_stats_json() {
        let r = resp(200, vec![], r#"{"a":1,"b":2}"#);
        let s = body_stats(&r);
        assert!(s.json_valid);
        assert_eq!(s.json_type.as_deref(), Some("object"));
        assert_eq!(s.field_count, 2);
    }

    #[test]
    fn case_insensitive_find() {
        assert!(find_case_insensitive("Hello World", "WORLD").is_some());
        assert!(find_case_insensitive("Hello", "xyz").is_none());
    }
}
