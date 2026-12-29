//! API Fortress response analyzer (Rust).
//!
//! Reads a JSON request from stdin, performs high-performance analysis and
//! writes a JSON response to stdout. The Go orchestrator spawns this process
//! per analysis batch; no network, file or environment access happens here.

mod analyze;
mod schemadiff;
mod types;

use std::io::{Read, Write};

fn main() {
    // Read the full request from stdin.
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        let _ = emit_error(&format!("read stdin: {e}"));
        std::process::exit(1);
    }
    let parsed: types::AnalyzeRequest = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(e) => {
            let _ = emit_error(&format!("invalid request JSON: {e}"));
            std::process::exit(1);
        }
    };
    let response = analyze::handle(parsed);
    let mut out = std::io::stdout();
    let body = serde_json::to_vec(&response).unwrap_or_default();
    let _ = out.write_all(&body);
    let _ = out.flush();
}

fn emit_error(msg: &str) -> std::io::Result<()> {
    let resp = types::AnalyzeResponse {
        error: Some(msg.to_string()),
        ..Default::default()
    };
    let body = serde_json::to_vec(&resp).unwrap_or_default();
    let mut out = std::io::stdout();
    out.write_all(&body)?;
    out.flush()
}

#[cfg(test)]
mod ipc_tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let raw = r#"{"analyze_headers":true,"response":{"status_code":200,"headers":{"server":"nginx/1.24.0"},"body":"{}"}}"#;
        let req: types::AnalyzeRequest = serde_json::from_str(raw).unwrap();
        assert!(req.analyze_headers);
        assert_eq!(req.response.as_ref().unwrap().status_code, 200);
    }
}
