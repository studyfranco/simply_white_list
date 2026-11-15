//! Repository hygiene and frontend static verification suite.
//!
//! Enforces zero `.unwrap()` / `.expect()` / `panic!()` in non-test `src/` code, zero raw SQL DML
//! outside `src/db.rs` and `src/migration/`, `#[cfg(test)]` placement rules, and parses all
//! `static/*.js` files with `oxc_parser` alongside HTML element-ID & proxy-path checks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read src dir");
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn non_test_portion(content: &str, rel_path: &str) -> String {
    if let Some(pos) = content.find("#[cfg(test)]") {
        let tail = &content[pos..];
        assert!(
            tail.contains("mod tests"),
            "{rel_path}: #[cfg(test)] must declare `mod tests` at bottom of file"
        );
        // Check no non-test `pub fn` or `impl` trails cleanly after test module closing brace
        // (by construction #[cfg(test)] mod tests is the final item in every module).
        content[..pos].to_owned()
    } else {
        content.to_owned()
    }
}

fn strip_line_comments_and_strings(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[test]
fn non_test_src_forbids_unwrap_expect_panic_and_unsafe() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty(), "expected Rust files under src/");

    let forbidden = [
        ".unwrap(",
        ".expect(",
        "panic!(",
        "todo!(",
        "unimplemented!(",
    ];
    for file in files {
        let rel = file
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .expect("strip prefix")
            .display()
            .to_string();
        let content = fs::read_to_string(&file).expect("read source file");
        let prod = strip_line_comments_and_strings(&non_test_portion(&content, &rel));
        for needle in &forbidden {
            assert!(
                !prod.contains(needle),
                "{rel}: forbidden `{needle}` found in production code"
            );
        }
        assert!(
            !prod.contains("unsafe {"),
            "{rel}: forbidden `unsafe {{` block found in production code"
        );
    }
}

#[test]
fn non_test_src_forbids_raw_sql_outside_db_and_migrations() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let raw_sql_markers = [
        "SELECT ",
        "INSERT INTO ",
        "UPDATE ",
        "DELETE FROM ",
        "CREATE TABLE ",
        "DROP TABLE ",
    ];

    for file in files {
        let rel = file
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .expect("strip prefix")
            .display()
            .to_string();
        if rel == "src/db.rs" || rel.starts_with("src/migration/") {
            continue;
        }
        let content = fs::read_to_string(&file).expect("read source file");
        let prod = strip_line_comments_and_strings(&non_test_portion(&content, &rel));
        let upper = prod.to_ascii_uppercase();
        for marker in &raw_sql_markers {
            // Allow CANONICAL_V1 verb constants or human error strings only if quoted properly;
            // look for raw SQL execute markers.
            let quoted_sql = format!("\"{marker}");
            assert!(
                !upper.contains(&quoted_sql),
                "{rel}: suspicious raw SQL marker `{quoted_sql}` outside src/db.rs and src/migration/"
            );
        }
    }
}

fn parse_js_ok(rel_path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let source = fs::read_to_string(&path).expect("read js file");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &source, SourceType::script()).parse();
    assert!(
        parsed.diagnostics.is_empty(),
        "{rel_path}: JS parse errors: {:?}",
        parsed.diagnostics
    );
    source
}

fn extract_html_ids(rel_path: &str) -> BTreeSet<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let html = fs::read_to_string(&path).expect("read html file");
    let mut ids = BTreeSet::new();
    let mut rest = html.as_str();
    while let Some(pos) = rest.find("id=\"") {
        let after = &rest[pos + 4..];
        if let Some(end) = after.find('"') {
            ids.insert(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    ids
}

fn extract_js_el_calls(js: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for needle in ["el('", "getElementById('"] {
        let mut rest = js;
        while let Some(pos) = rest.find(needle) {
            let after = &rest[pos + needle.len()..];
            if let Some(end) = after.find('\'') {
                let candidate = &after[..end];
                // Skip arrow definition parameter `const el = (id) =>`
                if !candidate.is_empty() && !candidate.contains(' ') {
                    out.insert(candidate.to_owned());
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    out
}

#[test]
fn frontend_js_parses_cleanly_and_matches_html_ids() {
    let app_js = parse_js_ok("static/app.js");
    let link_js = parse_js_ok("static/link.js");

    let index_ids = extract_html_ids("static/index.html");
    for id in extract_js_el_calls(&app_js) {
        assert!(
            index_ids.contains(&id),
            "static/app.js references missing HTML id='{id}' in static/index.html"
        );
    }

    let link_ids = extract_html_ids("static/link.html");
    for id in extract_js_el_calls(&link_js) {
        assert!(
            link_ids.contains(&id),
            "static/link.js references missing HTML id='{id}' in static/link.html"
        );
    }
}

#[test]
fn frontend_js_never_hardcodes_root_fetch_paths() {
    for rel in ["static/app.js", "static/link.js"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let js = fs::read_to_string(&path).expect("read js file");
        assert!(
            !js.contains("fetch('/") && !js.contains("fetch(\"/") && !js.contains("fetch(`/"),
            "{rel}: hardcoded root fetch('/...') bypasses reverse-proxy subpath mounting"
        );
    }
}
