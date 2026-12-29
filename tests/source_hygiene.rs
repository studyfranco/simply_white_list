//! Repository policy checks for Rust sources, the manifest, and the static frontend.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const FRONTEND_PAIRS: [(&str, &str); 2] = [
    ("static/app.js", "static/index.html"),
    ("static/link.js", "static/link.html"),
];

fn read(path: impl AsRef<Path>) -> String {
    let path = Path::new(ROOT).join(path);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn files(dir: impl AsRef<Path>, extensions: &[&str], recursive: bool) -> Vec<PathBuf> {
    let dir = dir.as_ref();
    let mut paths = Vec::new();
    for entry in fs::read_dir(Path::new(ROOT).join(dir)).expect("read repository directory") {
        let entry = entry.expect("read directory entry");
        let name = entry.file_name();
        if matches!(
            name.to_str(),
            Some(".git" | "target" | "vendor" | "__pycache__")
        ) {
            continue;
        }
        let path = dir.join(name);
        if recursive && entry.file_type().expect("read file type").is_dir() {
            paths.extend(files(path, extensions, true));
        } else if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                extensions
                    .iter()
                    .any(|allowed| ext.eq_ignore_ascii_case(allowed))
            })
        {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    paths
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    Rust,
    JavaScript,
    Toml,
    Css,
    Sql,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    literal: Option<&'a str>,
}

fn word_char(ch: char, language: Language) -> bool {
    ch.is_alphanumeric()
        || ch == '_'
        || (ch == '$' && language == Language::JavaScript)
        || (ch == '-' && matches!(language, Language::Toml | Language::Css))
}

fn quoted_end(source: &str, quote: u8, honor_backslash: bool) -> usize {
    let mut escaped = false;
    for (index, byte) in source.bytes().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if honor_backslash && byte == b'\\' {
            escaped = true;
        } else if byte == quote {
            return index + 1;
        }
    }
    source.len()
}

fn block_comment_end(source: &str, nested: bool) -> usize {
    let mut depth = 1;
    let mut index = 2;
    while let Some(pair) = source.as_bytes().get(index..index + 2) {
        match pair {
            b"/*" if nested => depth += 1,
            b"*/" => {
                depth -= 1;
                if depth == 0 {
                    return index + 2;
                }
            }
            _ => {
                index += 1;
                continue;
            }
        }
        index += 2;
    }
    source.len()
}

fn rust_raw_string(source: &str) -> Option<(&str, usize)> {
    let tail = source
        .strip_prefix("br")
        .or_else(|| source.strip_prefix("cr"))
        .or_else(|| source.strip_prefix('r'))?;
    let hashes = tail.bytes().take_while(|&byte| byte == b'#').count();
    let body = tail[hashes..].strip_prefix('"')?;
    let suffix = format!("\"{}", &tail[..hashes]);
    let start = source.len() - body.len();
    let end = body.find(&suffix)?;
    Some((&body[..end], start + end + suffix.len()))
}

fn rust_char_end(source: &str) -> Option<usize> {
    let body = source.strip_prefix('\'')?;
    let ch = body.chars().next()?;
    let end = match ch {
        '\\' if body.starts_with("\\u{") => body.find('}')? + 1,
        '\\' if body.starts_with("\\x") => 4,
        '\\' => 2,
        _ => ch.len_utf8(),
    };
    // A lifetime begins with the same apostrophe as a character literal.
    (body.as_bytes().get(end) == Some(&b'\'')).then_some(end + 2)
}

fn js_regex_end(source: &str) -> Option<usize> {
    let mut escaped = false;
    let mut in_class = false;
    for (index, byte) in source.bytes().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' => escaped = true,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => {
                let flags = source[index + 1..]
                    .bytes()
                    .take_while(u8::is_ascii_alphabetic)
                    .count();
                return Some(index + 1 + flags);
            }
            b'\n' | b'\r' => break,
            _ => {}
        }
    }
    None
}

fn scan_js_template<'a>(source: &'a str, mut expression: impl FnMut(&'a str)) -> usize {
    let mut index = 1;
    while let Some(&byte) = source.as_bytes().get(index) {
        match byte {
            b'\\' => index += 2,
            b'`' => return index + 1,
            b'$' if source.as_bytes().get(index + 1) == Some(&b'{') => {
                index += 2;
                let start = index;
                let mut depth = 1;
                let mut previous = None;
                while index < source.len() && depth > 0 {
                    let (end, token) = next_token(&source[index..], Language::JavaScript, previous);
                    index += end;
                    if let Some(token) = token {
                        match token.text {
                            "{" => depth += 1,
                            "}" => depth -= 1,
                            _ => {}
                        }
                        previous = Some(token.text);
                    }
                }
                if depth == 0 {
                    expression(&source[start..index - 1]);
                }
            }
            _ => index += 1,
        }
    }
    source.len()
}

fn next_token<'a>(
    source: &'a str,
    language: Language,
    previous: Option<&str>,
) -> (usize, Option<Token<'a>>) {
    let first = source.chars().next().expect("nonempty lexer input");
    if first.is_whitespace() {
        return (first.len_utf8(), None);
    }
    if (matches!(language, Language::Rust | Language::JavaScript) && source.starts_with("//"))
        || (language == Language::Toml && first == '#')
        || (language == Language::Sql && source.starts_with("--"))
    {
        return (source.find('\n').unwrap_or(source.len()), None);
    }
    if language != Language::Toml && source.starts_with("/*") {
        return (block_comment_end(source, language == Language::Rust), None);
    }
    let opaque = |end, literal| {
        (
            end,
            Some(Token {
                text: &source[..end],
                literal,
            }),
        )
    };
    if language == Language::Rust {
        if let Some((body, end)) = rust_raw_string(source) {
            return opaque(end, Some(body));
        }
        if let Some(end) = rust_char_end(source) {
            return opaque(end, None);
        }
    }
    if first == '"' || (first == '\'' && language != Language::Rust) {
        let quote = source.as_bytes()[0];
        let end = quoted_end(
            source,
            quote,
            !(language == Language::Toml && quote == b'\''),
        );
        return opaque(end, source.get(1..end - 1));
    }
    if language == Language::JavaScript {
        if first == '`' {
            let end = scan_js_template(source, |_| {});
            return opaque(end, source.get(1..end - 1));
        }
        if first == '/'
            && matches!(
                previous,
                None | Some("(" | "[" | "=" | "," | ":" | "!" | "?" | "{" | ";" | "return" | ">")
            )
            && let Some(end) = js_regex_end(source)
        {
            return opaque(end, None);
        }
    }
    let end = if word_char(first, language) {
        source
            .find(|ch| !word_char(ch, language))
            .unwrap_or(source.len())
    } else {
        first.len_utf8()
    };
    opaque(end, None)
}

fn lex(mut source: &str, language: Language) -> Vec<Token<'_>> {
    let mut tokens: Vec<Token<'_>> = Vec::new();
    while !source.is_empty() {
        let (end, token) = next_token(source, language, tokens.last().map(|token| token.text));
        tokens.extend(token);
        source = &source[end..];
    }
    tokens
}

fn js_fragments(source: &str) -> Vec<Vec<Token<'_>>> {
    fn visit<'a>(source: &'a str, fragments: &mut Vec<Vec<Token<'a>>>) {
        let tokens = lex(source, Language::JavaScript);
        for token in &tokens {
            if token.text.starts_with('`') {
                scan_js_template(token.text, |expression| visit(expression, fragments));
            }
        }
        fragments.push(tokens);
    }

    let mut fragments = Vec::new();
    visit(source, &mut fragments);
    fragments
}

fn starts(tokens: &[Token<'_>], pattern: &[&str]) -> bool {
    tokens.get(..pattern.len()).is_some_and(|prefix| {
        prefix
            .iter()
            .map(|token| token.text)
            .eq(pattern.iter().copied())
    })
}

fn contains(tokens: &[Token<'_>], pattern: &[&str]) -> bool {
    tokens
        .windows(pattern.len())
        .any(|window| starts(window, pattern))
}

fn matching_end(tokens: &[Token<'_>], open: &str, close: &str) -> Option<usize> {
    if !starts(tokens, &[open]) {
        return None;
    }
    let mut depth = 0;
    for (index, token) in tokens.iter().enumerate() {
        if token.text == open {
            depth += 1;
        } else if token.text == close {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn manifest_level<'a>(tokens: &[Token<'a>]) -> Option<&'a str> {
    if let [token] = tokens {
        return token.literal;
    }
    tokens.windows(3).find_map(|window| {
        if window[0].literal.unwrap_or(window[0].text) == "level" && window[1].text == "=" {
            return window[2].literal;
        }
        None
    })
}

fn parse_manifest_entries(
    manifest: &str,
) -> Result<BTreeMap<(String, String), Vec<Token<'_>>>, &'static str> {
    let mut section = String::new();
    let mut entries = BTreeMap::new();
    let mut lines = manifest.lines();
    while let Some(line) = lines.next() {
        let tokens = lex(line, Language::Toml);
        if starts(&tokens, &["["]) {
            section = tokens
                .iter()
                .map(|token| token.literal.unwrap_or(token.text))
                .collect();
        } else if let Some(eq) = tokens.iter().position(|token| token.text == "=") {
            let key = tokens[..eq]
                .iter()
                .map(|token| token.literal.unwrap_or(token.text))
                .collect::<String>();
            let mut value = tokens[eq + 1..].to_vec();
            let mut depth = 0;
            let mut next = 0;
            loop {
                for token in &value[next..] {
                    match token.text {
                        "[" | "{" => depth += 1,
                        "]" | "}" => depth -= 1,
                        _ => {}
                    }
                }
                if depth <= 0 {
                    break;
                }
                next = value.len();
                value.extend(lex(
                    lines.next().ok_or("unfinished manifest value")?,
                    Language::Toml,
                ));
            }
            entries.insert((section.clone(), key), value);
        }
    }
    Ok(entries)
}

fn manifest_policy(manifest: &str) -> Result<(), &'static str> {
    let entries = parse_manifest_entries(manifest)?;

    let value = |section: &str, key: &str| {
        entries
            .get(&(section.to_owned(), key.to_owned()))
            .map_or(&[][..], Vec::as_slice)
    };
    let lint = |group: &str, name: &str| {
        manifest_level(value(group, name))
            .or_else(|| manifest_level(value(group, &format!("{name}.level"))))
            .or_else(|| {
                manifest_level(value(
                    &format!("{}.{name}]", group.trim_end_matches(']')),
                    "level",
                ))
            })
    };
    if !matches!(value("[package]", "edition"), [token] if token.literal == Some("2024"))
        || entries.contains_key(&("[package]".into(), "rust-version".into()))
    {
        return Err("package must use edition 2024 without a rust-version key");
    }
    if lint("[lints.rust]", "unsafe_code") != Some("forbid")
        || lint("[lints.rust]", "missing_docs") != Some("warn")
    {
        return Err("unsafe_code must be forbidden and missing_docs must be warned");
    }
    if ["all", "pedantic"]
        .iter()
        .any(|key| lint("[lints.clippy]", key) != Some("warn"))
        || entries.iter().any(|((section, key), value)| {
            (section == "[lints.clippy]"
                || (section.starts_with("[lints.clippy.") && key == "level"))
                && manifest_level(value) == Some("allow")
        })
    {
        return Err("Clippy must warn on all and pedantic and must not set allow levels");
    }
    let features = |dependency| {
        let inline = value("[dependencies]", dependency);
        let tokens = if let Some(index) = inline.windows(3).position(|window| {
            window[0].literal.unwrap_or(window[0].text) == "features"
                && starts(&window[1..], &["=", "["])
        }) {
            &inline[index + 3..]
        } else {
            let table = value(&format!("[dependencies.{dependency}]"), "features");
            let dotted = value("[dependencies]", &format!("{dependency}.features"));
            table
                .get(1..)
                .or_else(|| dotted.get(1..))
                .unwrap_or_default()
        };
        tokens
            .iter()
            .take_while(|token| token.text != "]")
            .filter_map(|token| token.literal.filter(|feature| feature.starts_with("sqlx-")))
            .collect::<BTreeSet<_>>()
    };
    let orm = features("sea-orm");
    if orm != BTreeSet::from(["sqlx-mysql", "sqlx-postgres", "sqlx-sqlite"])
        || orm != features("sea-schema")
    {
        return Err("SeaORM and sea-schema must enable all three sqlx drivers");
    }
    Ok(())
}

#[test]
fn cargo_manifest_enforces_lints_and_sea_orm_driver_parity() {
    assert_eq!(manifest_policy(&read("Cargo.toml")), Ok(()));
}

#[test]
fn manifest_policy_rejects_regressions() {
    let valid = r#"
[package]
edition = "2024" # Keep the edition current.
[lints.rust]
unsafe_code = 'forbid'
missing_docs = "warn"
[lints.clippy]
all = { level = "warn", priority = -2 }
pedantic = "warn"
[dependencies]
sea-orm = { version = "2", features = ["sqlx-sqlite", "sqlx-mysql", "sqlx-postgres"] }
sea-schema = { features = [
    "sqlx-sqlite",
    "sqlx-mysql",
    "sqlx-postgres",
] }
"#;
    assert_eq!(manifest_policy(valid), Ok(()));
    for invalid in [
        valid.replace("2024", "2021"),
        valid.replace("[package]", "[package]\nrust-version = '1.85'"),
        valid.replace("'forbid'", "'deny'"),
        valid.replace("missing_docs = \"warn\"", ""),
        valid.replace("missing_docs = \"warn\"", "missing_docs = \"allow\""),
        valid.replace("pedantic = \"warn\"", "pedantic = \"deny\""),
        valid.replace("[lints.clippy]", "[lints.clippy]\nunwrap_used = 'allow'"),
        valid.replace(
            "[lints.clippy]",
            "[lints.clippy]\nunwrap_used = { level = 'allow' }",
        ),
        valid.replace("    \"sqlx-mysql\",", ""),
    ] {
        assert!(manifest_policy(&invalid).is_err(), "{invalid}");
    }
}

const CLIPPY_ALLOW: &str = concat!("#[", "allow(clippy::");
const CLIPPY_INNER_ALLOW: &str = concat!("#![", "allow(clippy::");
const CLIPPY_INNER_EXPECT: &str = concat!("#![", "expect(clippy::");
const CLIPPY_EXPECT: &str = concat!("#[", "expect(clippy::");

fn pattern_matches(tokens: &[Token<'_>], pattern: &[Token<'_>]) -> bool {
    tokens.get(..pattern.len()).is_some_and(|prefix| {
        prefix
            .iter()
            .map(|token| token.text)
            .eq(pattern.iter().map(|token| token.text))
    })
}

fn entity_model_expectation(
    tokens: &[Token<'_>],
    prefix_len: usize,
    attributes: &[&[Token<'_>]],
) -> bool {
    let [lint, comma, reason, eq, explanation, rest @ ..] = &tokens[prefix_len..] else {
        return false;
    };
    if lint.text != "struct_excessive_bools"
        || comma.text != ","
        || reason.text != "reason"
        || eq.text != "="
        || explanation
            .literal
            .is_none_or(|reason| reason.trim().is_empty())
        || !(starts(rest, &[")", "]"]) || starts(rest, &[",", ")", "]"]))
    {
        return false;
    }
    let mut attributes = attributes.iter().copied().chain(std::iter::once(tokens));
    let mut has_entity_derive = false;
    let mut item = attributes.next().unwrap_or(tokens);
    while starts(item, &["#", "["]) {
        let Some(end) = matching_end(&item[1..], "[", "]") else {
            return false;
        };
        let attr = &item[2..=end];
        has_entity_derive |= starts(attr, &["derive", "("])
            && attr.iter().any(|token| token.text == "DeriveEntityModel");
        item = attributes.next().unwrap_or(&item[end + 2..]);
    }
    if !has_entity_derive {
        return false;
    }
    if starts(item, &["pub"]) {
        item = &item[1..];
        if let Some(end) = matching_end(item, "(", ")") {
            item = &item[end + 1..];
        }
    }
    if !starts(item, &["struct", "Model", "{"]) {
        return false;
    }
    let Some(end) = matching_end(&item[2..], "{", "}") else {
        return false;
    };
    let mut depth = 0;
    let mut bool_fields = 0;
    for (index, token) in item[3..end + 2].iter().enumerate() {
        match token.text {
            "(" | "[" | "{" | "<" => depth += 1,
            ")" | "]" | "}" | ">" => depth -= 1,
            ":" if depth == 0
                && (starts(&item[index + 4..], &["bool", ","])
                    || starts(&item[index + 4..], &["bool", "}"])) =>
            {
                bool_fields += 1;
            }
            _ => {}
        }
    }
    bool_fields >= 4
}

fn forbidden_clippy_attribute(source: &str) -> Option<&'static str> {
    let tokens = lex(source, Language::Rust);
    let suppressions = [CLIPPY_ALLOW, CLIPPY_INNER_ALLOW, CLIPPY_INNER_EXPECT]
        .map(|pattern| (pattern, lex(pattern, Language::Rust)));
    let expect = lex(CLIPPY_EXPECT, Language::Rust);
    let mut attributes = Vec::new();
    let mut chain_end = 0;
    for index in 0..tokens.len() {
        let tail = &tokens[index..];
        if let Some((pattern, _)) = suppressions
            .iter()
            .find(|(_, pattern)| clippy_lint_list(tail, pattern))
        {
            return Some(pattern);
        }
        if starts(tail, &["#", "["]) {
            if chain_end != index {
                attributes.clear();
            }
            if clippy_lint_list(tail, &expect)
                && !(pattern_matches(tail, &expect)
                    && entity_model_expectation(tail, expect.len(), &attributes))
            {
                return Some(CLIPPY_EXPECT);
            }
            attributes.push(tail);
            chain_end = matching_end(&tail[1..], "[", "]").map_or(index, |end| index + end + 2);
        }
    }
    None
}

fn clippy_lint_list(tokens: &[Token<'_>], pattern: &[Token<'_>]) -> bool {
    let attribute = &pattern[..pattern.len() - 3];
    if !pattern_matches(tokens, attribute) {
        return false;
    }
    let list = &tokens[attribute.len() - 1..];
    matching_end(list, "(", ")").is_some_and(|end| contains(&list[..end], &["clippy", ":", ":"]))
}

#[test]
fn rust_sources_forbid_clippy_suppressions_except_entity_model_booleans() {
    for file in files("src", &["rs"], true)
        .into_iter()
        .chain(files("tests", &["rs"], true))
    {
        assert_eq!(
            forbidden_clippy_attribute(&read(&file)),
            None,
            "{}: forbidden Clippy lint attribute",
            file.display(),
        );
    }
}

#[test]
fn rust_sources_forbid_allow_attributes_and_ignored_tests() {
    for file in files("src", &["rs"], true)
        .into_iter()
        .chain(files("tests", &["rs"], true))
    {
        let source = read(&file);
        let tokens = lex(&source, Language::Rust);
        assert!(
            !contains(&tokens, &["#", "[", "allow", "("])
                && !contains(&tokens, &["#", "!", "[", "allow", "("]),
            "{}: lint allow attributes are forbidden",
            file.display()
        );
        let has_ignore = tokens
            .windows(3)
            .any(|w| w[0].text == "#" && w[1].text == "[" && w[2].text == "ignore");
        assert!(
            !has_ignore,
            "{}: #[ignore] tests are forbidden",
            file.display(),
        );
    }
}

#[test]
fn clippy_policy_rejects_unqualified_suppressions() {
    let derive = "#[derive(Clone, sea_orm::DeriveEntityModel)]";
    let allowed = concat!(
        "#[",
        "expect(clippy::struct_excessive_bools, reason = \"database columns\")]"
    );
    let model = "pub struct Model { a: bool, b: bool, c: bool, d: bool }";
    for accepted in [
        format!("{derive} {allowed} {model}"),
        format!("{allowed} {derive} {model}"),
        format!("/* {CLIPPY_ALLOW} */ const EXAMPLE: &str = r#\"{CLIPPY_EXPECT}\"#;"),
    ] {
        assert_eq!(forbidden_clippy_attribute(&accepted), None, "{accepted}");
    }
    for invalid in [
        format!("{CLIPPY_ALLOW}unwrap_used)] fn f() {{}}"),
        format!("{CLIPPY_INNER_ALLOW}unwrap_used)]"),
        format!("{CLIPPY_INNER_EXPECT}unwrap_used)]"),
        concat!("#[", "allow(unused, clippy::unwrap_used)]").to_owned(),
        format!("{CLIPPY_EXPECT}unwrap_used, reason = \"test\")] fn f() {{}}"),
        format!("{CLIPPY_EXPECT}struct_excessive_bools)] {derive} {model}"),
        format!(
            "{derive} {allowed} {}",
            model.replace("d: bool", "d: Option<bool>")
        ),
        format!("{derive} {allowed} {}", model.replace("Model", "Other")),
        format!("{derive} fn unrelated() {{}} {allowed} {model}"),
    ] {
        assert!(forbidden_clippy_attribute(&invalid).is_some(), "{invalid}");
    }
}

fn test_module_offset(tokens: &[Token<'_>]) -> Result<usize, &'static str> {
    let mut depth = 0;
    for (index, token) in tokens.iter().enumerate() {
        match token.text {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" => depth -= 1,
            _ => {}
        }
        if starts(&tokens[index..], &["#", "[", "cfg", "(", "test", ")", "]"]) {
            let tail = &tokens[index + 7..];
            // Nested test-only helper functions stay in the production scan.
            if depth > 0 && starts(tail, &["fn"]) {
                continue;
            }
            if depth != 0 {
                return Err("mod tests must be at file scope");
            }
            if !starts(tail, &["mod", "tests", "{"]) {
                return Err("top-level #[cfg(test)] must immediately precede mod tests");
            }
            let end = matching_end(&tail[2..], "{", "}").ok_or("unclosed test module")?;
            if end + 3 != tail.len() {
                return Err("mod tests must be the final item in the file");
            }
            return Ok(index);
        }
    }
    Ok(tokens.len())
}

#[test]
fn every_source_file_places_its_test_module_last() {
    for file in files("src", &["rs"], true) {
        let source = read(&file);
        if let Err(error) = test_module_offset(&lex(&source, Language::Rust)) {
            panic!("{}: {error}", file.display());
        }
    }
}

#[test]
fn test_module_placement_rejects_wrong_or_trailing_items() {
    for invalid in [
        "#[cfg(test)] fn helper() {} mod tests {}",
        "#[cfg(test)] mod other {}",
        "#[cfg(test)] mod tests;",
        "#[cfg(test)] mod tests { fn nested() {}",
        "impl T { #[cfg(test)] fn helper() {} } #[cfg(test)] mod tests {} fn trailing() {}",
        "mod nested { #[cfg(test)] mod tests {} }",
        "#[cfg(test)] mod tests {} const TRAILING: () = ();",
        "#[cfg(test)] mod tests {} \"trailing literal\"",
    ] {
        assert!(
            test_module_offset(&lex(invalid, Language::Rust)).is_err(),
            "{invalid}"
        );
    }
    assert_eq!(
        test_module_offset(&lex(
            r##"#[cfg (test)] mod tests { fn nested() { let _ = (r#"}"#, '}'); } } /* trailing */"##,
            Language::Rust
        )),
        Ok(0)
    );
}

fn production<'a, 'b>(tokens: &'b [Token<'a>], path: &Path) -> &'b [Token<'a>] {
    let end =
        test_module_offset(tokens).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    &tokens[..end]
}

const FORBIDDEN_RUST: &[&str] = &[
    ".unwrap(",
    ".expect(",
    "panic!",
    "todo!",
    "unimplemented!",
    "dbg!",
    "unsafe {",
    "unsafe fn",
    "unsafe impl",
    "unsafe extern",
    "unsafe trait",
];

fn code_marker<'a>(tokens: &[Token<'_>], markers: &'a [&str]) -> Option<&'a str> {
    markers.iter().copied().find(|marker| {
        let pattern = lex(marker, Language::Rust);
        tokens
            .windows(pattern.len())
            .any(|window| pattern_matches(window, &pattern))
    })
}

#[test]
fn non_test_src_forbids_unwrap_expect_panic_and_unsafe() {
    let sources = files("src", &["rs"], true);
    assert_ne!(sources, [] as [PathBuf; 0], "expected Rust files in src/");
    for file in sources {
        assert_eq!(
            code_marker(
                production(&lex(&read(&file), Language::Rust), &file),
                FORBIDDEN_RUST
            ),
            None,
            "{}: forbidden Rust operation",
            file.display()
        );
    }
}

#[test]
fn production_code_check_rejects_each_forbidden_operation() {
    for &marker in FORBIDDEN_RUST {
        assert_eq!(
            code_marker(&lex(marker, Language::Rust), FORBIDDEN_RUST),
            Some(marker)
        );
    }
    let source = r##"
        // x.unwrap(); unsafe fn x()
        /* outer /* dbg!(x) */ todo!() */
        let _ = ("escaped \" .expect(", r#"unsafe { panic!("broken")"#, '}');
        #[cfg(test)] mod tests { fn permitted() { panic!(); } }
    "##;
    let tokens = lex(source, Language::Rust);
    assert_eq!(
        code_marker(production(&tokens, Path::new("fixture.rs")), FORBIDDEN_RUST),
        None
    );
    assert_eq!(
        code_marker(
            &lex("value. /* gap */ unwrap ()", Language::Rust),
            FORBIDDEN_RUST
        ),
        Some(".unwrap(")
    );
}

const RAW_SQL_MARKERS: &[&str] = &[
    "Statement::from_",
    "execute_raw(",
    "query_raw(",
    "query_one_raw(",
    "query_all_raw(",
    "execute_unprepared(",
    "from_raw_sql(",
    "Expr::cust",
];
const DML_SHAPES: &[(&str, &str)] = &[
    ("INSERT", "INTO"),
    ("UPDATE", "SET"),
    ("SELECT", "FROM"),
    ("DELETE", "FROM"),
];
const RAW_SQL_ALLOWED: &[&str] = &[];

fn dml_shape(literal: &str) -> Option<&'static str> {
    let normalized = literal
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t");
    let tokens = lex(&normalized, Language::Sql);
    tokens
        .split(|token| token.text == ";")
        .find_map(|statement| {
            let first = statement.first()?;
            let cte = first.text.eq_ignore_ascii_case("WITH");
            statement
                .iter()
                .enumerate()
                .take(if cte { statement.len() } else { 1 })
                .find_map(|(index, first)| {
                    DML_SHAPES.iter().find_map(|&(verb, keyword)| {
                        if !first.text.eq_ignore_ascii_case(verb) {
                            return None;
                        }
                        let arguments = &statement[index + 1..];
                        let matches = if matches!(verb, "INSERT" | "DELETE") {
                            arguments.len() > 1 && arguments[0].text.eq_ignore_ascii_case(keyword)
                        } else {
                            arguments
                                .windows(3)
                                .any(|window| window[1].text.eq_ignore_ascii_case(keyword))
                        };
                        matches.then_some(verb)
                    })
                })
        })
}

fn raw_sql_violation(tokens: &[Token<'_>]) -> Option<&'static str> {
    RAW_SQL_MARKERS
        .iter()
        .copied()
        .find(|marker| {
            let pattern = lex(marker, Language::Rust);
            tokens.windows(pattern.len()).any(|window| {
                let last = pattern.len() - 1;
                pattern_matches(window, &pattern)
                    || (matches!(*marker, "Statement::from_" | "Expr::cust")
                        && pattern_matches(window, &pattern[..last])
                        && window[last].text.starts_with(pattern[last].text))
            })
        })
        .or_else(|| {
            tokens
                .iter()
                .filter_map(|token| token.literal)
                .find_map(dml_shape)
        })
}

#[test]
fn non_test_src_forbids_raw_sql() {
    let sources = files("src", &["rs"], true);
    assert_ne!(sources, [] as [PathBuf; 0], "expected Rust files in src/");
    for file in sources {
        assert_eq!(
            raw_sql_violation(production(&lex(&read(&file), Language::Rust), &file)),
            None,
            "{}: raw SQL in production code",
            file.display()
        );
    }
}

#[test]
fn raw_sql_has_no_exemptions() {
    assert_eq!(RAW_SQL_ALLOWED, &[] as &[&str]);
}

#[test]
fn raw_sql_check_rejects_code_markers_and_dml_in_literals() {
    for &marker in RAW_SQL_MARKERS {
        assert_eq!(
            raw_sql_violation(&lex(marker, Language::Rust)),
            Some(marker)
        );
    }
    for (code, marker) in [
        (
            "Statement :: /* gap */ from_sql_and_values(backend, sql, values)",
            "Statement::from_",
        ),
        ("Expr :: cust_with_values(sql, values)", "Expr::cust"),
    ] {
        assert_eq!(raw_sql_violation(&lex(code, Language::Rust)), Some(marker));
    }
    for sql in [
        r#"" insert\n INTO keys(id) VALUES (1)""#,
        "r#\"uPdAtE keys\n  sEt name = 'test'\"#",
        "\"SELECT id, name\tFROM keys\"",
        "\"SELECT*FROM keys\"",
        "\"WITH ids AS (SELECT*FROM keys) SELECT id FROM ids\"",
        "\"delete   from keys WHERE id = 1\"",
    ] {
        assert!(
            raw_sql_violation(&lex(sql, Language::Rust)).is_some(),
            "{sql}"
        );
    }
    let harmless = r#"/* "DELETE FROM keys" */ "delete IP from Vault whitelist"; "execute_raw("#;
    assert_eq!(raw_sql_violation(&lex(harmless, Language::Rust)), None);
}

fn js_diagnostics(source: &str) -> Option<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::script()).parse();
    (!parsed.diagnostics.is_empty()).then(|| format!("{:?}", parsed.diagnostics))
}

#[test]
fn frontend_assets_exist_and_javascript_parses_cleanly() {
    for (script, page) in FRONTEND_PAIRS {
        assert!(Path::new(ROOT).join(page).is_file(), "missing {page}");
        assert_eq!(js_diagnostics(&read(script)), None, "{script}");
    }
    assert!(Path::new(ROOT).join("static/style.css").is_file());
}

#[test]
fn the_syntax_check_rejects_broken_javascript() {
    assert!(js_diagnostics("const broken = ;").is_some());
}

struct Tag<'a> {
    name: &'a str,
    attributes: Vec<(&'a str, &'a str)>,
    raw_text: Option<&'a str>,
}

impl<'a> Tag<'a> {
    fn attribute(&self, name: &str) -> Option<&'a str> {
        self.attributes
            .iter()
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(*value))
    }
}

fn html_raw_text<'a>(source: &'a str, name: &str) -> (&'a str, &'a str) {
    let closing = format!("</{}", name.to_ascii_lowercase());
    if let Some(start) = source
        .to_ascii_lowercase()
        .match_indices(&closing)
        .find_map(|(index, _)| {
            source[index + closing.len()..]
                .starts_with(|ch: char| ch == '>' || ch.is_whitespace())
                .then_some(index)
        })
    {
        let rest = source[start..].split_once('>').map_or("", |(_, rest)| rest);
        return (&source[..start], rest);
    }
    (source, "")
}

fn html_tags(mut source: &str) -> Vec<Tag<'_>> {
    let mut tags = Vec::new();
    while let Some((_, after)) = source.split_once('<') {
        source = after;
        if let Some(comment) = source.strip_prefix("!--") {
            source = comment.split_once("-->").map_or("", |(_, rest)| rest);
            continue;
        }
        if !source.starts_with(|ch: char| ch.is_ascii_alphabetic()) {
            continue;
        }
        let end = source
            .find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-')
            .unwrap_or(source.len());
        let mut tag = Tag {
            name: &source[..end],
            attributes: Vec::new(),
            raw_text: None,
        };
        source = &source[end..];
        loop {
            source = source.trim_start();
            if let Some(rest) = source.strip_prefix('>') {
                source = rest;
                if ["script", "style", "textarea", "title"]
                    .iter()
                    .any(|name| tag.name.eq_ignore_ascii_case(name))
                {
                    let (raw_text, rest) = html_raw_text(source, tag.name);
                    tag.raw_text = Some(raw_text);
                    source = rest;
                }
                tags.push(tag);
                break;
            }
            if source.is_empty() || source.starts_with('<') {
                break;
            }
            if let Some(rest) = source.strip_prefix('/') {
                source = rest;
                continue;
            }
            let end = source
                .find(|ch: char| ch.is_whitespace() || matches!(ch, '=' | '>' | '<' | '/'))
                .unwrap_or(source.len());
            if end == 0 {
                source = &source[1..];
                continue;
            }
            let name = &source[..end];
            source = source[end..].trim_start();
            let Some(value) = source.strip_prefix('=') else {
                tag.attributes.push((name, ""));
                continue;
            };
            let value = value.trim_start();
            let (attribute, rest) = if value.starts_with(['"', '\'']) {
                let end = quoted_end(value, value.as_bytes()[0], false);
                (value.get(1..end - 1).unwrap_or(""), &value[end..])
            } else {
                let end = value
                    .find(|ch: char| ch.is_whitespace() || ch == '>')
                    .unwrap_or(value.len());
                value.split_at(end)
            };
            tag.attributes.push((name, attribute));
            source = rest;
        }
    }
    tags
}

fn static_js_string(token: Token<'_>) -> Option<&str> {
    token
        .literal
        .filter(|literal| !token.text.starts_with('`') || !literal.contains("${"))
}

fn missing_dom_ids<'a>(js: &'a str, html: &str) -> BTreeSet<&'a str> {
    let tokens = lex(js, Language::JavaScript);
    let tags = html_tags(html);
    let mut ids: BTreeSet<_> = tags.iter().filter_map(|tag| tag.attribute("id")).collect();
    for literal in tokens.iter().filter_map(|token| token.literal) {
        ids.extend(
            html_tags(literal)
                .iter()
                .filter_map(|tag| tag.attribute("id"))
                .filter(|id| !id.contains("${")),
        );
    }
    for (index, token) in tokens.iter().enumerate() {
        let tail = &tokens[index..];
        let value = match tail {
            [_, _, _, value, ..] if starts(tail, &[".", "id", "="]) => Some(*value),
            [_, key, _, _, value, ..]
                if token.text == "["
                    && key.literal == Some("id")
                    && starts(&tail[2..], &["]", "="]) =>
            {
                Some(*value)
            }
            [_, _, key, _, value, close, ..]
                if starts(tail, &["setAttribute", "("])
                    && key.literal == Some("id")
                    && tail[3].text == ","
                    && close.text == ")" =>
            {
                Some(*value)
            }
            _ => None,
        };
        ids.extend(value.and_then(static_js_string));
    }

    tokens
        .windows(4)
        .filter(|window| {
            matches!(window[0].text, "el" | "getElementById")
                && window[1].text == "("
                && matches!(window[3].text, ")" | ",")
        })
        .filter_map(|window| static_js_string(window[2]))
        .filter(|id| !ids.contains(id))
        .collect()
}

fn missing_tab_panels(html: &str) -> BTreeSet<&str> {
    let tags = html_tags(html);
    let ids: BTreeSet<_> = tags.iter().filter_map(|tag| tag.attribute("id")).collect();
    tags.iter()
        .filter_map(|tag| tag.attribute("data-tab"))
        .filter(|tab| !ids.contains(format!("tab-{tab}").as_str()))
        .collect()
}

#[test]
fn frontend_dom_references_and_tab_panels_exist() {
    for (script, page) in FRONTEND_PAIRS {
        assert_eq!(
            missing_dom_ids(&read(script), &read(page)),
            BTreeSet::new(),
            "{script}: missing DOM IDs in {page} or injected HTML"
        );
    }
    assert_eq!(
        missing_tab_panels(&read("static/index.html")),
        BTreeSet::new(),
        "static/index.html: missing tab panels"
    );
}

#[test]
fn dom_id_check_rejects_missing_single_and_double_quoted_ids() {
    let js = r#"
        el('single'); el("double"); document.getElementById('first');
        document.getElementById ( "second" ); notel('ignored');
        el(`tab-${name}`); el('available'); el('injected'); el('assigned');
        const html = `<div id="injected">${value}</div>`;
        element.id = 'assigned';
        el('bracket'); el('attribute');
        element["id"] = "bracket";
        element.setAttribute("id", "attribute");
        // el('comment');
    "#;
    assert_eq!(
        missing_dom_ids(js, "<main data-id='single' id = 'available'></main>"),
        BTreeSet::from(["double", "first", "second", "single"]),
    );
}

#[test]
fn tab_panel_check_rejects_missing_panel() {
    assert_eq!(
        missing_tab_panels(
            r#"<!-- <div id="tab-missing"> --><button data-tab="missing"></button><button data-tab='ok'></button><div id='tab-ok'></div>"#
        ),
        BTreeSet::from(["missing"]),
    );
}

fn root_fetch_path(js: &str) -> Option<&str> {
    js_fragments(js).iter().find_map(|tokens| {
        tokens.windows(3).find_map(|window| {
            if starts(window, &["fetch", "("]) {
                return window[2].literal.filter(|path| path.starts_with('/'));
            }
            None
        })
    })
}

#[test]
fn frontend_js_never_hardcodes_root_fetch_paths() {
    for file in files("static", &["js"], false) {
        assert_eq!(
            root_fetch_path(&read(&file)),
            None,
            "{}: root fetch bypasses reverse-proxy mount",
            file.display()
        );
    }
}

#[test]
fn root_fetch_check_rejects_whitespace_and_each_quote_style() {
    for js in [
        "fetch ('/api')",
        "window.fetch\n(\n \"/api\")",
        "fetch ( /* gap */ `/api/${id}`)",
        "`${fetch('/api')}`",
    ] {
        assert!(root_fetch_path(js).is_some(), "{js}");
    }
    assert_eq!(
        root_fetch_path("prefetch('/api'); fetch(`${base}/api`); // fetch('/api')"),
        None
    );
}

fn function_body<'a, 'b>(tokens: &'b [Token<'a>], name: &str) -> Option<&'b [Token<'a>]> {
    let start = tokens
        .windows(3)
        .position(|window| starts(window, &["function", name, "("]))?;
    let params = &tokens[start + 2..];
    let body = &params[matching_end(params, "(", ")")? + 1..];
    Some(&body[1..matching_end(body, "{", "}")?])
}

fn preserves_proxy_routing(js: &str, html: &str) -> bool {
    let tokens = lex(js, Language::JavaScript);
    let optional_base = html_tags(html).iter().any(|tag| {
        tag.name.eq_ignore_ascii_case("input")
            && matches!(
                tag.attribute("id"),
                Some("api-base-input" | "login-api-base")
            )
            && tag.attribute("required").is_none()
    });
    let Some(request) = function_body(&tokens, "requestBase") else {
        return false;
    };
    let pathname = ["window", ".", "location", ".", "pathname"];
    let derives_request_base = contains(request, &pathname)
        || (contains(request, &["return", "deriveRequestBase", "(", ")"])
            && function_body(&tokens, "deriveRequestBase")
                .is_some_and(|body| contains(body, &pathname)));
    let independent_signing_base = function_body(&tokens, "signingBase").is_some_and(|body| {
        contains(body, &["state", ".", "apiBase"]) && !contains(body, &["requestBase", "("])
    });
    let signed_request = function_body(&tokens, "apiFetch").is_some_and(|body| {
        contains(
            body,
            &["signTarget", "=", "`${signingBase()}${endpointPath}`"],
        ) && contains(
            body,
            &["signCanonicalV1", "(", "method", ",", "signTarget", ","],
        ) && contains(body, &["fetch", "(", "`${requestBase()}${endpointPath}`"])
    });
    optional_base && derives_request_base && independent_signing_base && signed_request
}

#[test]
fn dashboard_separates_proxy_request_and_signature_paths() {
    assert!(preserves_proxy_routing(
        &read("static/app.js"),
        &read("static/index.html")
    ));
}

#[test]
fn proxy_routing_check_rejects_shared_paths_and_required_override() {
    let js = read("static/app.js");
    let html = read("static/index.html");
    assert!(!preserves_proxy_routing(
        &js.replace("window.location.pathname", "'/'"),
        &html
    ));
    assert!(!preserves_proxy_routing(
        &js.replace("${signingBase()}", "${requestBase()}"),
        &html
    ));
    assert!(!preserves_proxy_routing(
        &js.replace(
            "method, signTarget, timestamp",
            "method, endpointPath, timestamp"
        ),
        &html
    ));
    for id in ["api-base-input", "login-api-base"] {
        assert!(!preserves_proxy_routing(
            &js,
            &format!("<input id='{id}' required>")
        ));
    }
}

fn js_expression_end(tokens: &[Token<'_>]) -> usize {
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        let tail = &tokens[index..];
        index += match token.text {
            "{" => matching_end(tail, "{", "}").unwrap_or(0) + 1,
            "[" => matching_end(tail, "[", "]").unwrap_or(0) + 1,
            "(" => matching_end(tail, "(", ")").unwrap_or(0) + 1,
            "," | ";" | ")" | "}" => break,
            _ => 1,
        };
    }
    index
}

fn js_initializer<'a, 'b>(tokens: &'b [Token<'a>], name: &str) -> Option<(usize, &'b [Token<'a>])> {
    let index = tokens.windows(3).rposition(|window| {
        matches!(window[0].text, "const" | "let" | "var") && starts(&window[1..], &[name, "="])
    })?;
    let value = &tokens[index + 3..];
    Some((index, &value[..js_expression_end(value)]))
}

fn master_property(tokens: &[Token<'_>]) -> bool {
    tokens.windows(3).any(|window| {
        let [delimiter, key, after] = window else {
            unreachable!()
        };
        matches!(delimiter.text, "{" | ",")
            && key.literal.unwrap_or(key.text) == "is_master"
            && (after.text == ":" || (key.literal.is_none() && matches!(after.text, "," | "}")))
    }) || tokens.windows(5).any(|window| {
        matches!(window[0].text, "{" | ",")
            && window[1].text == "["
            && window[2].literal == Some("is_master")
            && starts(&window[3..], &["]", ":"])
    })
}

fn writes_master_property(tokens: &[Token<'_>], name: &str) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        if token.text != name {
            return false;
        }
        let assignment = match &tokens[index + 1..] {
            [dot, key, assignment @ ..] if dot.text == "." && key.text == "is_master" => assignment,
            [open, key, close, assignment @ ..]
                if open.text == "[" && key.literal == Some("is_master") && close.text == "]" =>
            {
                assignment
            }
            _ => return false,
        };
        starts(assignment, &["="]) && !starts(assignment, &["=", "="])
    })
}

fn master_payload(expression: &[Token<'_>], preceding: &[Token<'_>]) -> bool {
    if master_property(expression) {
        return true;
    }
    for (index, token) in expression.iter().enumerate() {
        if let Some(literal) = token.literal {
            if literal.trim_start().starts_with(['{', '['])
                && master_property(&lex(&literal.replace("\\\"", "\""), Language::JavaScript))
            {
                return true;
            }
            continue;
        }
        if !token
            .text
            .starts_with(|ch: char| ch.is_alphabetic() || matches!(ch, '_' | '$'))
            || (index != 0
                && expression[index - 1].text == "."
                && (index < 3 || !starts(&expression[index - 3..], &[".", ".", "."])))
            || expression
                .get(index + 1)
                .is_some_and(|next| matches!(next.text, ":" | "." | "?" | "["))
        {
            continue;
        }
        let name = token.text;
        if let Some((binding, value)) = js_initializer(preceding, name) {
            if writes_master_property(&preceding[binding..], name)
                || master_payload(value, &preceding[..binding])
            {
                return true;
            }
        } else if writes_master_property(preceding, name) {
            return true;
        }
    }
    false
}

fn keys_endpoint(path: &str) -> bool {
    path.match_indices("/keys").any(|(index, _)| {
        let tail = &path[index + "/keys".len()..];
        tail.is_empty() || tail.starts_with(['/', '?', '#', '$'])
    })
}

fn sends_master_key_payload(js: &str) -> bool {
    let tokens = lex(js, Language::JavaScript);
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(token.text, "apiFetch" | "fetch") {
            continue;
        }
        let call = &tokens[index + 1..];
        let Some(end) = matching_end(call, "(", ")") else {
            continue;
        };
        let arguments = &call[1..end];
        let comma = js_expression_end(arguments);
        if !starts(&arguments[comma..], &[","]) {
            continue;
        }
        let target = &arguments[..comma];
        let literal_target = target
            .iter()
            .filter_map(|token| token.literal)
            .any(keys_endpoint);
        let bound_target = target
            .first()
            .and_then(|token| js_initializer(&tokens[..index], token.text))
            .is_some_and(|(_, value)| {
                value
                    .iter()
                    .filter_map(|token| token.literal)
                    .any(keys_endpoint)
            });
        if !literal_target && !bound_target {
            continue;
        }
        if master_payload(&arguments[comma + 1..], &tokens[..index]) {
            return true;
        }
    }
    false
}

#[test]
fn the_dashboard_never_sends_is_master_in_a_key_payload() {
    assert!(!sends_master_key_payload(&read("static/app.js")));
}

#[test]
fn key_payload_check_rejects_master_writes() {
    for js in [
        "apiFetch('/keys', {method: 'POST', body: {is_master: true}})",
        "apiFetch(`/keys/${id}`, {method: 'PATCH', body: {'is_master': true}})",
        "const body = {is_master}; apiFetch('/keys', {method: 'PUT', body})",
        "const p = {}; p.is_master = true; apiFetch('/keys', {body: p})",
        "const url = '/api/keys'; fetch(url, {body: JSON.stringify({['is_master']: true})})",
        r#"fetch('/api/keys', {body: '{"is_master":true}'})"#,
        r#"fetch('/api/keys', {body: "{\"is_master\":true}"})"#,
        "const flags = {is_master: true}; apiFetch('/keys', {body: {...flags}})",
    ] {
        assert!(sends_master_key_payload(js), "{js}");
    }
    assert!(!sends_master_key_payload(
        "const k = {is_master: true}; const body = {name: k.is_master ? 'first' : 'second'}; apiFetch('/keys', {body}); apiFetch('/links', {body: {is_master: true}}); if (me.is_master) {}"
    ));
}

const EXTERNAL_ASSET_MARKERS: &[&str] = &[
    "fonts.googleapis",
    "fonts.gstatic",
    "cdn.jsdelivr",
    "unpkg.com",
    "cdnjs.cloudflare",
    "data:image/svg+xml",
];

fn external_url(url: &str) -> bool {
    let url = url.trim_start().to_ascii_lowercase();
    ["http://", "https://", "//", "ws://", "wss://"]
        .iter()
        .any(|scheme| url.starts_with(scheme))
}

fn external_css(css: &str) -> bool {
    let tokens = lex(css, Language::Css);
    tokens
        .windows(2)
        .any(|window| window[0].text == "@" && window[1].text.eq_ignore_ascii_case("import"))
        || tokens.iter().enumerate().any(|(index, token)| {
            let tail = &tokens[index + 1..];
            if !token.text.eq_ignore_ascii_case("url") || !starts(tail, &["("]) {
                return false;
            }
            let url = &tail[1..];
            url.first()
                .and_then(|token| token.literal)
                .is_some_and(external_url)
                || starts(url, &["/", "/"])
                || (url.first().is_some_and(|token| {
                    token.text.eq_ignore_ascii_case("http")
                        || token.text.eq_ignore_ascii_case("https")
                }) && starts(&url[1..], &[":", "/", "/"]))
        })
}

fn external_html(html: &str) -> bool {
    const RESOURCE_TAGS: &[&str] = &["script", "link", "img", "iframe", "source", "object"];
    html_tags(html).iter().any(|tag| {
        (tag.name.eq_ignore_ascii_case("style") && tag.raw_text.is_some_and(external_css))
            || (tag.name.eq_ignore_ascii_case("script")
                && tag.raw_text.is_some_and(external_javascript))
            || tag.attribute("style").is_some_and(external_css)
            || (RESOURCE_TAGS
                .iter()
                .any(|name| tag.name.eq_ignore_ascii_case(name))
                && ["src", "href", "data", "srcset"].iter().any(|name| {
                    tag.attribute(name)
                        .is_some_and(|value| value.split(',').any(external_url))
                }))
    })
}

fn external_javascript(js: &str) -> bool {
    js_fragments(js)
        .iter()
        .any(|tokens| external_js_tokens(tokens))
}

fn external_js_tokens(tokens: &[Token<'_>]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        let Some(literal) = token.literal else {
            return false;
        };
        if external_html(literal) {
            return true;
        }
        if !external_url(literal) {
            return false;
        }
        let before = &tokens[..index];
        before
            .last()
            .is_some_and(|token| matches!(token.text, "from" | "import"))
            || before.iter().rev().nth(1).is_some_and(|token| {
                (starts(&before[index - 1..], &["("])
                    && matches!(token.text, "fetch" | "WebSocket" | "EventSource" | "import"))
                    || (matches!(before[index - 1].text, "=" | ":")
                        && matches!(token.literal.unwrap_or(token.text), "src" | "href"))
            })
            || (index >= 4
                && starts(&before[index - 4..], &["setAttribute", "("])
                && matches!(before[index - 2].literal, Some("src" | "href"))
                && before[index - 1].text == ",")
            || (index >= 4
                && before[index - 4].text == "["
                && matches!(before[index - 3].literal, Some("src" | "href"))
                && starts(&before[index - 2..], &["]", "="]))
    })
}

fn external_asset_violation(source: &str, extension: &str) -> Option<&'static str> {
    let lower = source.to_ascii_lowercase();
    EXTERNAL_ASSET_MARKERS
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
        .or_else(|| {
            let active = match extension {
                "html" => external_html(source),
                "css" => external_css(source),
                "js" => external_javascript(source),
                _ => false,
            };
            active.then_some("active external resource")
        })
}

#[test]
fn frontend_has_no_external_assets_or_svg_data_uris() {
    for file in files("static", &["html", "css", "js"], false) {
        let source = read(&file);
        let extension = file
            .extension()
            .and_then(|ext| ext.to_str())
            .expect("static file extension");
        assert_eq!(
            external_asset_violation(&source, extension),
            None,
            "{}: offline asset policy",
            file.display()
        );
    }
}

#[test]
fn offline_asset_check_rejects_external_resources_and_svg_data() {
    for marker in EXTERNAL_ASSET_MARKERS {
        assert_eq!(external_asset_violation(marker, "css"), Some(*marker));
    }
    for (extension, source) in [
        ("css", r#"@import "./local.css";"#),
        (
            "css",
            r#"body { background: URL ( "https://example.test/bg.png" ); }"#,
        ),
        ("css", "body { background: url(//example.test/bg.png); }"),
        (
            "css",
            "body { background: url(http://example.test/bg.png); }",
        ),
        ("html", "<SCRIPT SRC = '//example.test/app.js'></SCRIPT>"),
        ("html", "<link href=https://example.test/style.css>"),
        ("html", r#"<img src="https://example.test/image.png">"#),
        (
            "html",
            r#"<iframe src="https://example.test/page"></iframe>"#,
        ),
        (
            "html",
            "<source srcset='small.jpg 1x, //example.test/large.jpg 2x'>",
        ),
        (
            "html",
            r#"<object data="https://example.test/object"></object>"#,
        ),
        (
            "html",
            "<style>body { background: url(https://example.test/bg.png); }</style>",
        ),
        ("js", "fetch (\n 'https://example.test/api')"),
        ("js", "`${fetch('https://example.test/api')}`"),
        ("html", "<script>fetch('https://example.test/api')</script>"),
        (
            "js",
            "new WebSocket(`wss://example.test/socket/${session}`)",
        ),
        ("js", "new EventSource('https://example.test/events')"),
        ("js", "import 'https://example.test/module.js'"),
        (
            "js",
            "import { value } from 'https://example.test/module.js'",
        ),
        ("js", "import('https://example.test/module.js')"),
        ("js", "image.src = 'https://example.test/image.png'"),
        ("js", r#"link["href"] = "//example.test/page""#),
        (
            "js",
            "link.setAttribute('href', 'https://example.test/page')",
        ),
        (
            "js",
            r#"node.innerHTML = '<img src="https://example.test/image.png">'"#,
        ),
    ] {
        assert!(
            external_asset_violation(source, extension).is_some(),
            "{source}"
        );
    }
    for (extension, source) in [
        (
            "html",
            r#"<!-- <img src="https://example.test/old.png"> --><script src="app.js"></script>"#,
        ),
        ("css", "body { background: url(./favicon.svg); }"),
        (
            "js",
            "fetch(`${mountBase}/api`); const help = 'https://example.test/docs';",
        ),
        ("svg", r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#),
    ] {
        assert_eq!(
            external_asset_violation(source, extension),
            None,
            "{source}"
        );
    }
}

fn forbidden_dependency(source: &str) -> Option<&str> {
    source
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')))
        .find(|word| {
            matches!(
                *word,
                "chrono" | "sea-orm-migration" | "sea_orm_migration" | "local-offset"
            )
        })
}

#[test]
fn retired_dependencies_and_local_offset_are_absent() {
    let files = [PathBuf::from("Cargo.toml")]
        .into_iter()
        .chain(files("src", &["rs"], true))
        .chain(
            files("tests", &["rs"], true)
                .into_iter()
                .filter(|file| file != Path::new("tests/source_hygiene.rs")),
        );
    for file in files {
        assert_eq!(
            forbidden_dependency(&read(&file)),
            None,
            "{}",
            file.display()
        );
    }
    // `chrono` may appear uncompiled in Cargo.lock via cargo#10801 / sea-orm 2.0.4 weak edge;
    // CI and pre-push verify `cargo tree --prefix none --format '{p}' --target all -i {chrono,arrow}`
    // are strictly uncompiled via check_uncompiled().
    let lock = read(Path::new("Cargo.lock"));
    let lock_forbidden = lock
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')))
        .find(|word| {
            matches!(
                *word,
                "sea-orm-migration" | "sea_orm_migration" | "local-offset"
            )
        });
    assert_eq!(lock_forbidden, None, "Cargo.lock");
}

#[test]
fn uncompiled_crate_guards_are_present_in_every_gate() {
    let required_snippets = [
        "[ -f Cargo.lock ] || cargo generate-lockfile --quiet",
        "check_uncompiled()",
        "CARGO_TERM_COLOR=never",
        "warning: nothing to print.",
        "did not match any packages",
        "101",
        "check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono",
        "check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow",
    ];
    for path in [
        ".forgejo/workflows/ci-audit.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/docker-publish.yml",
        "scripts/pre_push.sh",
        "scripts/test_e2e.sh",
    ] {
        let content = read(Path::new(path));
        for snippet in required_snippets {
            assert!(
                content.contains(snippet),
                "{path} missing required guard snippet: {snippet}"
            );
        }
        let fn_start = content
            .find("check_uncompiled()")
            .expect("check_uncompiled present");
        let fn_body = &content[fn_start..fn_start.saturating_add(750).min(content.len())];
        assert!(
            !fn_body.contains("2>&1"),
            "{path} must keep stdout and stderr separated in check_uncompiled()"
        );
    }
}

const ALLOWED_UNCOMPILED_ADVISORIES: &[&str] = &[
    // cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
    "RUSTSEC-2026-0543",
];

fn audit_suppression(source: &str) -> bool {
    let tokens = lex(source, Language::Toml);
    tokens.windows(3).any(|window| {
        window[0].literal.unwrap_or(window[0].text) == "ignore"
            && matches!(window[1].text, "=" | ":")
            && (window[2].text == "["
                || window[2]
                    .literal
                    .unwrap_or(window[2].text)
                    .starts_with("RUSTSEC-"))
    }) || source
        .replace("\\\n", " ")
        .split(['\'', '"', ' ', '\t', '\n', '=', ')', '(', ';'])
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .windows(2)
        .any(|window| {
            window[0] == "--ignore"
                && window[1].starts_with("RUSTSEC-")
                && !ALLOWED_UNCOMPILED_ADVISORIES.contains(&window[1])
        })
}

#[test]
fn audit_configuration_has_no_advisory_suppressions() {
    for file in [PathBuf::from(".cargo/audit.toml")]
        .into_iter()
        .chain(files(".github/workflows", &["yml", "yaml"], true))
        .chain(files(".forgejo/workflows", &["yml", "yaml"], true))
        .chain(files("scripts", &["sh", "toml", "yml", "yaml"], true))
    {
        assert!(!audit_suppression(&read(&file)), "{}", file.display());
    }
    for invalid in [
        "cargo audit --ignore RUSTSEC-2026-0000",
        "cargo audit --ignore='RUSTSEC-2026-0000'",
        "cargo audit --ignore \\\n RUSTSEC-2026-0000",
        "ignore = [\n  'RUSTSEC-2026-0000'\n]",
        "ignore: RUSTSEC-2026-0000",
    ] {
        assert!(audit_suppression(invalid), "{invalid}");
    }
}

fn permitted_goal_address(address: std::net::IpAddr) -> bool {
    if address.is_loopback() {
        return true;
    }
    match address {
        std::net::IpAddr::V4(ip) => matches!(
            ip.octets(),
            [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
        ),
        std::net::IpAddr::V6(ip) => ip.segments().starts_with(&[0x2001, 0xdb8]),
    }
}

fn goal_network_leak(source: &str) -> Option<String> {
    for word in source.split(|ch: char| !(ch.is_ascii_hexdigit() || matches!(ch, '.' | ':' | '/')))
    {
        if let Ok(network) = word.parse::<ipnet::IpNet>() {
            let minimum_prefix = match network.addr() {
                std::net::IpAddr::V4(ip) if ip.is_loopback() => 8,
                std::net::IpAddr::V4(_) => 24,
                std::net::IpAddr::V6(ip) if ip.is_loopback() => 128,
                std::net::IpAddr::V6(_) => 32,
            };
            if !permitted_goal_address(network.addr()) || network.prefix_len() < minimum_prefix {
                return Some(word.to_owned());
            }
        }
    }
    let lower = source.to_ascii_lowercase();
    for candidate in
        lower.split(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | ':')))
    {
        let candidate = candidate.trim_end_matches('.');
        if let Ok(address) = candidate.parse::<std::net::IpAddr>() {
            if !permitted_goal_address(address) {
                return Some(candidate.to_owned());
            }
        } else {
            // Strip ports before checking IPv4, domain names and explicitly used service hosts.
            let host = candidate
                .trim_start_matches('.')
                .split(':')
                .next()
                .unwrap_or_default();
            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                if !permitted_goal_address(ip.into()) {
                    return Some(host.to_owned());
                }
            } else if host.contains('.')
                && ![
                    "example.com",
                    "example.net",
                    "example.org",
                    "example",
                    "test",
                    "localhost",
                ]
                .iter()
                .any(|allowed| {
                    host == *allowed
                        || host
                            .strip_suffix(allowed)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                })
            {
                return Some(host.to_owned());
            }
        }
    }
    for url in lower.split("://").skip(1) {
        let authority = url
            .split(['/', '?', '#', '`', ' ', '\n'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return Some(authority.to_owned());
        }
        let host = authority.split(':').next().unwrap_or_default();
        if !host.contains('.')
            && !authority.starts_with('[')
            && !matches!(host, "localhost" | "simply-ip-vault")
        {
            return Some(host.to_owned());
        }
    }
    None
}

#[test]
fn goals_document_network_boundaries_with_placeholder_data() {
    let goals = read("docs/specs/GOALS.md");
    for term in ["`isolate`", "`ext`", "CANONICAL_V1", "/public/probe"] {
        assert!(
            goals.contains(term),
            "docs/specs/GOALS.md must document {term}"
        );
    }
    assert_eq!(
        goal_network_leak(
            &goals
                .replace("../../.agents/skills/use-white-list/SKILL.md", "")
                .replace(".agents/skills/use-white-list/SKILL.md", "")
        ),
        None
    );
    for doc in ["README.md", "AGENT.MD"] {
        let content = read(doc);
        let head: Vec<_> = content.lines().take(10).collect();
        assert!(
            head.iter().any(|line| line.contains("](docs/INDEX.md)")),
            "{doc} must link docs/INDEX.md near the top"
        );
        assert!(
            head.iter()
                .any(|line| line.contains("](docs/specs/GOALS.md)")),
            "{doc} must link docs/specs/GOALS.md near the top"
        );
    }
    assert!(
        read("README.md")
            .lines()
            .any(|line| line.trim() == "## Last Update"),
        "README.md must declare '## Last Update'"
    );
    for leak in [
        "https://real.invalid",
        "192.168.1.1:443",
        "192.0.2.0/16",
        "https://[2001:db9::1]:80",
        "http://private-host:3000",
    ] {
        assert!(goal_network_leak(leak).is_some(), "{leak}");
    }
}

fn is_forbidden_working_markdown(path: &Path) -> bool {
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
    {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let upper_stem = stem.to_ascii_uppercase();
    matches!(
        upper_stem.as_str(),
        "AGENT_NOTES" | "RESEARCH_BRIEF" | "NOTES" | "REPORT" | "SCRATCH"
    ) || upper_stem.starts_with("BENCHMARK_")
        || upper_stem.starts_with("AUDIT_")
        || upper_stem.ends_with("_REPORT")
        || upper_stem.ends_with("_NOTES")
        || upper_stem.ends_with("_PLAN")
}

fn docs_index_missing_entries(index_text: &str, doc_paths: &[PathBuf]) -> Vec<String> {
    doc_paths
        .iter()
        .filter_map(|path| {
            if !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown")
                })
                || path == Path::new("docs/INDEX.md")
            {
                return None;
            }
            let rel = path.strip_prefix("docs").unwrap_or(path);
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            (!index_text.contains(&rel_str)).then_some(rel_str)
        })
        .collect()
}

#[test]
fn root_has_only_canonical_markdown_and_no_working_reports() {
    let mut root_mds: Vec<String> = files(".", &["md", "markdown"], false)
        .into_iter()
        .map(|p| {
            p.strip_prefix(".")
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    root_mds.sort();
    assert_eq!(
        root_mds,
        vec!["AGENT.MD", "README.md"],
        "repository root may only contain AGENT.MD and README.md; move durable docs under docs/"
    );

    for path in files(".", &["md", "markdown"], true) {
        assert!(
            !is_forbidden_working_markdown(&path),
            "working/scratch markdown must not live in git: {}",
            path.display()
        );
    }

    let docs_files = files("docs", &["md", "markdown"], true);
    let missing_from_index = docs_index_missing_entries(&read("docs/INDEX.md"), &docs_files);
    assert_eq!(
        missing_from_index,
        Vec::<String>::new(),
        "every durable document under docs/ must be indexed in docs/INDEX.md"
    );
}

#[test]
fn documentation_hygiene_rejects_working_reports_and_unindexed_docs() {
    for forbidden in [
        "AGENT_NOTES.MD",
        "NOTES.Md",
        "REPORT.markdown",
        "RESEARCH_BRIEF.md",
        "BENCHMARK_VERIFICATION.md",
        "docs/AUDIT_REPORT.md",
        "src/SECURITY_COMPARISON_REPORT.md",
        "tests/SESSION_NOTES.Md",
        ".github/ROLLOUT_PLAN.markdown",
    ] {
        assert!(
            is_forbidden_working_markdown(Path::new(forbidden)),
            "{forbidden} must be rejected as a working markdown artifact"
        );
    }
    for allowed in [
        "README.md",
        "AGENT.MD",
        "docs/INDEX.md",
        "docs/specs/GOALS.md",
        "docs/contracts/UI_CONTRACT.md",
    ] {
        assert!(
            !is_forbidden_working_markdown(Path::new(allowed)),
            "{allowed} must be permitted as canonical documentation"
        );
    }
    let missing = docs_index_missing_entries(
        "- [specs/GOALS.md](specs/GOALS.md)\n",
        &[
            PathBuf::from("docs/INDEX.md"),
            PathBuf::from("docs/specs/GOALS.md"),
            PathBuf::from("docs/contracts/ORPHAN.md"),
        ],
    );
    assert_eq!(missing, vec!["contracts/ORPHAN.md"]);
}

#[test]
fn in_repo_skill_is_valid_linked_and_uses_placeholder_data() {
    let skill_rel = ".agents/skills/use-white-list/SKILL.md";
    assert!(
        Path::new(ROOT).join(skill_rel).is_file(),
        "missing {skill_rel}"
    );
    let skill = read(skill_rel);
    let mut lines = skill.lines();
    assert_eq!(
        lines.next(),
        Some("---"),
        "{skill_rel} missing YAML frontmatter start"
    );
    let frontmatter: Vec<&str> = lines.take_while(|line| *line != "---").collect();
    assert!(
        frontmatter
            .iter()
            .any(|line| line.trim() == "name: use-white-list"),
        "{skill_rel} must declare `name: use-white-list` in YAML frontmatter"
    );
    assert!(
        frontmatter.iter().any(|line| {
            line.trim_start()
                .strip_prefix("description:")
                .is_some_and(|rest| !rest.trim().is_empty())
        }),
        "{skill_rel} must declare a non-empty `description:` in YAML frontmatter"
    );
    assert_eq!(
        goal_network_leak(&skill),
        None,
        "{skill_rel} has non-placeholder network data"
    );
    for doc in [
        "AGENT.MD",
        "README.md",
        "docs/specs/GOALS.md",
        "docs/INDEX.md",
    ] {
        assert!(
            read(doc).contains(skill_rel),
            "{doc} must link to {skill_rel}"
        );
    }
}

fn is_sha_pinned_action(raw: &str) -> bool {
    let trimmed = raw.trim();
    // Strip trailing inline YAML comment outside quotes, then optional surrounding quotes.
    let unquoted = if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.split_once('\'').map_or(trimmed, |(inner, _)| inner)
    } else if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split_once('"').map_or(trimmed, |(inner, _)| inner)
    } else {
        trimmed
            .split_once(" #")
            .map_or(trimmed, |(before, _)| before.trim())
    };
    let Some((action, reference)) = unquoted.split_once('@') else {
        return false;
    };
    let action_valid = !action.is_empty()
        && !action.starts_with('/')
        && !action.ends_with('/')
        && action.contains('/')
        && action.split('/').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
    action_valid
        && reference.len() == 40
        && reference
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn unpinned_workflow_uses(source: &str) -> Vec<String> {
    source
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                return None;
            }
            let without_dash = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
            let value = without_dash.strip_prefix("uses:")?.trim();
            (!is_sha_pinned_action(value)).then(|| format!("line {}: {trimmed}", idx + 1))
        })
        .collect()
}

#[test]
fn rbac_model_exists_and_all_workflow_uses_are_sha_pinned() {
    assert!(
        Path::new(ROOT)
            .join("docs/contracts/RBAC_MODEL.md")
            .is_file(),
        "missing docs/contracts/RBAC_MODEL.md"
    );
    assert!(
        read("docs/INDEX.md").contains("contracts/RBAC_MODEL.md"),
        "docs/INDEX.md must reference contracts/RBAC_MODEL.md"
    );

    let workflows: Vec<PathBuf> = files(".github", &["yml", "yaml"], true)
        .into_iter()
        .chain(files(".forgejo", &["yml", "yaml"], true))
        .collect();
    assert!(!workflows.is_empty(), "expected workflow files");
    for wf in workflows {
        let violations = unpinned_workflow_uses(&read(&wf));
        assert_eq!(
            violations,
            Vec::<String>::new(),
            "unpinned `uses:` in {}: {violations:?}",
            wf.display()
        );
    }

    assert_eq!(
        unpinned_workflow_uses(
            "# uses: actions/checkout@main\n- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n  uses: 'owner/repo/sub@0123456789abcdef0123456789abcdef01234567' # ok\n"
        ),
        Vec::<String>::new()
    );
    for invalid in [
        "uses: actions/checkout@main",
        "- uses: actions/checkout@v4",
        "uses: actions/checkout@11d5960a326750d5838078e36cf38b85af67726",
        "uses: actions/checkout@11D5960A326750D5838078E36CF38B85AF677262",
        "uses: ./local-action",
        "uses: docker://alpine:3.20",
    ] {
        assert_eq!(
            unpinned_workflow_uses(invalid).len(),
            1,
            "expected rejection for `{invalid}`"
        );
    }
}
