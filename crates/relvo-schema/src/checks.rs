//! SQLite exposes CHECK expressions only in the stored CREATE TABLE.
//! Read balanced predicates, skipping quoted tokens and comments. The
//! predicates are compared as data; no catalog text is executed.

pub(super) fn expressions(sql: &str, postgres: bool) -> Vec<Vec<String>> {
    let tokens = tokens(sql, postgres);
    let mut result = Vec::new();
    let mut pos = 0;
    while pos + 1 < tokens.len() {
        if !tokens[pos].eq_ignore_ascii_case("check") || tokens[pos + 1] != "(" {
            pos += 1;
            continue;
        }
        pos += 2;
        let start = pos;
        let mut depth = 1;
        while let Some(token) = tokens.get(pos) {
            match *token {
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break;
            }
            pos += 1;
        }
        if depth != 0 {
            result.push(vec!["incomplete predicate".to_owned()]);
            break;
        }
        let mut expr = &tokens[start..pos];
        if postgres && let ["(", body @ .., ")"] = expr {
            expr = body;
        }
        if postgres && let Some(choices) = pg_choices(expr) {
            result.push(choices);
        } else {
            result.push(expr.iter().map(|token| normalized(token)).collect());
        }
        pos += 1;
    }
    result
}

fn normalized(token: &str) -> String {
    if token.starts_with('\'') {
        return token.to_owned();
    }
    if let Some(name) = token
        .strip_prefix('"')
        .and_then(|name| name.strip_suffix('"'))
    {
        return name.to_owned();
    }
    token.to_ascii_lowercase()
}

/// `pg_get_constraintdef` expands a varchar IN list to an `ANY(text[])` test.
/// Accept exactly that expansion and preserve the case and order of literals.
fn pg_choices(tokens: &[&str]) -> Option<Vec<String>> {
    let [
        "(",
        column,
        ")",
        "::",
        "text",
        "=",
        "ANY",
        "(",
        "(",
        "ARRAY",
        "[",
        values @ ..,
        "]",
        ")",
        "::",
        "text",
        "[",
        "]",
        ")",
    ] = tokens
    else {
        return None;
    };
    let mut result = vec![normalized(column), "in".into(), "(".into()];
    for (i, item) in values.split(|v| *v == ",").enumerate() {
        let [value, "::", "character", "varying"] = item else {
            return None;
        };
        if !value.starts_with('\'') {
            return None;
        }
        if i != 0 {
            result.push(",".into());
        }
        result.push((*value).to_owned());
    }
    result.push(")".into());
    Some(result)
}

fn tokens(sql: &str, postgres: bool) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&first) = bytes.get(i) {
        let start = i;
        i += 1;
        match first {
            b if b.is_ascii_whitespace() => continue,
            b'-' if bytes.get(i) == Some(&b'-') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if bytes.get(i) == Some(&b'*') => {
                while i < bytes.len() && bytes.get(i..i + 2) != Some(b"*/") {
                    i += 1;
                }
                i += 2;
                continue;
            }
            b'[' if postgres => {}
            b'\'' | b'"' | b'`' | b'[' => {
                let end = if first == b'[' { b']' } else { first };
                while let Some(&next) = bytes.get(i) {
                    i += 1;
                    if next == end {
                        if end == b']' || bytes.get(i) != Some(&end) {
                            break;
                        }
                        i += 1;
                    }
                }
            }
            b':' if bytes.get(i) == Some(&b':') => i += 1,
            b'>' | b'<' if bytes.get(i) == Some(&b'=') => i += 1,
            b if word(b) => {
                while bytes.get(i).is_some_and(|b| word(*b)) {
                    i += 1;
                }
            }
            _ => {}
        }
        out.push(&sql[start..i]);
    }
    out
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::expressions;

    #[test]
    fn predicates_ignore_comments_and_preserve_literals() {
        let ddl = r#"CREATE TABLE t ("CHECK" TEXT DEFAULT 'CHECK(id=1)', /* CHECK(id=1) */
            id int4, CHECK ("id" = 1), CHECK (status IN ('ok','A b')))"#;
        let actual = expressions(ddl, false);
        assert_eq!(actual.len(), 2);
        assert_eq!(actual[0], expressions("CHECK ((id = 1))", true)[0]);
        let pg = "CHECK (((status)::text = ANY ((ARRAY['ok'::character varying, 'A b'::character varying])::text[])))";
        assert_eq!(actual[1], expressions(pg, true)[0]);
        assert_ne!(actual[1], expressions(&pg.replace("A b", "ab"), true)[0]);
        assert_ne!(actual[0], expressions("CHECK (id=1 OR id=2)", false)[0]);
    }
}
