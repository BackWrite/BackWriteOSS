// SPDX-License-Identifier: Apache-2.0

//! Schema-aware SQL language intelligence for the scratchpad editor.
//! It provides completion items (tables, columns, qualifiers, keywords and
//! functions) using the live branch schema from `/v1/gateway/schema`.

use crate::ui::text_at;
use serde_json::Value;

#[derive(Clone, PartialEq)]
pub struct SqlCompletion {
    pub label: String,
    pub detail: String,
    pub insert: String,
    pub kind: String,
}

const SQL_KEYWORDS: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "GROUP BY",
    "ORDER BY",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "INSERT INTO",
    "VALUES",
    "UPDATE",
    "SET",
    "DELETE FROM",
    "RETURNING",
    "JOIN",
    "LEFT JOIN",
    "RIGHT JOIN",
    "FULL JOIN",
    "INNER JOIN",
    "CROSS JOIN",
    "ON",
    "AS",
    "UNION",
    "UNION ALL",
    "INTERSECT",
    "EXCEPT",
    "WITH",
    "RECURSIVE",
    "DISTINCT",
    "CREATE TABLE",
    "CREATE INDEX",
    "CREATE VIEW",
    "DROP TABLE",
    "DROP INDEX",
    "ALTER TABLE",
    "ADD COLUMN",
    "DROP COLUMN",
    "RENAME TO",
    "PRIMARY KEY",
    "FOREIGN KEY",
    "REFERENCES",
    "UNIQUE",
    "CHECK",
    "NOT NULL",
    "DEFAULT",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "AND",
    "OR",
    "IN",
    "LIKE",
    "GLOB",
    "IS NULL",
    "IS NOT NULL",
    "BETWEEN",
    "EXISTS",
    "ASC",
    "DESC",
    "PRAGMA",
    "EXPLAIN",
    "EXPLAIN QUERY PLAN",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "TRANSACTION",
    "INDEX",
    "IF NOT EXISTS",
    "TRUE",
    "FALSE",
    "NULL",
];

const SQL_FUNCTIONS: &[(&str, &str)] = &[
    ("COUNT", "Aggregate: number of rows"),
    ("SUM", "Aggregate: sum of values"),
    ("AVG", "Aggregate: average value"),
    ("MIN", "Aggregate: minimum value"),
    ("MAX", "Aggregate: maximum value"),
    ("COALESCE", "Return first non-null value"),
    ("IFNULL", "Return fallback when value is null"),
    ("NULLIF", "Return null when two values match"),
    ("CAST", "Convert a value to another type"),
    ("ROUND", "Round a numeric value"),
    ("LENGTH", "Length of text or blob"),
    ("LOWER", "Convert text to lowercase"),
    ("UPPER", "Convert text to uppercase"),
    ("SUBSTR", "Extract part of a string"),
    ("TRIM", "Remove leading/trailing whitespace"),
    ("REPLACE", "Replace part of a string"),
    ("DATE", "Extract or format a date"),
    ("DATETIME", "Date and time value"),
    ("STRFTIME", "Format a date/time value"),
    ("JULIANDAY", "Convert date to Julian day number"),
    ("RANDOM", "Random integer value"),
    ("ROW_NUMBER", "Window: sequential row number"),
    ("RANK", "Window: rank with gaps"),
    ("DENSE_RANK", "Window: rank without gaps"),
    ("GROUP_CONCAT", "Aggregate: concatenate values"),
    ("JSON_EXTRACT", "Extract a value from JSON"),
];

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

fn clamp_cursor(sql: &str, cursor: usize) -> usize {
    let mut position = cursor.min(sql.len());
    while position > 0 && !sql.is_char_boundary(position) {
        position -= 1;
    }
    position
}

fn current_word(sql: &str, cursor: usize) -> (usize, String) {
    let cursor = clamp_cursor(sql, cursor);
    let before = &sql[..cursor];
    let start = before
        .char_indices()
        .rev()
        .take_while(|(_, ch)| is_ident_char(*ch))
        .map(|(index, _)| index)
        .last()
        .unwrap_or(cursor);
    (start, sql[start..cursor].to_string())
}

fn qualifier_before(sql: &str, _cursor: usize, word_start: usize) -> Option<String> {
    let prefix = sql[..word_start].trim_end();
    let without_dot = prefix.strip_suffix('.')?.trim_end();
    let quote = without_dot.chars().last();
    let identifier: String = if matches!(quote, Some('"') | Some('`')) {
        let quote_char = quote.unwrap_or('"');
        without_dot
            .strip_suffix(quote_char)?
            .chars()
            .rev()
            .take_while(|ch| is_ident_char(*ch))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    } else {
        without_dot
            .chars()
            .rev()
            .take_while(|ch| is_ident_char(*ch))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    };
    if identifier.is_empty() {
        None
    } else {
        Some(identifier)
    }
}

fn schema_tables(schema: &[Value]) -> Vec<(String, Vec<(String, String)>)> {
    schema
        .iter()
        .filter_map(|table| {
            let name = text_at(table, "table");
            if name.is_empty() || name == "—" {
                return None;
            }
            let columns = table
                .get("columns")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|column| (text_at(column, "name"), text_at(column, "data_type")))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Some((name, columns))
        })
        .collect()
}

fn resolve_qualifier(sql: &str, qualifier: &str) -> Option<String> {
    let qualifier_lower = qualifier.to_ascii_lowercase();
    let tokens: Vec<(&str, usize)> = sql
        .split(|ch: char| !is_ident_char(ch) && ch != '"' && ch != '`')
        .filter(|part| !part.trim_matches(|ch| ch == '"' || ch == '`').is_empty())
        .map(|part| (part.trim_matches(|ch| ch == '"' || ch == '`'), 0usize))
        .collect();
    let mut index = 0usize;
    while index + 1 < tokens.len() {
        let word = tokens[index].0.to_ascii_lowercase();
        if word == "from" || word == "join" {
            let table = tokens[index + 1]
                .0
                .trim_matches(|ch| ch == '"' || ch == '`');
            let mut alias_index = index + 2;
            if alias_index < tokens.len() && tokens[alias_index].0.eq_ignore_ascii_case("as") {
                alias_index += 1;
            }
            let alias = tokens
                .get(alias_index)
                .map(|(value, _)| value.trim_matches(|ch| ch == '"' || ch == '`'))
                .unwrap_or("");
            if alias.eq_ignore_ascii_case(qualifier) {
                return Some(table.to_string());
            }
            if table.eq_ignore_ascii_case(&qualifier_lower) {
                return Some(table.to_string());
            }
        }
        index += 1;
    }
    None
}

fn push_if_matches(
    out: &mut Vec<SqlCompletion>,
    prefix_lower: &str,
    label: &str,
    detail: &str,
    insert: &str,
    kind: &str,
) {
    if prefix_lower.is_empty() || label.to_ascii_lowercase().starts_with(prefix_lower) {
        out.push(SqlCompletion {
            label: label.to_string(),
            detail: detail.to_string(),
            insert: insert.to_string(),
            kind: kind.to_string(),
        });
    }
}

/// Returns schema-aware SQL completion items at `cursor`.
pub fn completions(
    sql: &str,
    cursor: usize,
    schema: &[Value],
    explicit: bool,
) -> Vec<SqlCompletion> {
    let cursor = clamp_cursor(sql, cursor);
    let (word_start, prefix) = current_word(sql, cursor);
    let prefix_lower = prefix.to_ascii_lowercase();
    if !explicit && prefix_lower.is_empty() && qualifier_before(sql, cursor, word_start).is_none() {
        return Vec::new();
    }
    let tables = schema_tables(schema);
    let qualifier = qualifier_before(sql, cursor, word_start);
    let mut items: Vec<SqlCompletion> = Vec::new();

    if let Some(qualifier) = qualifier {
        let table_name = resolve_qualifier(sql, &qualifier).unwrap_or(qualifier);
        if let Some((_, columns)) = tables
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&table_name))
        {
            for (column, data_type) in columns {
                push_if_matches(
                    &mut items,
                    &prefix_lower,
                    column,
                    &format!("{table_name} · {data_type}"),
                    column,
                    "column",
                );
            }
        }
        return items;
    }

    for (table, columns) in tables.iter() {
        push_if_matches(
            &mut items,
            &prefix_lower,
            table,
            &format!("table · {} column(s)", columns.len()),
            table,
            "table",
        );
    }

    for (table, columns) in tables.iter() {
        for (column, data_type) in columns {
            push_if_matches(
                &mut items,
                &prefix_lower,
                column,
                &format!("{table} · {data_type}"),
                column,
                "column",
            );
        }
    }

    for (name, detail) in SQL_FUNCTIONS {
        push_if_matches(
            &mut items,
            &prefix_lower,
            name,
            detail,
            &format!("{name}("),
            "function",
        );
    }

    if prefix_lower.len() < 2 {
        for keyword in SQL_KEYWORDS {
            push_if_matches(
                &mut items,
                &prefix_lower,
                keyword,
                "keyword",
                keyword,
                "keyword",
            );
        }
    } else {
        for keyword in SQL_KEYWORDS {
            push_if_matches(
                &mut items,
                &prefix_lower,
                keyword,
                "keyword",
                keyword,
                "keyword",
            );
        }
    }

    items.truncate(80);
    items
}

pub fn word_start(sql: &str, cursor: usize) -> usize {
    current_word(sql, cursor).0
}

const SQL_TYPES: &[&str] = &[
    "INTEGER",
    "INT",
    "BIGINT",
    "SMALLINT",
    "TINYINT",
    "REAL",
    "DOUBLE",
    "FLOAT",
    "NUMERIC",
    "DECIMAL",
    "TEXT",
    "VARCHAR",
    "CHAR",
    "CLOB",
    "BLOB",
    "BOOLEAN",
    "BOOL",
    "DATE",
    "DATETIME",
    "TIMESTAMP",
    "TIMESTAMPTZ",
    "TIME",
    "JSON",
    "JSONB",
    "UUID",
    "BYTEA",
    "SERIAL",
    "BIGSERIAL",
];

fn is_keyword_word(word: &str) -> bool {
    SQL_KEYWORDS.contains(&word)
        || SQL_KEYWORDS
            .iter()
            .any(|keyword| keyword.split_whitespace().any(|part| part == word))
}

fn is_type_word(word: &str) -> bool {
    SQL_TYPES.contains(&word)
}

fn is_function_word(word: &str) -> bool {
    SQL_FUNCTIONS.iter().any(|(name, _)| *name == word)
}

fn push_html_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

fn push_token_span(out: &mut String, class_name: &str, text: &str) {
    out.push_str("<span class=\"");
    out.push_str(class_name);
    out.push_str("\">");
    push_html_escaped(out, text);
    out.push_str("</span>");
}

/// Tokenizes SQL and returns escaped HTML with highlighting classes for the editor overlay.
pub fn highlight_sql_html(sql: &str) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len() * 3);
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '-' && index + 1 < chars.len() && chars[index + 1] == '-' {
            let start = index;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            let text: String = chars[start..index].iter().collect();
            push_token_span(&mut out, "sql-tok-comment", &text);
            continue;
        }
        if ch == '/' && index + 1 < chars.len() && chars[index + 1] == '*' {
            let start = index;
            index += 2;
            while index < chars.len() {
                if chars[index] == '*' && index + 1 < chars.len() && chars[index + 1] == '/' {
                    index += 2;
                    break;
                }
                index += 1;
            }
            let text: String = chars[start..index].iter().collect();
            push_token_span(&mut out, "sql-tok-comment", &text);
            continue;
        }
        if ch == '\'' || ch == '"' || ch == '`' {
            let quote = ch;
            let start = index;
            index += 1;
            while index < chars.len() {
                let current = chars[index];
                index += 1;
                if current == quote {
                    if index < chars.len() && chars[index] == quote {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            let text: String = chars[start..index].iter().collect();
            let class_name = if quote == '\'' {
                "sql-tok-string"
            } else {
                "sql-tok-quoted"
            };
            push_token_span(&mut out, class_name, &text);
            continue;
        }
        if ch.is_ascii_digit() {
            let start = index;
            while index < chars.len() && (chars[index].is_ascii_digit() || chars[index] == '.') {
                index += 1;
            }
            let text: String = chars[start..index].iter().collect();
            push_token_span(&mut out, "sql-tok-number", &text);
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric()
                    || chars[index] == '_'
                    || chars[index] == '$')
            {
                index += 1;
            }
            let text: String = chars[start..index].iter().collect();
            let upper = text.to_ascii_uppercase();
            let class_name = if is_keyword_word(&upper) {
                "sql-tok-keyword"
            } else if is_function_word(&upper) {
                "sql-tok-function"
            } else if is_type_word(&upper) {
                "sql-tok-type"
            } else {
                "sql-tok-ident"
            };
            push_token_span(&mut out, class_name, &text);
            continue;
        }
        if ch == ':'
            && index + 1 < chars.len()
            && (chars[index + 1].is_ascii_alphanumeric() || chars[index + 1] == '_')
        {
            let start = index;
            index += 1;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
            {
                index += 1;
            }
            let text: String = chars[start..index].iter().collect();
            push_token_span(&mut out, "sql-tok-param", &text);
            continue;
        }
        if "=<>!+-*/%|&^".contains(ch) {
            let text = ch.to_string();
            push_token_span(&mut out, "sql-tok-operator", &text);
            index += 1;
            continue;
        }
        push_html_escaped(&mut out, &ch.to_string());
        index += 1;
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexKind {
    Word,
    String,
    Quoted,
    Number,
    LineComment,
    BlockComment,
    Symbol,
}

fn lex_sql(sql: &str) -> Vec<(LexKind, String)> {
    let chars: Vec<char> = sql.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }
        if ch == '-' && index + 1 < chars.len() && chars[index + 1] == '-' {
            let start = index;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            tokens.push((LexKind::LineComment, chars[start..index].iter().collect()));
            continue;
        }
        if ch == '/' && index + 1 < chars.len() && chars[index + 1] == '*' {
            let start = index;
            index += 2;
            while index < chars.len() {
                if chars[index] == '*' && index + 1 < chars.len() && chars[index + 1] == '/' {
                    index += 2;
                    break;
                }
                index += 1;
            }
            tokens.push((LexKind::BlockComment, chars[start..index].iter().collect()));
            continue;
        }
        if ch == '\'' || ch == '"' || ch == '`' {
            let quote = ch;
            let start = index;
            index += 1;
            while index < chars.len() {
                let current = chars[index];
                index += 1;
                if current == quote {
                    if index < chars.len() && chars[index] == quote {
                        index += 1;
                    } else {
                        break;
                    }
                }
            }
            let kind = if quote == '\'' {
                LexKind::String
            } else {
                LexKind::Quoted
            };
            tokens.push((kind, chars[start..index].iter().collect()));
            continue;
        }
        if ch.is_ascii_digit() {
            let start = index;
            while index < chars.len() && (chars[index].is_ascii_digit() || chars[index] == '.') {
                index += 1;
            }
            tokens.push((LexKind::Number, chars[start..index].iter().collect()));
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric()
                    || chars[index] == '_'
                    || chars[index] == '$')
            {
                index += 1;
            }
            tokens.push((LexKind::Word, chars[start..index].iter().collect()));
            continue;
        }
        tokens.push((LexKind::Symbol, ch.to_string()));
        index += 1;
    }
    tokens
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn start_new_line(out: &mut String, indent: usize) {
    while out.ends_with(' ') || out.ends_with('\t') {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() || indent > 0 {
        push_indent(out, indent);
    }
}

fn merge_format_phrases(tokens: Vec<(LexKind, String)>) -> Vec<(LexKind, String)> {
    const PHRASES: &[&str] = &[
        "GROUP BY",
        "ORDER BY",
        "LEFT JOIN",
        "RIGHT JOIN",
        "FULL JOIN",
        "INNER JOIN",
        "CROSS JOIN",
        "UNION ALL",
        "INSERT INTO",
        "DELETE FROM",
        "CREATE TABLE",
        "ALTER TABLE",
        "DROP TABLE",
        "CREATE INDEX",
        "CREATE VIEW",
        "PRIMARY KEY",
        "NOT NULL",
        "IF NOT EXISTS",
    ];
    let mut merged: Vec<(LexKind, String)> = Vec::with_capacity(tokens.len());
    let mut index = 0usize;
    while index < tokens.len() {
        if index + 1 < tokens.len()
            && tokens[index].0 == LexKind::Word
            && tokens[index + 1].0 == LexKind::Word
        {
            let pair = format!("{} {}", tokens[index].1, tokens[index + 1].1).to_ascii_uppercase();
            if PHRASES.contains(&pair.as_str()) {
                merged.push((LexKind::Word, pair));
                index += 2;
                continue;
            }
        }
        merged.push(tokens[index].clone());
        index += 1;
    }
    merged
}

/// Formats SQL into structured clauses with uppercase keywords and stable indentation.
pub fn format_sql(sql: &str) -> String {
    let tokens = merge_format_phrases(lex_sql(sql));
    if tokens.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(sql.len() + 32);
    let mut clause = String::new();
    let mut paren_depth = 0usize;
    let mut need_space = false;
    let mut previous_word = false;
    for (index, (kind, text)) in tokens.iter().enumerate() {
        match kind {
            LexKind::LineComment | LexKind::BlockComment => {
                if !out.is_empty() && !out.ends_with('\n') {
                    if need_space {
                        out.push(' ');
                    }
                }
                out.push_str(text);
                if *kind == LexKind::LineComment {
                    out.push('\n');
                    need_space = false;
                } else {
                    need_space = true;
                }
                previous_word = false;
            }
            LexKind::Word => {
                let upper = text.to_ascii_uppercase();
                let keyword = is_keyword_word(&upper);
                let piece = if keyword || is_type_word(&upper) {
                    upper.clone()
                } else {
                    text.clone()
                };
                let mut handled = false;
                if keyword {
                    let first = index == 0;
                    match upper.as_str() {
                        "SELECT" => {
                            if !first {
                                start_new_line(&mut out, 0);
                            }
                            out.push_str(&piece);
                            out.push('\n');
                            push_indent(&mut out, 2);
                            clause = "SELECT".to_string();
                            need_space = false;
                            handled = true;
                        }
                        "FROM" | "WHERE" | "HAVING" | "LIMIT" | "OFFSET" | "UNION"
                        | "UNION ALL" | "INTERSECT" | "EXCEPT" => {
                            if !first {
                                start_new_line(&mut out, 0);
                            }
                            out.push_str(&piece);
                            clause = upper.clone();
                            need_space = true;
                            handled = true;
                        }
                        "GROUP BY" | "ORDER BY" | "LEFT JOIN" | "RIGHT JOIN" | "FULL JOIN"
                        | "INNER JOIN" | "CROSS JOIN" | "JOIN" => {
                            if !first {
                                start_new_line(&mut out, 0);
                            }
                            out.push_str(&piece);
                            clause = upper.clone();
                            need_space = true;
                            handled = true;
                        }
                        "ON" | "AND" | "OR" => {
                            if !first {
                                start_new_line(&mut out, 2);
                            }
                            out.push_str(&piece);
                            need_space = true;
                            handled = true;
                        }
                        "INSERT INTO" | "UPDATE" | "DELETE FROM" | "CREATE TABLE"
                        | "ALTER TABLE" | "DROP TABLE" | "CREATE INDEX" | "CREATE VIEW"
                        | "WITH" => {
                            if !first {
                                start_new_line(&mut out, 0);
                            }
                            out.push_str(&piece);
                            clause = upper.clone();
                            need_space = true;
                            handled = true;
                        }
                        "VALUES" | "SET" => {
                            if !first {
                                start_new_line(&mut out, 0);
                            }
                            out.push_str(&piece);
                            clause = upper.clone();
                            need_space = true;
                            handled = true;
                        }
                        _ => {}
                    }
                }
                if !handled {
                    if need_space
                        && !out.ends_with('\n')
                        && !out.ends_with(' ')
                        && !out.ends_with('(')
                        && !out.ends_with('.')
                    {
                        out.push(' ');
                    }
                    out.push_str(&piece);
                    need_space = true;
                }
                previous_word = true;
            }
            LexKind::String | LexKind::Quoted | LexKind::Number => {
                if need_space
                    && !out.ends_with('\n')
                    && !out.ends_with(' ')
                    && !out.ends_with('(')
                    && !out.ends_with('.')
                {
                    out.push(' ');
                }
                out.push_str(text);
                need_space = true;
                previous_word = false;
            }
            LexKind::Symbol => match text.as_str() {
                "," => {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    out.push(',');
                    if clause == "SELECT"
                        || clause == "GROUP BY"
                        || clause == "ORDER BY"
                        || (clause == "CREATE TABLE" && paren_depth > 0)
                    {
                        out.push('\n');
                        let indent = if clause == "CREATE TABLE" {
                            paren_depth * 2
                        } else {
                            2
                        };
                        push_indent(&mut out, indent);
                        need_space = false;
                    } else {
                        need_space = true;
                    }
                    previous_word = false;
                }
                ";" => {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    out.push(';');
                    out.push('\n');
                    clause.clear();
                    paren_depth = 0;
                    need_space = false;
                    previous_word = false;
                }
                "." => {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    out.push('.');
                    need_space = false;
                    previous_word = false;
                }
                "(" => {
                    if need_space && !out.ends_with('\n') && !out.ends_with(' ') && !previous_word {
                        out.push(' ');
                    }
                    out.push('(');
                    paren_depth += 1;
                    if clause == "CREATE TABLE" && paren_depth == 1 {
                        out.push('\n');
                        push_indent(&mut out, 2);
                        need_space = false;
                    } else {
                        need_space = false;
                    }
                    previous_word = false;
                }
                ")" => {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    if clause == "CREATE TABLE" && paren_depth == 1 && out.ends_with('\n') {
                        push_indent(&mut out, 0);
                    }
                    paren_depth = paren_depth.saturating_sub(1);
                    out.push(')');
                    need_space = true;
                    previous_word = false;
                }
                "*" => {
                    if clause == "SELECT"
                        && (out.ends_with('\n') || out.ends_with(' '))
                        && !previous_word
                    {
                        out.push('*');
                    } else if out.ends_with('(') {
                        out.push('*');
                    } else {
                        if need_space
                            && !out.ends_with('\n')
                            && !out.ends_with(' ')
                            && !out.ends_with('(')
                        {
                            out.push(' ');
                        }
                        out.push('*');
                        need_space = true;
                    }
                    previous_word = false;
                }
                _ => {
                    if need_space
                        && !out.ends_with('\n')
                        && !out.ends_with(' ')
                        && !out.ends_with('(')
                    {
                        out.push(' ');
                    }
                    out.push_str(text);
                    need_space = true;
                    previous_word = false;
                }
            },
        }
    }
    let mut lines: Vec<String> = out
        .lines()
        .map(|line| line.trim_end().to_string())
        .collect();
    while lines.last().map(|line| line.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    lines.join("\n")
}
