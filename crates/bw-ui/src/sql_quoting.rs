// SPDX-License-Identifier: Apache-2.0

/// Quotes each dot-separated identifier part for the selected SQL engine.
pub fn quote_ident_for_engine(engine: &str, name: &str) -> String {
    let backtick = engine.eq_ignore_ascii_case("mysql") || engine.eq_ignore_ascii_case("mariadb");
    name.split('.')
        .map(|part| {
            if backtick {
                format!("`{}`", part.replace('`', "``"))
            } else {
                format!("\"{}\"", part.replace('"', "\"\""))
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_ident_uses_backticks_for_mysql_and_mariadb() {
        assert_eq!(
            quote_ident_for_engine("MySQL", "app.users"),
            "`app`.`users`"
        );
        assert_eq!(quote_ident_for_engine("MariaDB", "orders"), "`orders`");
        assert_eq!(quote_ident_for_engine("mysql", "my`table"), "`my``table`");
    }

    #[test]
    fn quote_ident_uses_double_quotes_for_other_engines() {
        assert_eq!(
            quote_ident_for_engine("PostgreSQL", "public.users"),
            "\"public\".\"users\""
        );
        assert_eq!(quote_ident_for_engine("SQLite", "users"), "\"users\"");
        assert_eq!(
            quote_ident_for_engine("DuckDB", "my\"table"),
            "\"my\"\"table\""
        );
    }
}
