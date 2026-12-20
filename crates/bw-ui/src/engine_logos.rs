// SPDX-License-Identifier: Apache-2.0
//! Engine brand artwork supplied with the OSS UI handoff.

pub fn engine_logo_svg(engine: &str) -> Option<&'static str> {
    match engine {
        "mysql" => Some(include_str!("../assets/engines/mysql.svg")),
        "sqlite" => Some(include_str!("../assets/engines/sqlite.svg")),
        "mariadb" => Some(include_str!("../assets/engines/mariadb.svg")),
        "duckdb" => Some(include_str!("../assets/engines/duckdb.svg")),
        "postgres" => Some(include_str!("../assets/engines/postgres.svg")),
        "clickhouse" => Some(include_str!("../assets/engines/clickhouse.svg")),
        "mongodb" => Some(include_str!("../assets/engines/mongodb.svg")),
        "valkey" => Some(include_str!("../assets/engines/valkey.svg")),
        _ => None,
    }
}

/// Each SVG is its own image document, so repeated gradient IDs cannot collide.
pub fn engine_logo_data_uri(engine: &str) -> Option<String> {
    use std::fmt::Write;
    let svg = engine_logo_svg(engine)?;
    let mut uri = String::with_capacity(svg.len() * 2);
    uri.push_str("data:image/svg+xml,");
    for byte in svg.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    Some(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_engine_has_distinct_embedded_artwork() {
        let engines = [
            "postgres",
            "mysql",
            "mariadb",
            "sqlite",
            "duckdb",
            "valkey",
            "mongodb",
            "clickhouse",
        ];
        let mut artwork = std::collections::HashSet::new();
        for engine in engines {
            let svg = engine_logo_svg(engine).expect(engine);
            assert!(
                svg.starts_with("<svg ") && svg.trim_end().ends_with("</svg>"),
                "{engine}"
            );
            assert!(svg.contains("viewBox="), "{engine}");
            assert!(
                !svg.contains("<script") && !svg.contains("<image"),
                "{engine}"
            );
            assert!(
                artwork.insert(svg),
                "{engine} must not reuse a generic database icon"
            );
        }
    }

    #[test]
    fn image_data_uri_round_trips_including_sqlite_gradient_reference() {
        for engine in [
            "postgres",
            "mysql",
            "mariadb",
            "sqlite",
            "duckdb",
            "valkey",
            "mongodb",
            "clickhouse",
        ] {
            let uri = engine_logo_data_uri(engine).unwrap();
            let encoded = uri.strip_prefix("data:image/svg+xml,").unwrap().as_bytes();
            let mut decoded = Vec::new();
            let mut offset = 0;
            while offset < encoded.len() {
                if encoded[offset] == b'%' {
                    let hex = std::str::from_utf8(&encoded[offset + 1..offset + 3]).unwrap();
                    decoded.push(u8::from_str_radix(hex, 16).unwrap());
                    offset += 3;
                } else {
                    decoded.push(encoded[offset]);
                    offset += 1;
                }
            }
            assert_eq!(
                String::from_utf8(decoded).unwrap(),
                engine_logo_svg(engine).unwrap()
            );
            assert!(!uri.contains('#') && !uri.contains('<') && !uri.contains('"'));
        }
    }

    #[test]
    fn unknown_engine_keeps_the_generic_fallback() {
        assert_eq!(engine_logo_svg("unknown"), None);
        assert_eq!(engine_logo_data_uri("unknown"), None);
    }
}
