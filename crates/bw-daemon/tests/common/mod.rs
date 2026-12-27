// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

pub fn seed_sqlite_runtime(home: &Path, band: &str, exact: &str) {
    let binary = std::env::var_os("BACKWRITE_TEST_ENGINE_CACHE")
        .map(|cache| PathBuf::from(cache).join("sqlite").join(band).join("bin")
            .join(format!("sqlite3{}", std::env::consts::EXE_SUFFIX)))
        .or_else(|| if band == "3.55" { std::env::var_os("BACKWRITE_TEST_SQLITE3").map(PathBuf::from) } else { None })
        .expect("set BACKWRITE_TEST_ENGINE_CACHE to the verified engine cache (or BACKWRITE_TEST_SQLITE3 for 3.55 only)");
    let result = std::process::Command::new(&binary)
        .args(["-batch", "-bail", "-safe", "-init"])
        .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
        .args([":memory:", "SELECT sqlite_version();"])
        .output()
        .expect("run the genuine SQLite fixture");
    assert!(
        result.status.success(),
        "genuine SQLite fixture must execute SQL"
    );
    assert_eq!(
        String::from_utf8_lossy(&result.stdout).trim(),
        exact,
        "SQLite fixture must match its requested exact runtime"
    );
    let destination = home.join("engines/sqlite").join(band).join("bin");
    std::fs::create_dir_all(&destination).expect("create runtime cache");
    std::fs::copy(
        binary,
        destination.join(format!("sqlite3{}", std::env::consts::EXE_SUFFIX)),
    )
    .expect("copy the verified native SQLite fixture");
}
