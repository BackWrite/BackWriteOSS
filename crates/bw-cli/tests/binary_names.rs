// SPDX-License-Identifier: Apache-2.0
#[test]
fn canonical_and_legacy_executables_share_the_cli() {
    let canonical = std::process::Command::new(env!("CARGO_BIN_EXE_bw"))
        .arg("--help")
        .output()
        .expect("canonical executable");
    let legacy = std::process::Command::new(env!("CARGO_BIN_EXE_backwrite"))
        .arg("--help")
        .output()
        .expect("legacy executable");
    assert!(canonical.status.success());
    assert!(legacy.status.success());
    let canonical = String::from_utf8(canonical.stdout).expect("canonical help text");
    let legacy = String::from_utf8(legacy.stdout).expect("legacy help text");
    assert!(canonical.contains("Usage: bw "));
    assert!(legacy.contains("Usage: backwrite "));
    assert_eq!(canonical, legacy.replace("Usage: backwrite ", "Usage: bw "));
}
