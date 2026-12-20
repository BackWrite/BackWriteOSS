// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const LIBCRYPT_STUB_C: &str = r#"
char *crypt(const char *key, const char *salt) {
    (void)key;
    (void)salt;
    return 0;
}
"#;

const LIBCRYPT_STUB_MAP: &str = r#"
XCRYPT_2.0 { global: crypt; local: *; };
"#;

const LIBCRYPT_COMPAT_C: &str = r#"
extern void *dlsym(void *handle, const char *symbol);
typedef char *(*crypt_fn)(const char *key, const char *salt);
static char *compat_call(const char *key, const char *salt) {
    crypt_fn implementation = (crypt_fn)dlsym((void *)-1L, "crypt");
    if (!implementation) {
        return 0;
    }
    return implementation(key, salt);
}
char *compat_glibc(const char *key, const char *salt) {
    return compat_call(key, salt);
}
char *compat_xcrypt(const char *key, const char *salt) {
    return compat_call(key, salt);
}
__asm__(".symver compat_glibc, crypt@GLIBC_2.2.5");
__asm__(".symver compat_xcrypt, crypt@@XCRYPT_2.0");
"#;

const LIBCRYPT_COMPAT_MAP: &str = r#"
GLIBC_2.2.5 { global: crypt; local: *; };
XCRYPT_2.0 { global: crypt; } GLIBC_2.2.5;
"#;

fn compile(
    compiler: &str,
    arguments: &[String],
    label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new(compiler)
        .args(arguments)
        .status()
        .map_err(|error| format!("failed to invoke {compiler} for {label}: {error}"))?;
    if !status.success() {
        return Err(format!("{compiler} failed to build {label}").into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=CC");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "linux" || target_arch != "x86_64" {
        return Ok(());
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".to_string());

    // Build a link-only stub with the target SONAME. The embedded shim keeps
    // DT_NEEDED=libcrypt.so.2, which resolves to the runtime PC's own libxcrypt
    // library. No library from the build machine is copied into the shim.
    let stub_c = out_dir.join("libcrypt_stub.c");
    let stub_map = out_dir.join("libcrypt_stub.map");
    let stub_so = out_dir.join("libcrypt_stub.so");
    fs::write(&stub_c, LIBCRYPT_STUB_C)?;
    fs::write(&stub_map, LIBCRYPT_STUB_MAP)?;
    compile(
        &compiler,
        &[
            "-nostdlib".to_string(),
            "-shared".to_string(),
            "-fPIC".to_string(),
            "-O2".to_string(),
            "-fno-stack-protector".to_string(),
            "-fno-builtin".to_string(),
            format!("-Wl,--version-script={}", stub_map.display()),
            "-Wl,-soname,libcrypt.so.2".to_string(),
            "-o".to_string(),
            stub_so.display().to_string(),
            stub_c.display().to_string(),
        ],
        "the MariaDB libcrypt link stub",
    )?;

    let shim_c = out_dir.join("libcrypt_compat.c");
    let shim_map = out_dir.join("libcrypt_compat.map");
    let shim_so = out_dir.join("libcrypt.so.1");
    fs::write(&shim_c, LIBCRYPT_COMPAT_C)?;
    fs::write(&shim_map, LIBCRYPT_COMPAT_MAP)?;
    compile(
        &compiler,
        &[
            "-nostdlib".to_string(),
            "-shared".to_string(),
            "-fPIC".to_string(),
            "-O2".to_string(),
            "-fno-stack-protector".to_string(),
            "-fno-builtin".to_string(),
            format!("-Wl,--version-script={}", shim_map.display()),
            "-Wl,-soname,libcrypt.so.1".to_string(),
            "-Wl,--no-as-needed".to_string(),
            "-o".to_string(),
            shim_so.display().to_string(),
            shim_c.display().to_string(),
            stub_so.display().to_string(),
        ],
        "the MariaDB libcrypt compatibility library",
    )?;

    let output = out_dir.join("libcrypt_compat.so");
    fs::copy(&shim_so, &output)?;
    Ok(())
}
