// SPDX-License-Identifier: Apache-2.0
//! Real temporary MariaDB server qualification; launched only by verify_mariadb_live.py.
use bw_cow::quiesce::{acquire_quiesce, release_quiesce};
use bw_engine::{
    catalog::{EngineKind, MirrorConfig},
    drivers::{InstanceConfig, InstancePaths},
    EngineManager,
};
use std::{fs, path::PathBuf, time::Duration};
use tokio::process::Command;

fn client() -> Command {
    let mut c = Command::new(std::env::var("BW_MARIADB_FIXTURE_CLIENT").unwrap());
    c.args([
        "--no-defaults",
        "--protocol=TCP",
        "--host=127.0.0.1",
        "--user=root",
        "--batch",
        "--skip-column-names",
    ])
    .arg(format!(
        "--port={}",
        std::env::var("BW_MARIADB_FIXTURE_PORT").unwrap()
    ));
    c.kill_on_drop(true);
    c
}
fn fixture_env() -> Option<(PathBuf, u16, PathBuf, PathBuf)> {
    let home = PathBuf::from(std::env::var_os("BW_MARIADB_FIXTURE_HOME")?);
    let port = std::env::var("BW_MARIADB_FIXTURE_PORT")
        .ok()?
        .parse()
        .ok()?;
    let data = PathBuf::from(std::env::var_os("BW_MARIADB_FIXTURE_DATA")?);
    let client = PathBuf::from(std::env::var_os("BW_MARIADB_FIXTURE_CLIENT")?);
    Some((home, port, data, client))
}
async fn query(sql: &str) -> String {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        client().arg("--execute").arg(sql).output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(output.status.success(), "real fixture SQL failed");
    String::from_utf8(output.stdout).unwrap()
}
async fn blocked_writer(value: u32) -> tokio::process::Child {
    let mut child = client()
        .arg("--execute")
        .arg(format!(
            "INSERT INTO backwrite_qualification_test.data VALUES({value});"
        ))
        .spawn()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "writer committed while backup fence was held"
    );
    child
}
#[tokio::test]
async fn real_mariadb_initializer_and_held_fence_release_and_drop() {
    let Some((home, port, _data, _client)) = fixture_env() else {
        return;
    };
    let paths = InstancePaths::for_instance(&home, "live");
    paths.ensure_dirs().unwrap();
    fs::create_dir_all(&paths.main_data_dir).unwrap();
    let mut cfg = InstanceConfig::new(
        "live".into(),
        EngineKind::Mariadb,
        "host-fixture".into(),
        "host-fixture".into(),
        Some(port),
    );
    let script = home.join("initialize.sql");
    fs::write(&script, "CREATE DATABASE backwrite_qualification_test; USE backwrite_qualification_test; CREATE TABLE data(id INT PRIMARY KEY) ENGINE=InnoDB; INSERT INTO data VALUES(1);").unwrap();
    cfg.init_scripts.push(script);
    let manager = EngineManager::with_config(&home, MirrorConfig::default(), false);
    let bin = home.join("engines/mariadb/host-fixture/bin");
    assert_eq!(
        manager
            .apply_extensions_and_init_scripts(&paths, &bin, &cfg)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        query("SELECT COUNT(*) FROM backwrite_qualification_test.data")
            .await
            .trim(),
        "1"
    );
    let session = acquire_quiesce(EngineKind::Mariadb, &paths.main_data_dir, port, 5000)
        .await
        .unwrap();
    let mut writer = blocked_writer(2).await;
    let receipt = release_quiesce(session, &home.join("clone"), 5000)
        .await
        .unwrap();
    assert!(receipt.executed_live);
    assert!(tokio::time::timeout(Duration::from_secs(5), writer.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
    let session = acquire_quiesce(EngineKind::Mariadb, &paths.main_data_dir, port, 5000)
        .await
        .unwrap();
    let mut writer = blocked_writer(3).await;
    drop(session);
    assert!(tokio::time::timeout(Duration::from_secs(5), writer.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
    assert_eq!(
        query("SELECT COUNT(*) FROM backwrite_qualification_test.data")
            .await
            .trim(),
        "3"
    );
}

#[tokio::test]
async fn real_mariadb_physical_pii_encrypts_each_row_and_rolls_back_failures() {
    use bw_cow::mysql_pii::scrub_mysql_database;
    use bw_gateway::{CryptoEngine, LocalKeyProvider, PiiTransformer};
    use std::sync::Arc;
    let Some((home, port, data, binary)) = fixture_env() else {
        return;
    };
    query("CREATE DATABASE backwrite_pii_test; CREATE TABLE backwrite_pii_test.people(tenant INT NOT NULL,id INT NOT NULL,email TEXT NULL,phone TEXT NULL,PRIMARY KEY(tenant,id)) ENGINE=InnoDB; INSERT INTO backwrite_pii_test.people VALUES(1,1,'alice@example.invalid','111'),(2,1,'alice@example.invalid','222'),(2,2,NULL,NULL); CREATE TABLE backwrite_pii_test.narrow(id INT PRIMARY KEY,secret VARCHAR(5)) ENGINE=InnoDB; INSERT INTO backwrite_pii_test.narrow VALUES(1,'abc'); CREATE TABLE backwrite_pii_test.nontransactional(id INT PRIMARY KEY,secret TEXT) ENGINE=MyISAM; INSERT INTO backwrite_pii_test.nontransactional VALUES(1,'retain')").await;
    let cols = vec!["people.email".to_string()];
    let unrelated = tempfile::tempdir().unwrap();
    assert!(scrub_mysql_database(
        &home,
        &binary,
        unrelated.path(),
        port,
        "backwrite_pii_test",
        &cols
    )
    .await
    .is_err());
    assert_eq!(
        query("SELECT email FROM backwrite_pii_test.people WHERE tenant=1 AND id=1")
            .await
            .trim(),
        "alice@example.invalid"
    );
    assert_eq!(
        scrub_mysql_database(&home, &binary, &data, port, "backwrite_pii_test", &cols)
            .await
            .unwrap(),
        2
    );
    let encrypted = query(
        "SELECT email FROM backwrite_pii_test.people WHERE email IS NOT NULL ORDER BY tenant,id",
    )
    .await;
    let values = encrypted.lines().collect::<Vec<_>>();
    assert_eq!(values.len(), 2);
    assert_ne!(values[0], values[1]);
    let crypto = CryptoEngine::new(Arc::new(LocalKeyProvider::load_or_create(&home).unwrap()));
    for value in values {
        assert_eq!(
            crypto
                .decrypt_field(value, "people.email")
                .unwrap()
                .as_str(),
            "alice@example.invalid"
        );
    }
    assert_eq!(
        query("SELECT COUNT(*) FROM backwrite_pii_test.people WHERE email IS NULL")
            .await
            .trim(),
        "1"
    );
    assert_eq!(
        scrub_mysql_database(&home, &binary, &data, port, "backwrite_pii_test", &cols)
            .await
            .unwrap(),
        0
    );
    let special = "quote' newline\n日本";
    query(&format!("CREATE TABLE backwrite_pii_test.unicode_values(id INT PRIMARY KEY,email TEXT) ENGINE=InnoDB;INSERT INTO backwrite_pii_test.unicode_values VALUES(1,CONVERT(UNHEX('{}') USING utf8mb4))",hex::encode(special.as_bytes()))).await;
    assert_eq!(
        scrub_mysql_database(
            &home,
            &binary,
            &data,
            port,
            "backwrite_pii_test",
            &["unicode_values.email".into()]
        )
        .await
        .unwrap(),
        1
    );
    let envelope = query("SELECT email FROM backwrite_pii_test.unicode_values").await;
    assert_eq!(
        crypto
            .decrypt_field(envelope.trim(), "unicode_values.email")
            .unwrap()
            .as_str(),
        special
    );
    query("UPDATE backwrite_pii_test.people SET email='enc_v1:corrupt' WHERE tenant=2 AND id=1")
        .await;
    assert!(scrub_mysql_database(
        &home,
        &binary,
        &data,
        port,
        "backwrite_pii_test",
        &["people.phone".into(), "people.email".into()]
    )
    .await
    .is_err());
    assert_eq!(
        query("SELECT GROUP_CONCAT(phone ORDER BY tenant,id) FROM backwrite_pii_test.people")
            .await
            .trim(),
        "111,222"
    );
    assert!(scrub_mysql_database(
        &home,
        &binary,
        &data,
        port,
        "backwrite_pii_test",
        &["people.phone".into(), "narrow.secret".into()]
    )
    .await
    .is_err());
    assert_eq!(
        query("SELECT secret FROM backwrite_pii_test.narrow")
            .await
            .trim(),
        "abc"
    );
    assert_eq!(
        query("SELECT GROUP_CONCAT(phone ORDER BY tenant,id) FROM backwrite_pii_test.people")
            .await
            .trim(),
        "111,222"
    );
    assert!(scrub_mysql_database(
        &home,
        &binary,
        &data,
        port,
        "backwrite_pii_test",
        &["people.phone".into(), "nontransactional.secret".into()]
    )
    .await
    .is_err());
    assert_eq!(
        query("SELECT secret FROM backwrite_pii_test.nontransactional")
            .await
            .trim(),
        "retain"
    );
    assert_eq!(
        query("SELECT GROUP_CONCAT(phone ORDER BY tenant,id) FROM backwrite_pii_test.people")
            .await
            .trim(),
        "111,222"
    );
}

#[tokio::test]
async fn real_mariadb_cancelled_physical_scrub_never_commits() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let Some((home, port, data, binary)) = fixture_env() else {
        return;
    };
    query("CREATE DATABASE backwrite_pii_cancel_test; CREATE TABLE backwrite_pii_cancel_test.people(id INT PRIMARY KEY,email TEXT) ENGINE=InnoDB; INSERT INTO backwrite_pii_cancel_test.people VALUES(1,'retain@example.invalid')").await;
    let mut holder = client()
        .arg("--unbuffered")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    holder.stdin.take().unwrap().write_all(b"START TRANSACTION;SELECT id FROM backwrite_pii_cancel_test.people FOR UPDATE;SELECT CONNECTION_ID();DO SLEEP(30);\n").await.unwrap();
    let mut output = BufReader::new(holder.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim(), "1");
    line.clear();
    output.read_line(&mut line).await.unwrap();
    let connection: u64 = line.trim().parse().unwrap();
    let mut task = tokio::spawn(async move {
        bw_cow::mysql_pii::scrub_mysql_database(
            &home,
            &binary,
            &data,
            port,
            "backwrite_pii_cancel_test",
            &["people.email".into()],
        )
        .await
    });
    assert!(tokio::time::timeout(Duration::from_millis(150), &mut task)
        .await
        .is_err());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    query(&format!("KILL CONNECTION {connection}")).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), holder.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        query("SELECT email FROM backwrite_pii_cancel_test.people")
            .await
            .trim(),
        "retain@example.invalid"
    );
}
