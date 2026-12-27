// SPDX-License-Identifier: Apache-2.0
use std::{
    path::Path,
    process::{Command, Output},
};

fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bw"))
        .env("BACKWRITE_HOME", home)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn connect_is_available_on_both_binary_names_and_has_bounded_loopback_options() {
    for binary in [env!("CARGO_BIN_EXE_bw"), env!("CARGO_BIN_EXE_backwrite")] {
        let output = Command::new(binary)
            .args(["connect", "--help"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        for option in [
            "--registry",
            "--port",
            "--max-connections",
            "--handshake-timeout-sec",
            "--max-session-sec",
        ] {
            assert!(help.contains(option), "{option}");
        }
        assert!(!help.contains("--bind"));
    }
}

#[test]
fn connect_rejects_bad_input_without_exposing_registry_contents() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("registry.toml");
    std::fs::write(&path, "[aliases.prod]\nhost='gateway.test'\nport=443\nserver_name='gateway.test'\npassword='must-not-leak-registry-secret'\n").unwrap();
    let path = path.to_str().unwrap();
    let output = run(home.path(), &["connect", "prod", "--registry", path]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid connectivity registry"), "{stderr}");
    assert!(!stderr.contains("must-not-leak"));
    for options in [
        ["--max-connections", "0"],
        ["--max-connections", "1025"],
        ["--handshake-timeout-sec", "0"],
        ["--max-session-sec", "86401"],
    ] {
        let output = run(home.path(), &["connect", "prod", options[0], options[1]]);
        assert!(!output.status.success());
    }
    std::fs::write(
        path,
        "[aliases.prod]\nhost='gateway.test'\nport=443\nserver_name='gateway.test'\n",
    )
    .unwrap();
    let output = run(home.path(), &["connect", "missing", "--registry", path]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown gateway alias"));
}

#[cfg(unix)]
#[test]
fn connect_binds_loopback_and_stops_cleanly_on_ctrl_c() {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
        time::{Duration, Instant},
    };
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("registry.toml");
    // A missing remote endpoint is intentional: readiness must mean local bind, not remote health.
    std::fs::write(
        &path,
        "[aliases.test]\nhost='gateway.invalid'\nport=443\nserver_name='gateway.invalid'\n",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_bw"))
        .env("BACKWRITE_HOME", home.path())
        .args([
            "--json",
            "connect",
            "test",
            "--registry",
            path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, recv) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = send.send(result);
    });
    let line = match recv.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(line)) if !line.is_empty() => line,
        _ => {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "bridge did not publish local readiness: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    };
    reader.join().unwrap();
    let event: serde_json::Value = serde_json::from_str(&line).unwrap();
    let address: std::net::SocketAddr = event["local_addr"].as_str().unwrap().parse().unwrap();
    assert_eq!(address.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_eq!(event["transport"], "verified_tls");
    // Install the ctrl-c listener before signalling; readiness alone races its registration.
    // A connected local socket drives the run loop without needing a valid remote server.
    let _client = std::net::TcpStream::connect(address).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("bridge did not stop on ctrl-c");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(std::net::TcpStream::connect(address).is_err());
}
