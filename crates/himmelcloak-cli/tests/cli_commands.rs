/*
 * Himmelcloak native Keycloak authentication
 * Copyright (C) 2026 Damon Bun, Joshua Conklin, Kevin Torrecampo,
 * Aidan Garske, Harrison Barrett, and Harman Samra
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
//! CLI command contracts that do not require a live Keycloak server.
#![cfg(unix)]

use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const SECRET: &str = "HC81-SYNTHETIC-SECRET-DO-NOT-PRINT";
const USAGE: &str =
    "usage: himmelcloak-cli <config check|test-login [--verbose]|sync-users|clear-state>";

struct WorkDir(PathBuf);

impl WorkDir {
    fn new() -> Self {
        let mut random = [0_u8; 16];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut random)
            .unwrap();
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("himmelcloak-hc81-{suffix}"));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn config(&self, source: &str) {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.0.join("himmelcloak.toml"))
            .unwrap();
        file.write_all(source.as_bytes()).unwrap();
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_himmelcloak-cli"))
            .args(arguments)
            .current_dir(&self.0)
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .stdin(Stdio::null())
            .output()
            .expect("run CLI")
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_no_secret(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !String::from_utf8_lossy(stream).contains(SECRET),
            "synthetic secret appeared in CLI output"
        );
    }
}

#[test]
fn invalid_arguments_exit_two_without_echoing_arguments() {
    let directory = WorkDir::new();
    for arguments in [
        vec![],
        vec!["config"],
        vec![SECRET],
        vec!["config", "check", SECRET],
        vec!["test-login", SECRET],
        vec!["sync-users", SECRET],
        vec!["clear-state", SECRET],
    ] {
        let output = directory.run(&arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(String::from_utf8_lossy(&output.stderr).trim_end(), USAGE);
        assert_no_secret(&output);
    }
}

#[test]
fn config_check_accepts_valid_toml_without_printing_values() {
    let directory = WorkDir::new();
    directory.config(&format!("example_secret = '{SECRET}'\n"));

    let output = directory.run(&["config", "check"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        "himmelcloak-cli: himmelcloak.toml is valid"
    );
    assert!(output.stderr.is_empty());
    assert_no_secret(&output);
}

#[test]
fn config_check_rejects_a_missing_file() {
    let directory = WorkDir::new();
    let output = directory.run(&["config", "check"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot read himmelcloak.toml"));
}

#[test]
fn test_login_rejects_missing_configuration_without_prompting() {
    let directory = WorkDir::new();
    let output = directory.run(&["test-login"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim_end(),
        "himmelcloak-cli: cannot read configuration"
    );
}

#[test]
fn test_login_rejects_unknown_secret_fields_without_leaking_them() {
    let directory = WorkDir::new();
    directory.config(&format!(
        "[login]\n\
         server_url = 'https://keycloak.example.invalid'\n\
         realm = 'test'\n\
         client_id = 'test-client'\n\
         password = '{SECRET}'\n"
    ));

    let output = directory.run(&["test-login"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim_end(),
        "himmelcloak-cli: invalid [login] settings"
    );
    assert_no_secret(&output);
}
#[test]
fn test_login_rejects_an_unavailable_server_without_leaking_settings() {
    use std::{
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };

    let directory = WorkDir::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    // Accept and immediately close connections: no working HTTPS/Keycloak
    // service exists here. No external network or live fixture is required.
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut accepted = false;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((connection, _)) => {
                    accepted = true;
                    drop(connection);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        accepted
    });

    directory.config(&format!(
        "[login]\n\
         server_url = 'https://{address}'\n\
         realm = '{SECRET}'\n\
         client_id = 'hc81-test-client'\n"
    ));

    let output = directory.run(&["test-login"]);
    let connected = server.join().expect("join unavailable-server fixture");

    assert!(connected, "CLI must attempt to reach the configured server");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim_end(),
        "himmelcloak-cli: cannot connect to Keycloak"
    );
    assert_no_secret(&output);
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&address.to_string()));
}
#[test]
fn malformed_configuration_errors_do_not_leak_source_values() {
    let directory = WorkDir::new();

    for arguments in [vec!["config", "check"], vec!["test-login"]] {
        directory.config(&format!("password = '{SECRET}' unexpected\n"));

        let output = directory.run(&arguments);

        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
        assert_no_secret(&output);
    }
}

fn assert_sync_failure(output: &Output, root_message: &str) {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let is_root = unsafe { libc::geteuid() } == 0;
    let message = if is_root {
        root_message
    } else {
        "sync-users must run as root"
    };

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim_end(),
        format!("himmelcloak-cli: sync-users: {message}")
    );
    assert_no_secret(output);
}

#[test]
fn sync_users_rejects_missing_configuration() {
    let directory = WorkDir::new();
    let output = directory.run(&["sync-users"]);

    assert_sync_failure(&output, "cannot open sync configuration or secret file");
}

#[test]
fn sync_users_rejects_malformed_configuration_without_leaking_values() {
    let directory = WorkDir::new();
    directory.config(&format!("password = '{SECRET}' unexpected\n"));

    let output = directory.run(&["sync-users"]);

    assert_sync_failure(&output, "malformed sync configuration");
}

#[test]
fn sync_users_rejects_unknown_secret_fields_without_leaking_values() {
    let directory = WorkDir::new();
    directory.config(&format!(
        "[sync]\n\
         server_url = 'https://keycloak.example.invalid'\n\
         realm = 'test'\n\
         client_id = 'test-client'\n\
         allowed_group_id = 'test-group'\n\
         client_secret_file = '/nonexistent/hc81-secret'\n\
         password = '{SECRET}'\n"
    ));

    let output = directory.run(&["sync-users"]);

    assert_sync_failure(&output, "invalid [sync] settings");
}
#[test]
#[ignore = "requires root-owned fixtures; run explicitly as root in the tester container"]
fn clear_state_removes_only_the_selected_cache_file() {
    use himmelcloak::{cache::TokenCache, flow::Tokens};
    use std::time::{Duration, SystemTime};

    // SAFETY: geteuid takes no arguments and has no preconditions.
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");

    let directory = WorkDir::new();
    let cache_directory = directory.0.join("cache");
    let key_file = directory.0.join("token.key");
    let expires = SystemTime::now() + Duration::from_secs(3600);

    let mut alice = Tokens::default();
    alice.access_token = SECRET.to_owned();
    alice.refresh_token = Some(SECRET.to_owned());
    alice.id_token = Some(SECRET.to_owned());

    let cache = TokenCache::open(&cache_directory, &key_file).unwrap();
    cache.store("alice", &alice, expires).unwrap();

    let alice_entry = fs::read_dir(&cache_directory)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(alice_entry.is_file());

    let mut bob = Tokens::default();
    bob.access_token = "HC81-BOB-ACCESS-DO-NOT-PRINT".to_owned();
    bob.refresh_token = Some("HC81-BOB-REFRESH-DO-NOT-PRINT".to_owned());
    bob.id_token = Some("HC81-BOB-ID-DO-NOT-PRINT".to_owned());
    cache.store("bob", &bob, expires).unwrap();

    let key_before = fs::read(&key_file).unwrap();
    drop(cache);

    directory.config(&format!(
        "[session]\n\
         username = 'alice'\n\
         cache_directory = '{}'\n\
         key_file = '{}'\n",
        cache_directory.display(),
        key_file.display()
    ));

    // A second invocation must also succeed when Alice's entry is already absent.
    for _ in 0..2 {
        let output = directory.run(&["clear-state"]);
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim_end(),
            "himmelcloak-cli: session state cleared"
        );
        assert!(output.stderr.is_empty());
        assert_no_secret(&output);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("HC81-BOB-"));
        assert!(!alice_entry.exists());
        assert_eq!(fs::read(&key_file).unwrap(), key_before);

        let reopened = TokenCache::open_existing(&cache_directory, &key_file).unwrap();
        assert!(reopened.load("alice").unwrap().is_none());

        let loaded = reopened.load("bob").unwrap().unwrap();
        assert_eq!(loaded.access_token, bob.access_token);
        assert_eq!(loaded.refresh_token, bob.refresh_token);
        assert_eq!(loaded.id_token, bob.id_token);
        assert_eq!(fs::read_dir(&cache_directory).unwrap().count(), 1);
    }
}
