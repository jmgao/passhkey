#![cfg(windows)]

use std::process::Command;

#[test]
fn concurrent_cold_starts_share_one_windows_agent() {
    let id = uuid::Uuid::new_v4();
    let dir = std::env::temp_dir().join(format!("passhkey-start-{id}"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!(
            r#"[agent]
socket_path = '\\.\pipe\passhkey-test-{id}'
[bluetooth]
enabled = false
"#
        ),
    )
    .unwrap();
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_passhkey"));
        cmd.current_dir(&dir)
            .args(["--config", "config.toml", "--state", "state.json"]);
        cmd
    };
    let children: Vec<_> = (0..4)
        .map(|_| command().args(["start-agent", "-q"]).spawn().unwrap())
        .collect();
    let results: Vec<_> = children
        .into_iter()
        .map(|mut c| c.wait().unwrap())
        .collect();
    let status = command().arg("device").status().unwrap();
    let stop = command().arg("kill-agent").status().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(results.iter().all(|s| s.success()), "{results:?}");
    assert!(status.success());
    assert!(stop.success());
}
