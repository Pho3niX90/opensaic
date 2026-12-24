//! The built program, on the commands that must not use the network.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_opensaic"))
        .args(args)
        .output()
        .unwrap()
}

fn json_from(args: &[&str]) -> Value {
    let output = run(args);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {errors}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn saved(name: &str, value: &Value) -> String {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, value.to_string()).unwrap();
    path.display().to_string()
}

/// The files don't exist, so the refusal also comes before anything is read.
#[test]
fn live_commands_are_refused_without_the_flag() {
    let files = ["--oauth", "no-such-client", "--session", "no-such-session"];
    let account = ["--region", "eu", "--email", "a@example.com"];
    for (command, more, last) in [
        ("login", &account[..], None),
        ("vehicles", &[], None),
        ("status", &[], None),
        ("status-cached", &[], None),
        ("charging", &[], None),
        ("watch", &[], None),
        ("command", &[], Some("lock")),
    ] {
        let mut args = vec![command];
        args.extend(files);
        args.extend(more);
        args.extend(last);
        let output = run(&args);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{command}: {errors}");
        assert!(errors.contains("--allow-live"), "{command}: {errors}");
        assert!(output.stdout.is_empty());

        args.insert(0, "--allow-live");
        let output = run(&args);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {errors}");
        assert!(errors.contains("no-such-client"), "{command}: {errors}");
    }
    let mut args = vec!["--allow-live", "command"];
    args.extend(files);
    args.push("unlock");
    let output = run(&args);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("--confirm-open"), "{errors}");
}

#[test]
fn the_self_test_passes() {
    let output = run(&["self-test"]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("10 of 10 checks passed"), "{text}");
}

#[test]
fn a_command_is_shown_with_its_secrets_hidden() {
    let shown = json_from(&["encode-command", "--region", "maxus-eu", "unlock"]);
    assert_eq!(shown["opens_the_car"], true);
    assert_eq!(shown["host"], "gateway-maxus-eu.soimt.com");
    let body = &shown["body_before_encryption"];
    assert_eq!(body["rvcReqType"], "2");
    let text = shown.to_string();
    assert!(!text.contains("example-token"), "{text}");
    let vin = body["vin"].as_str().unwrap();
    assert!(vin.starts_with("...") && vin.len() == 7, "{vin}");
    for name in ["blade-auth", "APP-VERIFICATION-STRING"] {
        assert!(text.contains(&format!("{name}: ***")), "{text}");
    }
    assert!(text.contains("event-id: 0"), "{text}");
}

#[test]
fn a_command_the_car_does_not_have_is_refused() {
    let encode = |args: &[&str]| run(&[&["encode-command"], args].concat()).status.code();
    assert_eq!(encode(&["--series", "EH32", "tailgate", "open"]), Some(1));
    assert_eq!(encode(&["--series", "MIS3E", "tailgate", "open"]), Some(0));
    let limit = ["--series", "EH32", "current-limit", "8A"];
    assert_eq!(encode(&limit), Some(1), "the held target is not known");
    let held = [
        "--series",
        "EH32",
        "--held-target",
        "80",
        "current-limit",
        "8A",
    ];
    assert_eq!(encode(&held), Some(0));
}

#[test]
fn saved_answers_are_read_whole_or_bare() {
    let data = json!({
        "basicVehicleStatus": {"extendedData1": 64, "lockStatus": 1},
        "gpsPosition": {"gpsStatus": 3, "wayPoint": {"position": {
            "latitude": 51_500_000, "longitude": -120_000}}},
        "onlineStatus": 1,
    });
    let charging = json!({"code": 0, "data": {"chrgMgmtData": {"bmsPackSOCDsp": 645}}});
    let charging = saved("charging.json", &charging);
    for (name, value) in [
        ("whole.json", json!({"code": 0, "data": data})),
        ("bare.json", data.clone()),
    ] {
        let file = saved(name, &value);
        let status = json_from(&["inspect-status", &file]);
        assert_eq!(status["soc_percent"], 64.0, "{name}");
        assert!(status["gps"].is_string(), "{name}: {status}");
        let status = json_from(&["inspect-status", &file, "--charging", &charging]);
        assert_eq!(status["soc_percent"], 64.5, "{name}");
        let cached = json_from(&["inspect-cached", &file, "--show-position"]);
        assert_eq!(cached["online"], true, "{name}");
        assert_eq!(cached["status"]["gps"]["longitude"], -0.12, "{name}");
    }
    let shown = json_from(&["inspect-charging", &charging, "--series", "EH32 S"]);
    assert_eq!(shown["soc_percent"], 64.5);

    let refused = json!({"code": 4, "message": "TESTVN00000012345"});
    let output = run(&["inspect-status", &saved("refused.json", &refused)]);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("TESTVN"));
}
