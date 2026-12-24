//! Compares this crate with what the reference client did, from the recorded vectors.
//!
//! `parity/generate.py` writes the vectors. They hold an invented account and an invented
//! car. A case this harness has no comparison for is a failure, so a new one cannot go
//! unnoticed. Where the crate differs from the reference on purpose, the test says so.

mod commands;
mod crypto;
mod models;
mod requests;
mod responses;
mod support;

/// Every vector file, each read by one test.
const GROUPS: [&str; 6] = [
    "commands",
    "crypto",
    "models",
    "regions",
    "requests",
    "responses",
];

#[test]
fn every_vector_file_has_a_test() {
    let mut files: Vec<String> = std::fs::read_dir(support::folder())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect();
    files.sort();
    assert_eq!(files, GROUPS);
}

#[test]
fn every_vector_file_names_its_reference() {
    let parity = concat!(env!("CARGO_MANIFEST_DIR"), "/../../parity/");
    let read = |name: &str| std::fs::read_to_string(format!("{parity}{name}")).unwrap();
    let (repo, commit) = (read("UPSTREAM_REPO"), read("UPSTREAM_COMMIT"));
    let expected = format!("{} @ {}", repo.trim(), commit.trim());
    for group in GROUPS {
        let file = support::Vectors::load(group);
        assert_eq!(file.root["reference"], expected, "{group}");
        assert_eq!(file.root["group"], group);
    }
}
