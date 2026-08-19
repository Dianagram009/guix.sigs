use std::collections::{HashMap, HashSet};

/// Path of the detached signature belonging to an attestation.
fn sig_path(att: &str) -> String {
    format!("{att}.asc")
}

/// Common suffix identifying the attestation and key an error refers to.
fn att_context(att: &str, builder_key: &str) -> String {
    format!("Attestation: '{att}', Key: '{builder_key}'")
}

/// Human readable description of a git diff file status.
fn status_description(status: &str) -> String {
    let meaning = match status {
        "A" => "for add",
        "M" => "for modified",
        _ => return format!("'{status}'"),
    };
    format!("'{status}' ({meaning})")
}

/// Ensure a touched file has one of the statuses allowed for its kind.
fn check_status(status: &str, file: &str, kind: &str, allowed: &[&str]) -> Result<(), String> {
    if allowed.contains(&status) {
        return Ok(());
    }
    let allowed = allowed
        .iter()
        .map(|s| status_description(s))
        .collect::<Vec<_>>()
        .join(" or ");
    Err(format!(
        "File status for {kind} is not {allowed}: '{status}' '{file}'"
    ))
}

/// Text of a capture group that the regex guarantees to be present.
fn capture<'a>(captures: &regex::Captures<'a>, group: usize) -> &'a str {
    captures.get(group).unwrap().as_str()
}

/// Abort with a message that CI surfaces to the contributor.
fn or_fail<T>(result: Result<T, String>) -> T {
    result.unwrap_or_else(|e| panic!("ci check failed:\n\n{e}\n\n"))
}

fn check_attestations(atts: Vec<&str>, mut keys: HashSet<&str>) -> Result<(), String> {
    for att in atts {
        let mut ctx = gpgme::Context::from_protocol(gpgme::Protocol::OpenPgp).expect("gpgme error");
        let builder = att.split('/').nth(1).unwrap();
        let builder_key = format!("builder-keys/{builder}.gpg");
        let context = att_context(att, &builder_key);
        keys.remove(&builder_key as &str);
        let builder_key_file = std::fs::File::open(&builder_key)
            .map_err(|e| format!("Builder key not found for attestation. {context}, Error: '{e}'.\nHelp: Run 'gpg --export --armor {builder} > {builder_key} && git add {builder_key}'"))?;
        for file in [&builder_key, att, &sig_path(att)] {
            let content = std::fs::read_to_string(file).unwrap();
            if !content.chars().all(|c| c.is_ascii()) {
                return Err(format!("All files must be in ascii format. Make sure to pass --armor to gpg. File: {file}"));
            }
        }

        let import_result = ctx
            .import(builder_key_file)
            .map_err(|e| format!("Builder key not imported. Key: '{builder_key}', Error: '{e}'"))?;
        println!("{:?}", import_result);
        if import_result.considered() != 1 || import_result.not_imported() > 0 {
            return Err(format!(
                "Too many or too few builder keys considered for import. Key: '{builder_key}', Considered: {c}, Not imported: {n}",c=import_result.considered(),n=import_result.not_imported()
            ));
        }
        let sig = std::fs::File::open(sig_path(att)).unwrap();
        let msg = std::fs::File::open(att).unwrap();
        let verify_result = ctx
            .verify_detached(sig, msg)
            .map_err(|e| format!("Signature does not verify. {context}, Error: '{e}'"))?;
        println!("{:?}", verify_result);
        let sigs = verify_result.signatures().collect::<Vec<_>>();
        if sigs.len() != 1 {
            return Err(format!(
                "Too many or too few signatures. {context}, Sigs len: {l}",
                l = sigs.len()
            ));
        }
        sigs.first()
            .unwrap()
            .status()
            .map_err(|e| format!("Signature error. {context}, Error: '{e}'"))?;
    }
    if !keys.is_empty() {
        return Err(format!(
            "Added builder keys without new attestation. Extra keys: '{keys}'",
            keys = keys.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(())
}

fn check(touched_files: &str) -> Result<(Vec<&str>, HashSet<&str>), String> {
    let attestation_regex = regex::Regex::new("^([^/]+/[^/]+/[^/]+.SHA256SUMS)(|.asc)$").unwrap();
    let mut attestations = HashMap::new();
    let builder_key_regex = regex::Regex::new("^(builder-keys/[^/]+.gpg)$").unwrap();
    let mut builder_keys = HashSet::new();
    for line in touched_files.lines() {
        let (status, file) = {
            let mut l = line.split_whitespace();
            (l.next().unwrap(), l.next().unwrap())
        };
        println!("Touched file: {status} {file}");
        if ["README.md", "contrib/", ".github/"]
            .iter()
            .any(|ignore| file.starts_with(ignore))
        {
            continue;
        }
        if let Some(path) = attestation_regex.captures(file) {
            attestations
                .entry(capture(&path, 1))
                .or_insert_with(Vec::new)
                .push(capture(&path, 2));
            check_status(status, file, "attestation", &["A"])?;
        } else if let Some(path) = builder_key_regex.captures(file) {
            assert!(builder_keys.insert(capture(&path, 1)));
            check_status(status, file, "builder key", &["A", "M"])?;
        } else {
            return Err(format!("Touched unknown file '{file}'"));
        }
    }
    for (path, asc) in &attestations {
        if asc.len() != 2 {
            return Err(format!(
                "Missing SHA256SUMS.asc or SHA256SUMS file in {path}"
            ));
        }
    }
    Ok((attestations.into_keys().collect(), builder_keys))
}

fn main() {
    let diff_range = std::env::args()
        .nth(1)
        .expect("Missing diff_range argument");
    let git_diff = std::process::Command::new("git")
        .args(["diff", "--no-commit-id", "--name-status", &diff_range])
        .output()
        .expect("git error");
    assert!(git_diff.status.success());
    let touched_files = String::from_utf8(git_diff.stdout).expect("Invalid utf8");
    let (atts, builder_keys) = or_fail(check(&touched_files));
    or_fail(check_attestations(atts, builder_keys));
}

#[test]
fn test_check() {
    assert_eq!(check("M README.md"), Ok((vec![], HashSet::new())));
    assert_eq!(
        check("B 22.0/user/all.SHA256SUMS").unwrap_err(),
        "File status for attestation is not 'A' (for add): 'B' '22.0/user/all.SHA256SUMS'"
    );
    assert_eq!(
        check("A 22.0/user/all.SHA256SUMS\nA 22.0/user/all.SHA256SUMS.ask").unwrap_err(),
        "Added unknown file '22.0/user/all.SHA256SUMS.ask'"
    );
    assert_eq!(
        check("A 22.0/user/all.SHA256SUMS").unwrap_err(),
        "Missing SHA256SUMS.asc or SHA256SUMS file in 22.0/user/all.SHA256SUMS"
    );
    assert_eq!(
        check("A 22.0/user/all.SHA256SUMS\nA 22.0/user/all.SHA256SUMS.asc"),
        Ok((vec!["22.0/user/all.SHA256SUMS"], HashSet::new()))
    );
    assert_eq!(
        check("B builder-keys/user.gpg").unwrap_err(),
        "File status for builder key is not 'A' (for add) or 'M' (for modified): 'B' 'builder-keys/user.gpg'",
    );
    assert_eq!(
        check("M builder-keys/user.gpg"),
        Ok((vec![], HashSet::from(["builder-keys/user.gpg"])))
    );
}
