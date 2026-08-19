use std::collections::{HashMap, HashSet};

fn check_attestations(atts: Vec<&str>, mut keys: HashSet<&str>) -> Result<(), String> {
    for att in atts {
        let mut ctx = gpgme::Context::from_protocol(gpgme::Protocol::OpenPgp).expect("gpgme error");
        let builder = att.split('/').nth(1).unwrap();
        let builder_key = format!("builder-keys/{builder}.gpg");
        keys.remove(&builder_key as &str);
        let builder_key_file = std::fs::File::open(&builder_key)
            .map_err(|e| format!("Builder key not found for attestation. Attestation: '{att}', Key: '{builder_key}', Error: '{e}'.\nHelp: Run 'gpg --export --armor {builder} > {builder_key} && git add {builder_key}'"))?;
        for file in [&builder_key, att, &format!("{att}.asc")] {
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
        let sig = std::fs::File::open(format!("{att}.asc")).unwrap();
        let msg = std::fs::File::open(att).unwrap();
        let verify_result= ctx.verify_detached(sig, msg)
            .map_err(|e| format!("Signature does not verify. Attestation: '{att}', Key: '{builder_key}', Error: '{e}'"))?;
        println!("{:?}", verify_result);
        let sigs = verify_result.signatures().collect::<Vec<_>>();
        if sigs.len() != 1 {
            return Err(format!("Too many or too few signatures. Attestation: '{att}', Key: '{builder_key}, Sigs len: {l}",l=sigs.len()));
        }
        sigs.first().unwrap().status().map_err(|e| {
            format!("Signature error. Attestation: '{att}', Key: '{builder_key}', Error: '{e}'")
        })?;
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
                .entry(path.get(1).unwrap().as_str())
                .or_insert_with(Vec::new)
                .push(path.get(2).unwrap().as_str());
            if status != "A" {
                return Err(format!(
                    "File status for attestation is not 'A' (for add): '{status}' '{file}'"
                ));
            }
        } else if let Some(path) = builder_key_regex.captures(file) {
            assert!(builder_keys.insert(path.get(1).unwrap().as_str()));
            if status != "A" && status != "M" {
                return Err(format!(
                    "File status for builder key is not 'A' (for add) or 'M' (for modified): '{status}' '{file}'"
                ));
            }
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
    let (atts, builder_keys) = check(&touched_files).unwrap_or_else(|e| panic!("ci check failed:\n\n{e}\n\n"));
    check_attestations(atts, builder_keys).unwrap_or_else(|e| panic!("ci check failed:\n\n{e}\n\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check() {
        assert_eq!(check("M README.md"), Ok((vec![], HashSet::new())));
        assert_eq!(
            check("B 22.0/user/all.SHA256SUMS").unwrap_err(),
            "File status for attestation is not 'A' (for add): 'B' '22.0/user/all.SHA256SUMS'"
        );
        assert_eq!(
            check("A 22.0/user/all.SHA256SUMS\nA 22.0/user/all.SHA256SUMS.ask").unwrap_err(),
            "Touched unknown file '22.0/user/all.SHA256SUMS.ask'"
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

    #[test]
    fn test_check_ignored_paths() {
        assert_eq!(
            check("M contrib/touched-files-check/src/main.rs\nA .github/workflows/lint.yml\nM README.md"),
            Ok((vec![], HashSet::new()))
        );
    }

    #[test]
    fn test_check_empty_diff() {
        assert_eq!(check(""), Ok((vec![], HashSet::new())));
    }

    #[test]
    fn test_check_multiple_attestations_are_all_returned() {
        let (mut atts, keys) = check(concat!(
            "A 22.0/user/all.SHA256SUMS\n",
            "A 22.0/user/all.SHA256SUMS.asc\n",
            "A 22.0/user/noncodesigned.SHA256SUMS\n",
            "A 22.0/user/noncodesigned.SHA256SUMS.asc\n",
            "A builder-keys/user.gpg\n",
        ))
        .unwrap();
        atts.sort();
        assert_eq!(
            atts,
            vec![
                "22.0/user/all.SHA256SUMS",
                "22.0/user/noncodesigned.SHA256SUMS"
            ]
        );
        assert_eq!(keys, HashSet::from(["builder-keys/user.gpg"]));
    }

    #[test]
    fn test_check_signature_without_attestation() {
        assert_eq!(
            check("A 22.0/user/all.SHA256SUMS.asc").unwrap_err(),
            "Missing SHA256SUMS.asc or SHA256SUMS file in 22.0/user/all.SHA256SUMS"
        );
    }

    #[test]
    fn test_check_unexpected_paths() {
        for file in [
            "22.0/all.SHA256SUMS",
            "22.0/user/nested/all.SHA256SUMS",
            "22.0/user/all.SHA256SUMS.gpg",
            "builder-keys/nested/user.gpg",
            "builder-keys/user.asc",
            "CONTRIBUTING.md",
        ] {
            assert_eq!(
                check(&format!("A {file}")).unwrap_err(),
                format!("Touched unknown file '{file}'")
            );
        }
    }

    #[test]
    fn test_check_reports_bad_status_of_second_file() {
        assert_eq!(
            check("A 22.0/user/all.SHA256SUMS\nM 22.0/user/all.SHA256SUMS.asc").unwrap_err(),
            "File status for attestation is not 'A' (for add): 'M' '22.0/user/all.SHA256SUMS.asc'"
        );
    }

    #[test]
    fn test_check_deleted_builder_key() {
        assert_eq!(
            check("D builder-keys/user.gpg").unwrap_err(),
            "File status for builder key is not 'A' (for add) or 'M' (for modified): 'D' 'builder-keys/user.gpg'"
        );
    }

    #[test]
    fn test_check_status_columns_are_split_on_any_whitespace() {
        assert_eq!(
            check("A\t22.0/user/all.SHA256SUMS\nA\t22.0/user/all.SHA256SUMS.asc"),
            Ok((vec!["22.0/user/all.SHA256SUMS"], HashSet::new()))
        );
    }

    #[test]
    fn test_check_attestations_rejects_extra_builder_key() {
        assert_eq!(
            check_attestations(vec![], HashSet::from(["builder-keys/user.gpg"])).unwrap_err(),
            "Added builder keys without new attestation. Extra keys: 'builder-keys/user.gpg'"
        );
    }

    #[test]
    fn test_check_attestations_without_touched_files() {
        assert_eq!(check_attestations(vec![], HashSet::new()), Ok(()));
    }

    #[test]
    fn test_check_attestations_missing_builder_key() {
        let err = check_attestations(vec!["22.0/no-such-builder/all.SHA256SUMS"], HashSet::new())
            .unwrap_err();
        assert!(
            err.starts_with("Builder key not found for attestation."),
            "unexpected error: {err}"
        );
        assert!(
            err.contains("Key: 'builder-keys/no-such-builder.gpg'"),
            "unexpected error: {err}"
        );
    }
}
