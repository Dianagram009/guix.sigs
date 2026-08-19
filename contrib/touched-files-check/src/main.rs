use std::collections::{HashMap, HashSet};

fn read_ascii_file(file: &str, context: &str) -> Result<String, String> {
    let content = std::fs::read_to_string(file)
        .map_err(|e| format!("Could not read file. {context}, File: '{file}', Error: '{e}'"))?;
    if !content.chars().all(|c| c.is_ascii()) {
        return Err(format!(
            "All files must be in ascii format. Make sure to pass --armor to gpg. File: {file}"
        ));
    }
    Ok(content)
}

fn open_file(file: &str, context: &str) -> Result<std::fs::File, String> {
    std::fs::File::open(file)
        .map_err(|e| format!("Could not open file. {context}, File: '{file}', Error: '{e}'"))
}

fn check_attestations(atts: Vec<&str>, mut keys: HashSet<&str>) -> Result<(), String> {
    for att in atts {
        let mut ctx = gpgme::Context::from_protocol(gpgme::Protocol::OpenPgp)
            .map_err(|e| format!("Could not create gpgme context. Error: '{e}'"))?;
        let builder = att.split('/').nth(1).ok_or_else(|| {
            format!("Attestation path does not contain a builder directory. Attestation: '{att}'")
        })?;
        let builder_key = format!("builder-keys/{builder}.gpg");
        keys.remove(&builder_key as &str);
        let builder_key_file = std::fs::File::open(&builder_key)
            .map_err(|e| format!("Builder key not found for attestation. Attestation: '{att}', Key: '{builder_key}', Error: '{e}'.\nHelp: Run 'gpg --export --armor {builder} > {builder_key} && git add {builder_key}'"))?;
        for file in [&builder_key, att, &format!("{att}.asc")] {
            read_ascii_file(file, &format!("Attestation: '{att}'"))?;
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
        let att_context = format!("Attestation: '{att}'");
        let sig = open_file(&format!("{att}.asc"), &att_context)?;
        let msg = open_file(att, &att_context)?;
        let verify_result= ctx.verify_detached(sig, msg)
            .map_err(|e| format!("Signature does not verify. Attestation: '{att}', Key: '{builder_key}', Error: '{e}'"))?;
        println!("{:?}", verify_result);
        let sigs = verify_result.signatures().collect::<Vec<_>>();
        if sigs.len() != 1 {
            return Err(format!("Too many or too few signatures. Attestation: '{att}', Key: '{builder_key}, Sigs len: {l}",l=sigs.len()));
        }
        sigs.first()
            .ok_or_else(|| format!("No signature found. Attestation: '{att}'"))?
            .status()
            .map_err(|e| {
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
    let attestation_regex = regex::Regex::new("^([^/]+/[^/]+/[^/]+.SHA256SUMS)(|.asc)$")
        .map_err(|e| format!("Invalid attestation regex. Error: '{e}'"))?;
    let mut attestations = HashMap::new();
    let builder_key_regex = regex::Regex::new("^(builder-keys/[^/]+.gpg)$")
        .map_err(|e| format!("Invalid builder key regex. Error: '{e}'"))?;
    let mut builder_keys = HashSet::new();
    for line in touched_files.lines() {
        let (status, file) = {
            let mut l = line.split_whitespace();
            let status = l
                .next()
                .ok_or_else(|| format!("Could not parse status from git diff line: '{line}'"))?;
            let file = l
                .next()
                .ok_or_else(|| format!("Could not parse file name from git diff line: '{line}'"))?;
            (status, file)
        };
        println!("Touched file: {status} {file}");
        if ["README.md", "contrib/", ".github/"]
            .iter()
            .any(|ignore| file.starts_with(ignore))
        {
            continue;
        }
        if let Some(path) = attestation_regex.captures(file) {
            let (Some(att), Some(suffix)) = (path.get(1), path.get(2)) else {
                return Err(format!("Could not parse attestation path '{file}'"));
            };
            attestations
                .entry(att.as_str())
                .or_insert_with(Vec::new)
                .push(suffix.as_str());
            if status != "A" {
                return Err(format!(
                    "File status for attestation is not 'A' (for add): '{status}' '{file}'"
                ));
            }
        } else if let Some(path) = builder_key_regex.captures(file) {
            let Some(key) = path.get(1) else {
                return Err(format!("Could not parse builder key path '{file}'"));
            };
            if !builder_keys.insert(key.as_str()) {
                return Err(format!("Builder key touched more than once: '{file}'"));
            }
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

fn run() -> Result<(), String> {
    let diff_range = std::env::args()
        .nth(1)
        .ok_or_else(|| "Missing diff_range argument".to_string())?;
    let git_diff = std::process::Command::new("git")
        .args(["diff", "--no-commit-id", "--name-status", &diff_range])
        .output()
        .map_err(|e| format!("Could not run git. Diff range: '{diff_range}', Error: '{e}'"))?;
    if !git_diff.status.success() {
        return Err(format!(
            "git diff failed. Diff range: '{diff_range}', Status: {s}, Stderr: '{e}'",
            s = git_diff.status,
            e = String::from_utf8_lossy(&git_diff.stderr).trim()
        ));
    }
    let touched_files = String::from_utf8(git_diff.stdout)
        .map_err(|e| format!("git diff output is not valid utf8. Error: '{e}'"))?;
    let (atts, builder_keys) = check(&touched_files)?;
    check_attestations(atts, builder_keys)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ci check failed:\n\n{e}\n");
        std::process::exit(1);
    }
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
    assert_eq!(
        check("A").unwrap_err(),
        "Could not parse file name from git diff line: 'A'"
    );
    assert_eq!(
        check("M builder-keys/user.gpg\nM builder-keys/user.gpg").unwrap_err(),
        "Builder key touched more than once: 'builder-keys/user.gpg'"
    );
}
