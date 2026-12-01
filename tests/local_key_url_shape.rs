#![cfg(unix)]

use std::{error::Error, fs, path::Path, process::Command};

#[test]
fn existing_local_key_path_with_url_shape_stays_local() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir()?;
    fs::create_dir(temp.path().join("foo:"))?;
    fs::copy(root.join("test_data/ed25519"), temp.path().join("foo:/key"))?;
    fs::copy(
        root.join("test_data/regression/ed25519.vault"),
        temp.path().join("vault"),
    )?;

    let status = Command::new(env!("CARGO_BIN_EXE_ssh-vault"))
        .current_dir(temp.path())
        .args(["view", "-k", "foo://key", "-o", "output", "vault"])
        .status()?;
    assert!(status.success());
    assert_eq!(
        fs::read_to_string(temp.path().join("output"))?,
        "ssh-vault regression fixture: do not regenerate this file"
    );
    Ok(())
}
