use std::{error::Error, fs, net::TcpListener, path::Path, process::Command};

#[test]
fn cached_public_key_keeps_create_working_offline() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let temp = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("https://127.0.0.1:{}/public", listener.local_addr()?.port());
    drop(listener);

    let cache_dir = temp.path().join(".ssh/vault/keys");
    fs::create_dir_all(&cache_dir)?;
    let cache_file = cache_dir.join(format!("{:x}", md5::compute(url.as_bytes())));
    fs::copy(root.join("test_data/ed25519.pub"), cache_file)?;
    let input = temp.path().join("secret");
    fs::write(&input, "synthetic offline secret")?;

    let bin = env!("CARGO_BIN_EXE_ssh-vault");
    let refreshed = Command::new(bin)
        .env("HOME", temp.path())
        .env("USERPROFILE", temp.path())
        .args(["create", "-u", &url, "--refresh", "-i"])
        .arg(&input)
        .arg(temp.path().join("refreshed.vault"))
        .output()?;
    assert!(!refreshed.status.success());
    assert!(!temp.path().join("refreshed.vault").exists());

    let vault = temp.path().join("offline.vault");
    let created = Command::new(bin)
        .env("HOME", temp.path())
        .env("USERPROFILE", temp.path())
        .args(["create", "-u", &url, "-i"])
        .arg(&input)
        .arg(&vault)
        .output()?;
    assert!(created.status.success());

    let output = temp.path().join("plaintext");
    let viewed = Command::new(bin)
        .args(["view", "-k"])
        .arg(root.join("test_data/ed25519"))
        .arg("-o")
        .arg(&output)
        .arg(&vault)
        .output()?;
    assert!(viewed.status.success());
    assert_eq!(fs::read_to_string(output)?, "synthetic offline secret");
    Ok(())
}
