#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::vault::{SshVault, find, parse};
use rcgen::generate_simple_self_signed;
use rustls::{
    ServerConfig, ServerConnection, StreamOwned, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer,
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn run_isolated(name: &str) -> Result<bool> {
    if std::env::var_os("SSH_VAULT_NETWORK_TEST_CHILD").is_some() {
        return Ok(true);
    }
    let name = format!("vault::remote::network_tests::{name}");
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", &name, "--nocapture"])
        .env("SSH_VAULT_NETWORK_TEST_CHILD", "1")
        .output()?;
    assert!(
        output.status.success(),
        "isolated {name} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(false)
}

struct TestServer {
    url: String,
    certificate: reqwest::Certificate,
    worker: thread::JoinHandle<Vec<String>>,
}

impl TestServer {
    fn start(responses: Vec<String>) -> Result<Self> {
        let generated = generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = reqwest::Certificate::from_der(generated.cert.der().as_ref())?;
        let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
        let tls = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(vec![generated.cert.der().clone()], key.into())?,
        );
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let url = format!("https://localhost:{}", listener.local_addr()?.port());
        let worker = thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            for response in responses {
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "HTTPS test server timed out");
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(err) => panic!("HTTPS test server accept failed: {err}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let conn = ServerConnection::new(Arc::clone(&tls)).unwrap();
                let mut stream = StreamOwned::new(conn, stream);
                let mut request = Vec::new();
                let mut buf = [0_u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0, "HTTPS request ended before headers");
                    request.extend_from_slice(&buf[..n]);
                    assert!(request.len() < 16_384, "HTTPS request headers too large");
                }
                requests.push(String::from_utf8(request).unwrap());
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
            requests
        });
        Ok(Self {
            url,
            certificate,
            worker,
        })
    }

    fn builder(&self) -> Result<ClientBuilder> {
        Ok(client_builder()?.add_root_certificate(self.certificate.clone()))
    }

    fn finish(self) -> Vec<String> {
        self.worker.join().unwrap()
    }
}

fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn redirect(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

#[test]
fn fetches_each_time_without_reading_or_writing_cache() -> Result<()> {
    if !run_isolated("fetches_each_time_without_reading_or_writing_cache")? {
        return Ok(());
    }
    let first = fs::read_to_string("test_data/ed25519.pub")?;
    let second = fs::read_to_string("test_data/id_rsa.pub")?;
    let server = TestServer::start(vec![ok(&first), ok(&second)])?;
    let url = format!("{}/public", server.url);
    let temp = tempfile::tempdir()?;
    let cache_dir = temp.path().join(".ssh/vault/keys");
    fs::create_dir_all(&cache_dir)?;
    let cache_file = cache_dir.join(format!("{:x}", md5::compute(url.as_bytes())));
    fs::write(&cache_file, "stale key")?;
    let config_dir = temp.path().join(".config/ssh-vault");
    fs::create_dir_all(&config_dir)?;
    fs::write(
        config_dir.join("config.yml"),
        "http_headers:\n  Cache-Control: max-age=3600\n",
    )?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        assert_eq!(
            request_with_policy(
                &url,
                false,
                false,
                |url| { request_with_builder(url, server.builder()?) },
                |_| Ok(())
            )?,
            first
        );
        assert_eq!(
            request_with_policy(
                &url,
                false,
                false,
                |url| { request_with_builder(url, server.builder()?) },
                |_| Ok(())
            )?,
            second
        );
        Ok::<_, anyhow::Error>(())
    })?;
    assert_eq!(fs::read_to_string(cache_file)?, "stale key");
    assert_eq!(fs::read_dir(cache_dir)?.count(), 1);
    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(
            request
                .to_ascii_lowercase()
                .contains("cache-control: no-cache, no-store")
        );
        assert!(!request.contains("max-age=3600"));
    }
    Ok(())
}

#[test]
fn cached_public_key_works_without_network() -> Result<()> {
    if !run_isolated("cached_public_key_works_without_network")? {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let cache_dir = temp.path().join(".ssh/vault/keys");
    fs::create_dir_all(&cache_dir)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("https://127.0.0.1:{}/public", listener.local_addr()?.port());
    drop(listener);
    let cached = fs::read_to_string("test_data/ed25519.pub")?;
    let cache_file = cache_dir.join(format!("{:x}", md5::compute(url.as_bytes())));
    fs::write(&cache_file, &cached)?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        assert_eq!(get_keys(&url)?, cached);
        assert!(get_keys_with_refresh(&url, true).is_err());
        assert_eq!(fs::read_to_string(&cache_file)?, cached);
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[test]
fn expired_public_key_falls_back_when_refresh_fails() -> Result<()> {
    if !run_isolated("expired_public_key_falls_back_when_refresh_fails")? {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let cache_dir = temp.path().join(".ssh/vault/keys");
    fs::create_dir_all(&cache_dir)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("https://127.0.0.1:{}/public", listener.local_addr()?.port());
    drop(listener);
    let cached = fs::read_to_string("test_data/ed25519.pub")?;
    let cache_file = cache_dir.join(format!("{:x}", md5::compute(url.as_bytes())));
    fs::write(&cache_file, &cached)?;
    let old = std::time::SystemTime::now() - Duration::from_hours(31 * 24);
    fs::OpenOptions::new()
        .write(true)
        .open(&cache_file)?
        .set_times(fs::FileTimes::new().set_modified(old))?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        let mut refresh_attempted = false;
        assert_eq!(
            get_keys_with_request(&url, false, |_| {
                refresh_attempted = true;
                Err(anyhow!("offline"))
            })?,
            cached
        );
        assert!(refresh_attempted);
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[test]
fn refresh_replaces_cached_public_key() -> Result<()> {
    if !run_isolated("refresh_replaces_cached_public_key")? {
        return Ok(());
    }
    let first = fs::read_to_string("test_data/ed25519.pub")?;
    let second = fs::read_to_string("test_data/id_rsa.pub")?;
    let server = TestServer::start(vec![ok(&first), ok(&second)])?;
    let url = format!("{}/public", server.url);
    let temp = tempfile::tempdir()?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        assert_eq!(
            get_keys_with_request(&url, false, |url| {
                request_with_builder(url, server.builder()?)
            })?,
            first
        );
        assert_eq!(
            get_keys_with_request(&url, false, |_| {
                panic!("fresh cache entry must avoid the network")
            })?,
            first
        );
        assert_eq!(
            get_keys_with_request(&url, true, |url| {
                request_with_builder(url, server.builder()?)
            })?,
            second
        );
        let cache_file = temp
            .path()
            .join(".ssh/vault/keys")
            .join(format!("{:x}", md5::compute(url.as_bytes())));
        assert_eq!(fs::read_to_string(cache_file)?, second);
        Ok::<_, anyhow::Error>(())
    })?;
    assert_eq!(server.finish().len(), 2);
    Ok(())
}

#[test]
fn private_key_cache_allows_repeated_offline_views() -> Result<()> {
    if !run_isolated("private_key_cache_allows_repeated_offline_views")? {
        return Ok(());
    }
    let key = fs::read_to_string("test_data/ed25519")?;
    let server = TestServer::start(vec![ok(&key)])?;
    let url = format!("{}/private-token", server.url);
    let temp = tempfile::tempdir()?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        assert_eq!(
            request_private_key_with_fetch(&url, |url| {
                request_with_builder(url, server.builder()?)
            })?,
            key
        );
        assert_eq!(server.finish().len(), 1);

        let cache_file = temp
            .path()
            .join(".ssh/vault/keys")
            .join(format!("{:x}", md5::compute(url.as_bytes())));
        assert_eq!(fs::read_to_string(&cache_file)?, key);
        let old = std::time::SystemTime::now() - Duration::from_hours(31 * 24);
        fs::OpenOptions::new()
            .write(true)
            .open(&cache_file)?
            .set_times(fs::FileTimes::new().set_modified(old))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&cache_file)?.permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(cache_file.parent().unwrap())?
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        let output = temp.path().join("plaintext");
        for _ in 0..2 {
            crate::cli::actions::view::handle(crate::cli::actions::Action::View {
                key: Some(url.clone()),
                output: Some(output.to_string_lossy().into_owned()),
                passphrase: None,
                vault: Some("test_data/regression/ed25519.vault".to_owned()),
            })?;
            assert_eq!(
                fs::read_to_string(&output)?,
                "ssh-vault regression fixture: do not regenerate this file"
            );
        }
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[test]
fn new_key_endpoint_is_never_cached() -> Result<()> {
    if !run_isolated("new_key_endpoint_is_never_cached")? {
        return Ok(());
    }
    let first = fs::read_to_string("test_data/ed25519.pub")?;
    let second = fs::read_to_string("test_data/id_rsa.pub")?;
    let temp = tempfile::tempdir()?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        assert_eq!(
            get_keys_with_request("new", false, |_| Ok(first.clone()))?,
            first
        );
        assert_eq!(
            get_keys_with_request("new", false, |_| Ok(second.clone()))?,
            second
        );
        assert!(!temp.path().join(".ssh/vault/keys").exists());
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[test]
fn invalid_private_response_does_not_poison_cache() -> Result<()> {
    if !run_isolated("invalid_private_response_does_not_poison_cache")? {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    let url = "https://example.invalid/private-token";
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        let result = request_private_key_with_fetch(url, |_| Ok("<html>login</html>".to_owned()));
        assert!(result.is_err());
        let cache_file = temp
            .path()
            .join(".ssh/vault/keys")
            .join(format!("{:x}", md5::compute(url.as_bytes())));
        assert!(!cache_file.exists());

        let valid = fs::read_to_string("test_data/ed25519")?;
        fs::create_dir_all(cache_file.parent().unwrap())?;
        fs::write(&cache_file, "<html>expired link</html>")?;
        assert_eq!(
            request_private_key_with_fetch(url, |_| Ok(valid.clone()))?,
            valid
        );
        assert_eq!(fs::read_to_string(cache_file)?, valid);
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[test]
fn invalid_public_refresh_preserves_cached_key() -> Result<()> {
    if !run_isolated("invalid_public_refresh_preserves_cached_key")? {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let home = temp
        .path()
        .to_str()
        .ok_or_else(|| anyhow!("invalid temp path"))?;
    let url = "https://example.invalid/public";
    let cache_dir = temp.path().join(".ssh/vault/keys");
    fs::create_dir_all(&cache_dir)?;
    let cache_file = cache_dir.join(format!("{:x}", md5::compute(url.as_bytes())));
    let valid = fs::read_to_string("test_data/ed25519.pub")?;
    fs::write(&cache_file, &valid)?;
    temp_env::with_vars([("HOME", Some(home)), ("USERPROFILE", Some(home))], || {
        let result = get_keys_with_request(url, true, |_| Ok("<html>login</html>".to_owned()));
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&cache_file)?, valid);
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(())
}

#[test]
fn rejects_http_urls_and_override_without_network() -> Result<()> {
    if !run_isolated("rejects_http_urls_and_override_without_network")? {
        return Ok(());
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let url = format!(
        "http://127.0.0.1:{}/private-token",
        listener.local_addr()?.port()
    );
    let error = request(&url, true).unwrap_err().to_string();
    assert!(error.contains("HTTPS"));
    assert!(!error.contains("private-token"));
    let error = find::private_key(Some(url.clone()), &crate::vault::SshKeyType::Ed25519)
        .unwrap_err()
        .to_string();
    assert!(error.contains("HTTPS"));
    temp_env::with_vars([("SSH_VAULT_SSHKEYS_ONLINE", Some(url.as_str()))], || {
        assert!(get_keys("new").unwrap_err().to_string().contains("HTTPS"));
    });
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("plaintext");
    fs::write(&output, "keep existing content")?;
    let result = crate::cli::actions::view::handle(crate::cli::actions::Action::View {
        key: Some(url),
        output: Some(output.to_string_lossy().into_owned()),
        passphrase: None,
        vault: Some("test_data/regression/ed25519.vault".to_owned()),
    });
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(output)?, "keep existing content");
    assert!(listener.accept().is_err());
    Ok(())
}

#[test]
fn rejects_https_to_http_redirect_without_contacting_target() -> Result<()> {
    let target = TcpListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let location = format!(
        "http://127.0.0.1:{}/private-token",
        target.local_addr()?.port()
    );
    let server = TestServer::start(vec![redirect(&location)])?;
    let source = format!("{}/private-token", server.url);
    let error = request_with_builder(&source, server.builder()?)
        .unwrap_err()
        .to_string();
    assert!(!error.contains("private-token"));
    assert!(!error.contains(&source));
    assert!(target.accept().is_err());
    assert_eq!(server.finish().len(), 1);
    let closed = TcpListener::bind("127.0.0.1:0")?;
    let port = closed.local_addr()?.port();
    drop(closed);
    let url = format!("https://localhost:{port}/private-token");
    assert!(
        !request(&url, false)
            .unwrap_err()
            .to_string()
            .contains("private-token")
    );
    Ok(())
}

#[test]
fn https_redirect_does_not_send_referer_or_retrieval_url_in_errors() -> Result<()> {
    let target = TestServer::start(vec![ok("retrieved")])?;
    let source = TestServer::start(vec![redirect(&format!("{}/destination", target.url))])?;
    let url = format!("{}/private-token", source.url);
    let builder = source
        .builder()?
        .add_root_certificate(target.certificate.clone());
    assert_eq!(request_with_builder(&url, builder)?, "retrieved");
    assert_eq!(source.finish().len(), 1);
    let target_requests = target.finish();
    assert_eq!(target_requests.len(), 1);
    assert!(!target_requests[0].to_ascii_lowercase().contains("referer:"));
    assert!(!target_requests[0].contains("private-token"));

    let server = TestServer::start(vec![
        "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n".to_owned(),
    ])?;
    let url = format!("{}/private-token", server.url);
    let error = request_with_builder(&url, server.builder()?)
        .unwrap_err()
        .to_string();
    assert!(!error.contains("private-token"));
    assert_eq!(server.finish().len(), 1);
    Ok(())
}

#[test]
fn remote_private_key_can_decrypt_on_repeated_views() -> Result<()> {
    let private_key = fs::read_to_string("test_data/ed25519")?;
    let server = TestServer::start(vec![ok(&private_key), ok(&private_key)])?;
    let url = format!("{}/private-token", server.url);
    let vault = fs::read_to_string("test_data/regression/ed25519.vault")?;
    let (key_type, fingerprint, password, data) = parse(&vault)?;
    for _ in 0..2 {
        let fetched = request_with_builder(&url, server.builder()?)?;
        let key = ssh_key::PrivateKey::from_openssh(fetched.trim())?;
        let vault = SshVault::new(&find::key_type(&key.algorithm())?, None, Some(key))?;
        assert_eq!(
            vault.view(&password, &data, &fingerprint)?,
            "ssh-vault regression fixture: do not regenerate this file"
        );
        assert_eq!(key_type, "CHACHA20-POLY1305");
    }
    assert_eq!(server.finish().len(), 2);
    Ok(())
}
