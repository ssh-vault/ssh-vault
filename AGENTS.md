# Repository Guidelines

## Security Invariants

- Preserve vault compatibility and recipient binding. Keep fingerprint checks, authenticated decryption, and cryptographically secure randomness. Use established cryptographic libraries. Explain changes to key derivation, nonce handling, or the vault format in the PR.
- Treat vault bytes, remote keys, and cached responses as untrusted. Reject malformed data and key mismatches before releasing plaintext. Preserve TLS certificate verification and explicit fingerprint matching. Review redirects, configured HTTP headers, and private-key caching when changing remote lookups.
- Keep plaintext, private keys, passphrases, and key retrieval links out of logs, diagnostics, and commits. Preserve existing secret zeroization and editor tempfile cleanup. File scrubbing is best effort. On Unix, preserve `0600` for new plaintext outputs and cache files, and `0700` for ssh-vault cache directories.
- Report suspected vulnerabilities privately using [SECURITY.md](SECURITY.md).

## Project Structure

`src/bin/ssh-vault.rs` starts the CLI, `src/cli/` handles commands, and `src/lib.rs` exposes the library modules. `src/vault/` owns parsing, key lookup, and I/O. `src/vault/ssh/` implements RSA and Ed25519 vaults using `src/vault/crypto/`. Fixtures live in `test_data/` and CI lives in `.github/workflows/`.

## Build, Test, and Run

Use stable Rust from the repository root.

- `cargo build --locked` builds with the checked-in lockfile.
- `cargo run -- --help` shows CLI commands and options.
- `just test` runs formatting checks, Clippy, and `cargo test`. CI also runs `cargo check`.
- Run `cargo audit` and `cargo deny --locked check advisories` after dependency changes.

## Coding Style

Use Rust 2024, rustfmt defaults (four spaces), `snake_case` for functions and modules, and `UpperCamelCase` for types. Follow `Cargo.toml`'s strict Clippy settings. Return `Result` for invalid inputs and provide context without exposing secret values.

## Testing

Place `test_*` cases in local `#[cfg(test)]` modules and use synthetic secrets. For affected paths, test malformed or tampered vaults, wrong keys, and I/O failures. Assert rejection and check for unintended plaintext output or changes to existing files. CI tests Linux, macOS, and Windows and collects branch coverage with `grcov`.

Keep the [frozen fixtures](test_data/regression/README.md) unchanged. Run `cargo test --locked regression_` to verify that RSA and Ed25519 vaults from ssh-vault 1.3.0 still decrypt to the original plaintext.

## Commits and Pull Requests

Keep diffs focused. Use plain imperative subjects without prefixes, such as `Update vault dependencies`. Target `develop`, complete the [PR checklist](.github/PULL_REQUEST_TEMPLATE.md), and record security impact, validation, and related issues.
