# ssh-vault 🌰

[![Test & Build](https://github.com/ssh-vault/ssh-vault/actions/workflows/build.yml/badge.svg)](https://github.com/ssh-vault/ssh-vault/actions/workflows/build.yml)
[![Security Audit](https://github.com/ssh-vault/ssh-vault/actions/workflows/security-audit.yml/badge.svg)](https://github.com/ssh-vault/ssh-vault/actions/workflows/security-audit.yml)
[![codecov](https://codecov.io/gh/ssh-vault/ssh-vault/graph/badge.svg?token=cWvIQCym2l)](https://codecov.io/gh/ssh-vault/ssh-vault)
[![crates.io](https://img.shields.io/crates/v/ssh-vault.svg)](https://crates.io/crates/ssh-vault)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

encrypt/decrypt using ssh keys

### Documentation

https://ssh-vault.com

> The legacy SSH RSA keys with header `-----BEGIN RSA PRIVATE KEY-----` are not any more supported, convert your key to new format with:

    ssh-keygen -p -f <path/to/your/private.key>

### Usage

    $ ssh-vault -h


```txt
encrypt/decrypt using ssh keys

Usage: ssh-vault [COMMAND]

Commands:
  create       Create a new vault [aliases: c]
  edit         Edit an existing vault [aliases: e]
  fingerprint  Print the fingerprint of a public ssh key [aliases: f]
  view         View an existing vault [aliases: v]
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version

```

Examples:


Create a vault:


```sh
$ echo "secret" | ssh-vault create -u <github.com/user>
```

View a vault:

```sh
echo "SSH-VAULT..."| ssh-vault view
```

Share a secret:

```sh
$ echo "secret" | ssh-vault create -u new
```

Remote public and private key URLs must use HTTPS. Public keys fetched with
`-u` are cached under `~/.ssh/vault/keys/` for offline use. Entries younger than
30 days are used without a request. Older entries trigger an HTTPS refresh; if
that request fails, the existing key is used. Use `--refresh` with `create -u`
or `fingerprint -u` to force an HTTPS request and replace the cached public key.
If a forced refresh fails, the command fails rather than using a cached key.
The dynamic `-u new` endpoint is always fetched and never cached.

Private keys fetched with `view -k <HTTPS URL>` or `edit -k <HTTPS URL>` are
cached for repeated use, including after the retrieval URL expires. These
cache files contain private key material; protect them and remove them manually
when no longer needed. On Unix, ssh-vault uses owner-only permissions (`0600`
for files and `0700` for its cache directories). A cached public key can be
outdated after its owner rotates or revokes a key, so use `--refresh` before
encrypting when the current recipient key matters.

Actual HTTPS requests send `Cache-Control: no-cache, no-store` to ask compliant
intermediaries to revalidate and avoid storage. An intermediary that ignores
this directive may still serve stale content.


## Installation

### Mac OS
    brew install ssh-vault

### Using Cargo

    $ cargo install ssh-vault

## Development Notes

`ssh-vault` uses `rand 0.10` for application-owned randomness.

The `rsa` / `ssh-key` stack now shares the same `rand_core 0.10` types.
RSA encryption uses the cryptographic generator from `rand::rng()`.

## Issues

Please feel free to raise any issue, feature requirement or a simple comment [here](https://github.com/ssh-vault/ssh-vault/issues).
