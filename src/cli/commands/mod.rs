pub mod create;
pub mod edit;
pub mod fingerprint;
pub mod view;

use clap::{
    ColorChoice, Command,
    builder::styling::{AnsiColor, Effects, Styles},
};

use std::env;

pub fn new() -> Command {
    let styles = Styles::styled()
        .header(AnsiColor::Yellow.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Blue.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Green.on_default());

    Command::new("ssh-vault")
        .about("encrypt/decrypt using ssh keys")
        .arg_required_else_help(true)
        .version(env!("CARGO_PKG_VERSION"))
        .long_version(env!("SSH_VAULT_LONG_VERSION"))
        .color(ColorChoice::Auto)
        .styles(styles)
        .subcommand(create::subcommand_create())
        .subcommand(edit::subcommand_edit())
        .subcommand(fingerprint::subcommand_fingerprint())
        .subcommand(view::subcommand_view())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let command = new();

        assert_eq!(command.get_name(), "ssh-vault");
        if let Some(about) = command.get_about() {
            assert_eq!(about.to_string(), "encrypt/decrypt using ssh keys");
        }
        if let Some(version) = command.get_version() {
            assert_eq!(version.to_string(), env!("CARGO_PKG_VERSION"));
        }
    }

    #[test]
    fn test_version_flags() -> Result<(), &'static str> {
        for (flag, expected) in [
            ("-V", env!("CARGO_PKG_VERSION")),
            ("--version", env!("SSH_VAULT_LONG_VERSION")),
        ] {
            let error = new()
                .try_get_matches_from(["ssh-vault", flag])
                .err()
                .ok_or("version flag should exit after printing")?;
            assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
            assert_eq!(error.to_string(), format!("ssh-vault {expected}\n"));
        }
        Ok(())
    }
}
