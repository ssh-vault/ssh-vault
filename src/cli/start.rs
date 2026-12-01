use crate::cli::{actions::Action, commands, dispatcher};
use anyhow::Result;

/// Start the CLI
///
/// # Errors
///
/// Returns an error if argument parsing or dispatching fails.
pub fn start() -> Result<Action> {
    let cmd = commands::new();
    let matches = cmd.get_matches();
    let action = dispatcher::dispatch(&matches)?;
    Ok(action)
}

/// Start the CLI and return its public-key refresh flag separately so the
/// existing `Action` enum stays source compatible.
///
/// # Errors
///
/// Returns an error if argument parsing or dispatching fails.
pub fn start_with_refresh() -> Result<(Action, bool)> {
    let cmd = commands::new();
    let matches = cmd.get_matches();
    dispatcher::dispatch_with_refresh(&matches)
}
