//! Operator confirmation prompts for destructive maintenance actions.

use dialoguer::Confirm;
use crate::core::error::{CfmsError, Result};
use crate::ui::OutputFormat;

/// Require interactive confirmation unless `yes` (`--yes`) was supplied.
///
/// Always refuses interactive prompts in [`OutputFormat::Json`] mode unless `yes` is true.
pub fn confirm_or_abort(prompt: &str, yes: bool, format: OutputFormat) -> Result<()> {
    if yes {
        return Ok(());
    }
    if format == OutputFormat::Json {
        return Err(CfmsError::InvalidArgument(
            "Refusing interactive confirmation in JSON output mode; pass --yes to confirm"
                .to_string(),
        ));
    }
    if !console::Term::stderr().is_term() && !console::Term::stdout().is_term() {
        return Err(CfmsError::InvalidArgument(
            "Interactive confirmation requires a TTY; pass --yes to confirm non-interactively"
                .to_string(),
        ));
    }
    let confirmed = Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()
        .map_err(|e| CfmsError::Io(e.into()))?;

    if confirmed {
        Ok(())
    } else {
        Err(CfmsError::OperationAborted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_or_abort_rejects_json_mode_without_yes() {
        let err = confirm_or_abort("Proceed?", false, OutputFormat::Json).unwrap_err();
        assert!(matches!(err, CfmsError::InvalidArgument(_)));
        assert!(confirm_or_abort("Proceed?", true, OutputFormat::Json).is_ok());
    }
}
