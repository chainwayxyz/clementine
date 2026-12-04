//! Shared environment-variable parsing helpers.

use clementine_errors::BridgeError;
use std::str::FromStr;

/// Reads and parses a required environment variable.
pub fn read_required<T>(name: &'static str) -> Result<T, BridgeError>
where
    T: FromStr,
    T::Err: std::fmt::Debug,
{
    std::env::var(name)
        .map_err(|error| BridgeError::EnvVarNotSet(error, name))?
        .parse()
        .map_err(|error| BridgeError::EnvVarMalformed(name, format!("{error:?}")))
}

/// Reads and parses an optional environment variable without hiding malformed values.
pub fn read_optional<T>(name: &'static str) -> Result<Option<T>, BridgeError>
where
    T: FromStr,
    T::Err: std::fmt::Debug,
{
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .map(Some)
            .map_err(|error| BridgeError::EnvVarMalformed(name, format!("{error:?}"))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(BridgeError::EnvVarNotSet(error, name)),
    }
}

/// Reads an optional boolean accepting the configuration's `true`/`false` and `1`/`0` forms.
pub fn read_optional_bool(name: &'static str) -> Result<Option<bool>, BridgeError> {
    let Some(value) = read_optional::<String>(name)? else {
        return Ok(None);
    };

    match value.as_str() {
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        _ => Err(BridgeError::EnvVarMalformed(
            name,
            "expected true/false or 1/0".to_string(),
        )),
    }
}
