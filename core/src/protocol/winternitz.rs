use crate::actor::WinternitzDerivationPath;
use crate::config::protocol::ProtocolParamset;
use bitcoin::Witness;
use eyre::{Context, Result};

/// Parses a witness digit using Bitcoin Script's numeric semantics and applies the
/// same upper bound as the on-chain Winternitz verifier.
fn parse_winternitz_digit(digit: &[u8], max_digit: u8) -> Result<u8> {
    let parsed = bitcoin::script::read_scriptint_non_minimal(digit)
        .wrap_err("Failed to parse Winternitz digit as Bitcoin script integer")?;
    if parsed < 0 {
        return Err(eyre::eyre!("Winternitz digit cannot be negative: {parsed}"));
    }

    Ok(std::cmp::min(parsed, i64::from(max_digit)) as u8)
}

pub fn extract_winternitz_commits(
    witness: Witness,
    wt_derive_paths: &[WinternitzDerivationPath],
    paramset: &'static ProtocolParamset,
) -> Result<Vec<Vec<u8>>> {
    if paramset.winternitz_log_d != 4 {
        return Err(eyre::eyre!("Only winternitz_log_d = 4 is supported"));
    }
    let digit_base = 1u8
        .checked_shl(paramset.winternitz_log_d)
        .ok_or_else(|| eyre::eyre!("Winternitz digit base overflow"))?;
    let expected_max_digit = digit_base - 1;

    let mut commits = Vec::new();
    let mut cur_witness_iter = witness.into_iter().skip(1);

    for wt_path in wt_derive_paths.iter().rev() {
        let wt_params = wt_path.get_params(paramset);
        let actual_max_digit =
            u8::try_from(wt_params.max_digit()).wrap_err("Failed to convert max digit to u8")?;
        if actual_max_digit != expected_max_digit {
            return Err(eyre::eyre!(
                "Winternitz path log2_base must match paramset winternitz_log_d: max_digit={actual_max_digit}, expected_max_digit={expected_max_digit}"
            ));
        }

        let message_digits =
            (wt_params.message_byte_len() * 8).div_ceil(paramset.winternitz_log_d) as usize;
        let checksum_digits = wt_params.total_digit_len() as usize - message_digits;

        let mut elements: Vec<&[u8]> = cur_witness_iter
            .by_ref()
            .skip(1)
            .step_by(2)
            .take(message_digits)
            .collect();
        elements.reverse();
        cur_witness_iter.by_ref().nth(checksum_digits * 2 - 1);

        let (digit_pairs, _) = elements.as_chunks::<2>();
        commits.push(
            digit_pairs
                .iter()
                .map(|[first, second]| {
                    let first_digit = parse_winternitz_digit(first, expected_max_digit)?;
                    let second_digit = parse_winternitz_digit(second, expected_max_digit)?;

                    Ok(second_digit * digit_base + first_digit)
                })
                .collect::<Result<Vec<_>>>()?,
        );
    }

    commits.reverse();
    Ok(commits)
}

pub fn extract_winternitz_commits_with_sigs(
    witness: Witness,
    wt_derive_paths: &[WinternitzDerivationPath],
    paramset: &'static ProtocolParamset,
) -> Result<Vec<Vec<Vec<u8>>>> {
    if paramset.winternitz_log_d != 4 {
        return Err(eyre::eyre!("Only winternitz_log_d = 4 is supported"));
    }

    let mut commits_with_sig = Vec::new();
    let mut cur_witness_iter = witness.into_iter().skip(1);

    for wt_path in wt_derive_paths.iter().rev() {
        let wt_params = wt_path.get_params(paramset);
        let message_digits =
            (wt_params.message_byte_len() * 8).div_ceil(paramset.winternitz_log_d) as usize;
        let checksum_digits = wt_params.total_digit_len() as usize - message_digits;

        commits_with_sig.push(
            cur_witness_iter
                .by_ref()
                .take((message_digits + checksum_digits) * 2)
                .map(|x| x.to_vec())
                .collect(),
        );
    }

    Ok(commits_with_sig)
}

#[cfg(test)]
mod tests {
    use super::parse_winternitz_digit;

    #[test]
    fn parses_winternitz_digits_like_bitcoin_script() {
        assert_eq!(parse_winternitz_digit(&[0x0f], 15).unwrap(), 15);
        assert_eq!(parse_winternitz_digit(&[0x00, 0x01], 15).unwrap(), 15);
        assert_eq!(parse_winternitz_digit(&[0x00, 0x01, 0x00], 15).unwrap(), 15);
        assert!(parse_winternitz_digit(&[0x81], 15).is_err());
        assert!(parse_winternitz_digit(&[0; 5], 15).is_err());
    }
}
