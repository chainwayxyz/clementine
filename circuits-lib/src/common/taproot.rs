use bitcoin::Script;

pub fn p2tr_script_pubkey_tweaked_key(script_pubkey: &Script) -> Option<[u8; 32]> {
    if !script_pubkey.is_p2tr() {
        return None;
    }

    script_pubkey.as_bytes()[2..34].try_into().ok()
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;

    use super::p2tr_script_pubkey_tweaked_key;

    #[test]
    fn extracts_tweaked_key_from_p2tr_script_pubkey() {
        let tweaked_key = [42; 32];
        let mut script = Vec::with_capacity(34);
        script.push(0x51);
        script.push(0x20);
        script.extend_from_slice(&tweaked_key);

        assert_eq!(
            p2tr_script_pubkey_tweaked_key(&ScriptBuf::from_bytes(script)),
            Some(tweaked_key)
        );
    }

    #[test]
    fn rejects_non_p2tr_script_pubkey() {
        assert_eq!(p2tr_script_pubkey_tweaked_key(&ScriptBuf::new()), None);
    }
}
