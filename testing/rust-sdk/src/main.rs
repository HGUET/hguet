//! Independent Solana SDK wire differential; no execution simulator.
#[path = "../../rust-runtime/src/acceptance.rs"]
mod acceptance;
#[path = "../../rust-runtime/src/cli_fixture.rs"]
mod cli_fixture;
#[path = "../../rust-runtime/src/differential.rs"]
mod differential;
use cli_fixture::{digest, eq, invoke, require, require_isolated_network, Result};
use std::path::Path;

use solana_keypair::Keypair;
use solana_message::VersionedMessage;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

const SDK_VERSIONS: &str = "solana-message 4.6.0; solana-transaction 4.3.0";

// Test-only deterministic keys; the two SDK crates use different Signer
// versions. Keep the SDK message serializer and verify the assembled result.
fn sign_fixture(message: VersionedMessage, signers: &[&Keypair]) -> Result<VersionedTransaction> {
    let count = usize::from(message.header().num_required_signatures);
    let keys = message
        .static_account_keys()
        .get(..count)
        .ok_or("missing required keys")?;
    require(
        count > 0 && count == signers.len(),
        "wrong fixture signature count",
    )?;
    let bytes = wincode::serialize(&message)?;
    let signatures = keys
        .iter()
        .map(|key| {
            let mut matched = signers.iter().filter(|signer| signer.pubkey() == *key);
            let signer = matched.next().ok_or("missing fixture signer")?;
            require(matched.next().is_none(), "duplicate fixture signer")?;
            Ok(signer.try_sign_message(&bytes)?)
        })
        .collect::<Result<Vec<_>>>()?;
    let transaction = VersionedTransaction {
        signatures,
        message,
    };
    transaction.verify_and_hash_message()?;
    Ok(transaction)
}

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [binary, output, parent_netns] = args.as_slice() else {
        return Err("usage: hguet-sdk-wire BINARY EVIDENCE PARENT_NETNS".into());
    };
    require_isolated_network(parent_netns)?;
    differential::run(
        &Path::new(binary).canonicalize()?,
        Path::new(output),
        SDK_VERSIONS,
        sign_fixture,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_instruction::{AccountMeta, Instruction};
    use solana_message::Message;

    #[test]
    fn signs_in_message_order_and_rejects_mismatched_signers() -> Result<()> {
        let payer = Keypair::new_from_array([11; 32]);
        let second = Keypair::new_from_array([12; 32]);
        let outsider = Keypair::new_from_array([13; 32]);
        let message = VersionedMessage::Legacy(Message::new(
            &[Instruction {
                program_id: solana_address::Address::new_from_array([14; 32]),
                accounts: vec![AccountMeta::new_readonly(second.pubkey(), true)],
                data: vec![0],
            }],
            Some(&payer.pubkey()),
        ));

        let original = sign_fixture(message.clone(), &[&payer, &second])?;
        let reversed = sign_fixture(message.clone(), &[&second, &payer])?;
        assert_eq!(original, reversed);
        assert!(sign_fixture(message.clone(), &[&payer]).is_err());
        assert!(sign_fixture(message.clone(), &[&payer, &payer]).is_err());
        assert!(sign_fixture(message, &[&payer, &outsider]).is_err());
        Ok(())
    }
}
