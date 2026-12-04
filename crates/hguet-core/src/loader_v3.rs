//! Offline Loader-v3 account-data parsing. No account owner, PDA, executable
//! status, ledger inclusion or program behavior is authenticated by this module.
//! Layout: solana-loader-v3-interface 9.0.0, UpgradeableLoaderState.

use serde::Serialize;

const PROGRAM_BYTES: usize = 36;
const PROGRAMDATA_METADATA_BYTES: usize = 45;
const MAX_ACCOUNT_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderParseError {
    InvalidProgram,
    InvalidProgramData,
    InvalidAuthorityOption,
    TooLarge,
    MissingPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeableProgram {
    pub program_data_address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeableProgramData {
    pub deployment_slot: u64,
    pub upgrade_authority: Option<String>,
    /// Hash of the entire allocated account payload, including any padding.
    /// Not an ELF validity check or proof of the deployed executable's identity.
    pub allocated_payload_sha256: String,
    pub allocated_payload_bytes: usize,
}

pub fn parse_program_account(data: &[u8]) -> Result<UpgradeableProgram, LoaderParseError> {
    if data.len() != PROGRAM_BYTES || data[..4] != 2u32.to_le_bytes() {
        return Err(LoaderParseError::InvalidProgram);
    }
    Ok(UpgradeableProgram {
        program_data_address: bs58::encode(&data[4..]).into_string(),
    })
}

pub fn parse_programdata_account(data: &[u8]) -> Result<UpgradeableProgramData, LoaderParseError> {
    if data.len() > MAX_ACCOUNT_BYTES {
        return Err(LoaderParseError::TooLarge);
    }
    if data.len() < PROGRAMDATA_METADATA_BYTES || data[..4] != 3u32.to_le_bytes() {
        return Err(LoaderParseError::InvalidProgramData);
    }
    let deployment_slot = u64::from_le_bytes(
        data[4..12]
            .try_into()
            .map_err(|_| LoaderParseError::InvalidProgramData)?,
    );
    let upgrade_authority = match data[12] {
        0 => None,
        1 => Some(bs58::encode(&data[13..45]).into_string()),
        _ => return Err(LoaderParseError::InvalidAuthorityOption),
    };
    // Loader-v3 always reserves 45 bytes, even when authority is None.
    let payload = &data[PROGRAMDATA_METADATA_BYTES..];
    if payload.is_empty() {
        return Err(LoaderParseError::MissingPayload);
    }
    Ok(UpgradeableProgramData {
        deployment_slot,
        upgrade_authority,
        allocated_payload_sha256: crate::sha256_hex(payload),
        allocated_payload_bytes: payload.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(authority_option: u8, reserved: u8) -> Vec<u8> {
        let mut data = vec![0; 45];
        data[..4].copy_from_slice(&3u32.to_le_bytes());
        data[4..12].copy_from_slice(&123u64.to_le_bytes());
        data[12] = authority_option;
        data[13..45].fill(reserved);
        data.extend_from_slice(b"\x7fELF\0\0");
        data
    }

    #[test]
    fn program_address() {
        let mut data = 2u32.to_le_bytes().to_vec();
        data.extend_from_slice(&[7; 32]);
        assert_eq!(
            parse_program_account(&data).unwrap().program_data_address,
            bs58::encode([7; 32]).into_string()
        );
        assert!(parse_program_account(&data[..35]).is_err());
    }

    #[test]
    fn fixed_offset_even_when_authority_revoked() {
        let mutable = parse_programdata_account(&account(1, 7)).unwrap();
        let immutable = parse_programdata_account(&account(0, 9)).unwrap();
        assert_eq!(mutable.deployment_slot, 123);
        assert_eq!(
            mutable.upgrade_authority,
            Some(bs58::encode([7; 32]).into_string())
        );
        assert_eq!(immutable.upgrade_authority, None);
        assert_eq!(
            mutable.allocated_payload_sha256,
            immutable.allocated_payload_sha256
        );
        assert_eq!(immutable.allocated_payload_bytes, 6);
    }

    #[test]
    fn malformed_and_oversized_accounts() {
        let data = account(0, 0);
        for len in 0..45 {
            assert!(parse_programdata_account(&data[..len]).is_err());
        }
        assert_eq!(
            parse_programdata_account(&data[..45]),
            Err(LoaderParseError::MissingPayload)
        );
        assert_eq!(
            parse_programdata_account(&account(2, 0)),
            Err(LoaderParseError::InvalidAuthorityOption)
        );
        assert_eq!(
            parse_programdata_account(&vec![0; MAX_ACCOUNT_BYTES + 1]),
            Err(LoaderParseError::TooLarge)
        );
    }
}
