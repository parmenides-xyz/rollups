//! Rollup protocol constants shared between host and guest.

use alloy_primitives::{Address, B256, U256, address};

/// Sentinel value for empty withdrawal queue slots.
pub const EMPTY_SENTINEL: B256 = B256::new([0xff; 32]);

/// Sentinel emitted as `BatchSubmitted.withdrawalQueueIndex` when a batch carried no
/// withdrawals and therefore consumed no queue index (`NO_QUEUE_INDEX` in Solidity).
pub const NO_QUEUE_INDEX: U256 = U256::MAX;

/// Maximum callback gas a withdrawal may request.
pub const MAX_WITHDRAWAL_GAS_LIMIT: u64 = 10_000_000;

/// Maximum RLP-encoded block size.
///
/// Follows EIP-7934's `MAX_BLOCK_SIZE - SAFETY_MARGIN` and matches
/// `reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE`.
pub const MAX_RLP_BLOCK_SIZE: usize = 8_388_608;

/// DataState predeploy address on rollup.
pub const DATA_STATE_ADDRESS: Address = address!("0x1c00000000000000000000000000000000000000");

/// RollupInbox predeploy address on rollup.
pub const ROLLUP_INBOX_ADDRESS: Address = address!("0x1c00000000000000000000000000000000000001");

/// RollupOutbox predeploy address on rollup.
pub const ROLLUP_OUTBOX_ADDRESS: Address = address!("0x1c00000000000000000000000000000000000002");

/// RollupConfig predeploy address on rollup.
pub const ROLLUP_CONFIG_ADDRESS: Address = address!("0x1c00000000000000000000000000000000000003");

/// Protocol-level contract deployers permitted to create contracts on rollups.
pub const CONTRACT_DEPLOYER_ALLOWLIST: &[Address] = &[];

/// RollupTxContext precompile address on rollup.
pub const ROLLUP_TX_CONTEXT_ADDRESS: Address =
    address!("0x1c00000000000000000000000000000000000005");

/// Chaum-Pedersen verification precompile address.
pub const CHAUM_PEDERSEN_VERIFY_ADDRESS: Address =
    address!("0x1C00000000000000000000000000000000000100");

/// AES-GCM decryption precompile address.
pub const AES_GCM_DECRYPT_ADDRESS: Address = address!("0x1C00000000000000000000000000000000000101");

/// Rollup-native fee manager precompile address.
pub const ROLLUP_FEE_MANAGER_ADDRESS: Address =
    address!("0xfeec000000000000000000000000000000000001");

/// Default rollup token address.
pub const ROLLUP_TOKEN_ADDRESS: Address = address!("0x20C0000000000000000000000000000000000000");

/// RollupPortal storage slot 0: `admin` (address).
pub const PORTAL_ADMIN_SLOT: B256 = B256::ZERO;

/// RollupPortal storage slot 3: `currentDepositQueueHash` (bytes32).
pub const PORTAL_CURRENT_DEPOSIT_QUEUE_HASH_SLOT: B256 = B256::with_last_byte(3);

/// RollupPortal storage slot 5: `_encryptionKeys` dynamic array.
pub const PORTAL_ENCRYPTION_KEYS_SLOT: B256 = B256::with_last_byte(5);

/// RollupPortal storage slot 6: `_tokenConfigs` mapping.
pub const PORTAL_TOKEN_CONFIGS_SLOT: B256 = B256::with_last_byte(6);

/// RollupPortal storage slot 19: `isSequencer` (mapping(address => bool)).
pub const PORTAL_IS_SEQUENCER_SLOT: B256 = B256::with_last_byte(19);

/// RollupPortal storage slot immediately following L1's exported `isSequencer` slot:
/// `role` (mapping(address => Role)).
pub const PORTAL_ROLE_SLOT: B256 = B256::with_last_byte(20);

/// RollupPortal slot following `role`: packed account and gateway enforcement booleans.
pub const PORTAL_ENFORCEMENT_MODES_SLOT: B256 = B256::with_last_byte(21);

/// RollupPortal storage slot 22: `maxDataGasRate` (uint128).
pub const PORTAL_MAX_DATA_GAS_RATE_SLOT: B256 = B256::with_last_byte(22);

/// Alias used by consumers reading account allowlist enforcement.
pub const PORTAL_ACCESS_MODE_SLOT: B256 = PORTAL_ENFORCEMENT_MODES_SLOT;

/// Alias used by consumers reading callback gateway enforcement.
pub const PORTAL_GATEWAY_MODE_SLOT: B256 = PORTAL_ENFORCEMENT_MODES_SLOT;

// ---------------------------------------------------------------------------
//  Storage slot constants for the proof system
// ---------------------------------------------------------------------------

/// RollupInbox storage slot 0: `processedDepositQueueHash` (bytes32).
pub const ROLLUP_INBOX_PROCESSED_HASH_SLOT: U256 = U256::ZERO;

pub const ROLLUP_CHAIN_ID_BASE: u64 = 421_700_000;

pub const ROLLUP_CHAIN_ID_RANGE: u64 = 1_002_610_000;

pub const ROLLUP_CHAIN_ID_BASE_TESTNET: u64 = 1_424_310_000;

pub const ROLLUP_CHAIN_ID_RANGE_TESTNET: u64 = 723_173_648;

pub const fn rollup_chain_id(rollup_id: u32) -> u64 {
    ROLLUP_CHAIN_ID_BASE + (rollup_id as u64 % ROLLUP_CHAIN_ID_RANGE)
}

pub const fn rollup_chain_id_testnet(rollup_id: u32) -> u64 {
    ROLLUP_CHAIN_ID_BASE_TESTNET + (rollup_id as u64 % ROLLUP_CHAIN_ID_RANGE_TESTNET)
}
