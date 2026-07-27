//! Rollup-native precompiles and shared execution for Data precompiles on a Rollup.
//!
//! All implementations use ordinary EVM storage. The Rollup EVM installs an anchored database below
//! the revm journal, so DataToken and Rollup fee-manager code transparently observe
//! finalized Data policy state. Rollup admission, delegate-call, fixed-gas, and privacy rules remain
//! outside the forwarded business logic.
//!
//! This crate is `no_std` compatible so these precompiles can run inside the
//! SP1 prover guest (RISC-V) as well as in the rollup node.
//!
//! ## Crypto precompiles
//!
//! - **Chaum-Pedersen Verify** ([`chaum_pedersen`]) — verifies DLOG equality proofs
//!   for ECDH shared secret derivation.
//! - **AES-256-GCM Decrypt** ([`aes_gcm`]) — decrypts ECIES ciphertext and verifies
//!   the GCM authentication tag.
//! - **ECIES** ([`ecies`]) — sequencer-side ECIES decryption logic.
//!
//! ## Policy/token precompiles
//!
//! - **Rollup Inbox** ([`inbox`]) — advances Data state and processes the deposit queue.
//! - **Rollup DataToken** ([`token_rules`]) — upstream DataToken with rollup call rules.

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(clippy::too_many_arguments)]

extern crate alloc;
extern crate self as data_precompiles;

pub mod error;
pub use error::{
    DataPrecompileError, EncodePrecompileResult, IntoPrecompileResult, Result,
    RollupPrecompileError, RollupResult,
};

pub mod aes_gcm;
pub mod chaum_pedersen;
pub mod ecies;
pub mod outbox;

pub mod dispatch;
pub use dispatch::*;

mod execution;
pub use execution::RollupPrecompileEnv;
pub mod data_state;
pub mod inbox;
pub mod l1_storage;
pub mod rollup_fee_manager;
pub mod storage;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_util;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
pub mod token;
pub mod token_factory;
pub mod token_rules;
#[cfg(feature = "std")]
pub mod tx_context;

pub use aes_gcm::{AES_GCM_DECRYPT_ADDRESS, AesGcmDecrypt};
pub use chaum_pedersen::{CHAUM_PEDERSEN_VERIFY_ADDRESS, ChaumPedersenVerify};
pub use data_rollup_contracts::precompiles::DATA_TOKEN_FACTORY_ADDRESS;
pub use data_state::DataState;
pub use inbox::{ADVANCE_DATA_SELECTOR, RollupInbox};
pub use l1_storage::{L1State, L1StateError, L1StorageReader};
pub use outbox::RollupOutbox;
pub use rollup_fee_manager::{ROLLUP_FEE_MANAGER_ADDRESS, RollupFeeManager};
pub use rollup_primitives::constants::ROLLUP_TOKEN_ADDRESS as DATA_USD_ADDRESS;
pub use token::{DataToken, is_data_token_prefix};
pub use token_factory::DataTokenFactory;

use alloy_evm::precompiles::DynPrecompile;
use alloy_primitives::Address;
use revm::precompile::PrecompileResult;

/// Creates the rollup-native fee manager precompile.
pub fn create_rollup_fee_manager_precompile(env: &RollupPrecompileEnv) -> DynPrecompile {
    execution::create_precompile(
        "RollupFeeManager",
        env,
        execution::NoCallRules,
        |data, caller| RollupFeeManager::new().call(data, caller),
    )
}

/// Creates the native RollupOutbox over ordinary Rollup storage and direct finalized portal reads.
#[cfg(feature = "std")]
pub fn create_outbox_precompile<P>(l1: L1State<P>, env: &RollupPrecompileEnv) -> DynPrecompile
where
    P: L1StorageReader,
{
    execution::create_precompile(
        "RollupOutbox",
        env,
        execution::NoCallRules,
        move |data, caller| {
            let (tx_hash, fee_payer) =
                tx_context::current_transaction().unwrap_or((Default::default(), caller));
            RollupOutbox::new().call_with_transaction(&l1, data, caller, tx_hash, fee_payer)
        },
    )
}

/// Creates upstream DataToken execution with rollup rules and adapter-backed L1 policy reads.
pub fn create_token_precompile<P>(
    address: Address,
    env: &RollupPrecompileEnv,
    l1: L1State<P>,
) -> DynPrecompile
where
    P: L1StorageReader,
{
    execution::create_precompile(
        "DataToken",
        env,
        token_rules::DataTokenRules::new(l1),
        move |data, caller| DataToken::from_address_unchecked(address).call(data, caller),
    )
}

/// Creates the rollup-local DataTokenFactory precompile.
pub fn create_token_factory_precompile(env: &RollupPrecompileEnv) -> DynPrecompile {
    execution::create_precompile(
        "DataTokenFactory",
        env,
        execution::NoCallRules,
        |data, caller| DataTokenFactory::new().call(data, caller),
    )
}

/// Trait implemented by all Data precompile contract types.
pub trait Precompile {
    /// Dispatches an EVM call to this precompile.
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult;
}

/// Input per word cost. It covers ABI decoding and cloning of input into call data.
///
/// Being careful and pricing it twice as COPY_COST to mitigate different ABI decodings.
pub const INPUT_PER_WORD_COST: u64 = 6;

/// Gas cost for `ecrecover` signature verification.
pub const ECRECOVER_GAS: u64 = 3_000;

/// Returns the gas cost for decoding calldata of the given length, rounded up to word boundaries.
#[inline]
pub fn input_cost(calldata_len: usize) -> u64 {
    calldata_len
        .div_ceil(32)
        .saturating_mul(INPUT_PER_WORD_COST as usize) as u64
}

alloy_sol_types::sol! {
    error DelegateCallNotAllowed();
}
