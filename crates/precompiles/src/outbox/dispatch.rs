//! ABI dispatch for the [`RollupOutbox`] precompile.

use alloy_primitives::{Address, B256, U256};
use data_precompiles::{
    charge_input_cost, dispatch,
    dispatch::typed::{
        metadata as typed_metadata, mutate as typed_mutate, mutate_void as typed_mutate_void,
        view as typed_view,
    },
    storage::Handler,
};
use data_rollup_contracts::IRollupOutbox;
use revm::precompile::PrecompileResult;
use rollup_primitives::constants::{MAX_WITHDRAWAL_GAS_LIMIT, ROLLUP_CONFIG_ADDRESS};

use crate::{
    RollupPrecompileError,
    dispatch::metadata,
    ecies::{AUTHENTICATED_WITHDRAWAL_ENCRYPTED_SIZE, COMPRESSED_PUBLIC_KEY_SIZE},
    l1_storage::{L1State, L1StorageReader},
};

use super::{MAX_CALLBACK_DATA_SIZE, RollupOutbox, WITHDRAWAL_BASE_GAS};

impl RollupOutbox {
    pub(crate) fn call_with_transaction<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        calldata: &[u8],
        msg_sender: Address,
        tx_hash: B256,
        fee_payer: Address,
    ) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(calldata, |call| match call {
            IRollupOutbox::IRollupOutboxCalls {
                config(_) => metadata::<IRollupOutbox::configCall>(|| Ok(ROLLUP_CONFIG_ADDRESS)),
                dataGasRate(_) => metadata::<IRollupOutbox::dataGasRateCall>(|| self.data_gas_rate.read()),
                maxWithdrawalsPerBlock(_) => metadata::<IRollupOutbox::maxWithdrawalsPerBlockCall>(|| self.max_withdrawals_per_block.read()),
                lastBatch(_) => metadata::<IRollupOutbox::lastBatchCall>(|| self.last_batch()),
                lastFinalizedTimestamp(_) => metadata::<IRollupOutbox::lastFinalizedTimestampCall>(|| self.last_finalized_timestamp.read()),
                nextWithdrawalIndex(_) => metadata::<IRollupOutbox::nextWithdrawalIndexCall>(|| self.next_withdrawal_index.read()),
                lastFallbackNonce(_) => metadata::<IRollupOutbox::lastFallbackNonceCall>(|| self.last_fallback_nonce.read()),
                pendingWithdrawalsCount(_) => typed_metadata::<IRollupOutbox::pendingWithdrawalsCountCall, _>(|| {
                    self.pending_withdrawals_count(l1, msg_sender)
                }),
                getPendingWithdrawals(_) => typed_metadata::<IRollupOutbox::getPendingWithdrawalsCall, _>(|| {
                    self.get_pending_withdrawals(l1, msg_sender)
                }),
                calculateWithdrawalFee(call) => typed_view::<_, RollupPrecompileError>(call, |call| self.calculate_withdrawal_fee(call.gasLimit)),
                MAX_CALLBACK_DATA_SIZE(_) => metadata::<IRollupOutbox::MAX_CALLBACK_DATA_SIZECall>(|| Ok(U256::from(MAX_CALLBACK_DATA_SIZE))),
                MAX_WITHDRAWAL_GAS_LIMIT(_) => metadata::<IRollupOutbox::MAX_WITHDRAWAL_GAS_LIMITCall>(|| Ok(MAX_WITHDRAWAL_GAS_LIMIT)),
                WITHDRAWAL_BASE_GAS(_) => metadata::<IRollupOutbox::WITHDRAWAL_BASE_GASCall>(|| Ok(WITHDRAWAL_BASE_GAS)),
                REVEAL_TO_KEY_LENGTH(_) => metadata::<IRollupOutbox::REVEAL_TO_KEY_LENGTHCall>(|| Ok(U256::from(COMPRESSED_PUBLIC_KEY_SIZE))),
                AUTHENTICATED_WITHDRAWAL_CIPHERTEXT_LENGTH(_) => metadata::<IRollupOutbox::AUTHENTICATED_WITHDRAWAL_CIPHERTEXT_LENGTHCall>(|| Ok(U256::from(AUTHENTICATED_WITHDRAWAL_ENCRYPTED_SIZE))),
                setDataGasRate(call) => typed_mutate_void::<_, RollupPrecompileError>(call, msg_sender, |sender, call| self.set_data_gas_rate(l1, sender, call)),
                setMaxWithdrawalsPerBlock(call) => typed_mutate_void::<_, RollupPrecompileError>(call, msg_sender, |sender, call| self.set_max_withdrawals_per_block(l1, sender, call)),
                requestWithdrawal(call) => typed_mutate_void::<_, RollupPrecompileError>(call, msg_sender, |sender, call| {
                    self.request_withdrawal(l1, sender, fee_payer, tx_hash, call)
                }),
                enqueueDepositBounceBack(call) => typed_mutate_void::<_, RollupPrecompileError>(call, msg_sender, |sender, call| self.enqueue_deposit_bounce_back(sender, call)),
                consumeFallbackRecipient(call) => typed_mutate::<_, RollupPrecompileError>(call, msg_sender, |sender, call| self.consume_fallback_recipient(sender, call.fallbackNonce)),
                finalizeWithdrawalBatch(call) => typed_mutate::<_, RollupPrecompileError>(call, msg_sender, |sender, call| self.finalize_withdrawal_batch(l1, sender, call)),
            }
        })
    }
}
