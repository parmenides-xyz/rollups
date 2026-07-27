//! ABI dispatch for the [`RollupInbox`] precompile.

use alloy_primitives::{Address, Bytes};
use data_precompiles::{
    EncodePrecompileResult, charge_input_cost, dispatch, dispatch::typed, storage::Handler, view,
};
use data_rollup_contracts::IRollupInbox;
use revm::precompile::PrecompileResult;
use rollup_primitives::constants::{DATA_STATE_ADDRESS, ROLLUP_CONFIG_ADDRESS};

use super::RollupInbox;
use crate::{
    RollupPrecompileError,
    l1_storage::{L1State, L1StorageReader},
};

impl RollupInbox {
    /// Dispatch an Inbox ABI call using execution-local L1 state.
    pub(crate) fn call<P>(
        &mut self,
        l1: &L1State<P>,
        calldata: &[u8],
        msg_sender: Address,
    ) -> PrecompileResult
    where
        P: L1StorageReader,
    {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(
            calldata,
            |call| match call {
                IRollupInbox::IRollupInboxCalls {
                    processedDepositQueueHash(call) => {
                        view(call, |_| self.processed_deposit_queue_hash.read())
                    },
                    processedDepositNumber(call) => {
                        view(call, |_| self.processed_deposit_number.read())
                    },
                    dataPortal(call) => view(call, |_| Ok(l1.portal())),
                    dataState(call) => view(call, |_| Ok(DATA_STATE_ADDRESS)),
                    config(call) => view(call, |_| Ok(ROLLUP_CONFIG_ADDRESS)),
                    refunds(call) => view(call, |call| {
                        self.withdrawal_bounce_backs[call.token][call.owner].read()
                    }),
                    claimRefund(call) => typed::mutate::<_, RollupPrecompileError>(call, msg_sender, |caller, call| {
                        self.claim_refund(caller, call.token)
                    }),
                    advanceData(call) => {
                        if self.storage.is_static() {
                            Ok(self.storage.revert_output(Bytes::new()))
                        } else {
                            self.advance_data(l1, l1.portal(), msg_sender, call)
                                .encode_precompile_result(0, 0, |()| Bytes::new())
                        }
                    },
                }
            },
        )
    }
}
