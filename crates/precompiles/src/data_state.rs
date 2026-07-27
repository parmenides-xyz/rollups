//! Native `DataState` precompile.
//!
//! Replaces the Solidity DataState predeploy at `0x1c00...0000` while
//! preserving the rollup-facing checkpoint and Data storage read ABI.

use alloc::{format, vec::Vec};

use crate::{
    RollupResult,
    l1_storage::{L1State, L1StorageReader},
};
use alloy_consensus::{BlockHeader, Header};
use alloy_evm::precompiles::DynPrecompile;
use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_rlp::Decodable as _;
use alloy_sol_types::{SolCall, SolError};
use data_precompiles::{
    EncodePrecompileResult, charge_input_cost, dispatch, error::DataPrecompileError,
    storage::Handler, view,
};
use data_precompiles_macros::contract;
use data_rollup_contracts::{DataState as DataStateAbi, DataStateError};
use revm::precompile::PrecompileResult;
use rollup_primitives::constants::{
    DATA_STATE_ADDRESS, ROLLUP_CONFIG_ADDRESS, ROLLUP_INBOX_ADDRESS, ROLLUP_OUTBOX_ADDRESS,
};

alloy_sol_types::sol! {
    error Error(string);
    error StaticCallNotAllowed();
}

#[contract(addr = DATA_STATE_ADDRESS)]
pub struct DataState {
    data_block_hash: B256,
    pub(crate) data_block_number: u64,
}

/// Storage slot containing the finalized Data block number in Rollup state.
pub const DATA_BLOCK_NUMBER_SLOT: alloy_primitives::U256 = slots::DATA_BLOCK_NUMBER;

impl DataState {
    /// Creates the direct-call-only `DataState` precompile with checkpoint storage.
    ///
    /// System-only arbitrary L1 storage reads are delegated through `l1` at the stored checkpoint.
    pub fn create<P: L1StorageReader>(
        l1: L1State<P>,
        env: &crate::RollupPrecompileEnv,
    ) -> DynPrecompile {
        crate::execution::create_precompile(
            "DataState",
            env,
            crate::execution::NoCallRules,
            move |data, caller| Self::new().call_with_l1_state(&l1, data, caller),
        )
    }

    /// Initializes the predeploy account code and checkpoint from the genesis Data header.
    pub fn initialize(&mut self, header_rlp: &[u8]) -> data_precompiles::Result<()> {
        self.__initialize()?;
        let mut cursor = header_rlp;
        let header = Header::decode(&mut cursor).map_err(|err| {
            DataPrecompileError::Fatal(format!("invalid Data genesis header RLP: {err}"))
        })?;
        if !cursor.is_empty() {
            return Err(DataPrecompileError::Fatal(
                "invalid Data genesis header RLP: trailing bytes after header".into(),
            ));
        }
        self.write_checkpoint(header_rlp, header.number())?;
        Ok(())
    }

    fn write_checkpoint(
        &mut self,
        header_rlp: &[u8],
        block_number: u64,
    ) -> data_precompiles::Result<B256> {
        let block_hash = keccak256(header_rlp);
        self.data_block_hash.write(block_hash)?;
        self.data_block_number.write(block_number)?;
        Ok(block_hash)
    }

    fn is_system_caller(caller: Address) -> bool {
        matches!(
            caller,
            ROLLUP_INBOX_ADDRESS | ROLLUP_OUTBOX_ADDRESS | ROLLUP_CONFIG_ADDRESS
        )
    }

    fn revert_error<E: SolError>(&self, error: E) -> PrecompileResult {
        Ok(self.storage.revert_output(error.abi_encode().into()))
    }

    fn revert_string(&self, message: &str) -> PrecompileResult {
        Ok(self
            .storage
            .revert_output(Error(message.into()).abi_encode().into()))
    }

    /// Validate and apply a finalized Data checkpoint transition.
    ///
    /// IMPORTANT: this operation only enforces local continuity: the decoded block number must
    /// increment by one and its parent hash must match the previously stored Data hash.
    ///
    /// Canonicality is a separate proof obligation: the batch proof must bind the imported header
    /// hash and state root to the canonical settlement anchor and authenticate every Data storage
    /// read against that exact root.
    ///
    /// This typed operation is shared by the public `finalizeData` ABI and the native Inbox.
    pub(crate) fn finalize_checkpoint<P>(
        &mut self,
        l1: &L1State<P>,
        header_rlp: Bytes,
    ) -> RollupResult<()> {
        let prev_block_hash = self.data_block_hash.read()?;
        let prev_block_number = self.data_block_number.read()?;

        let mut header_cursor = header_rlp.as_ref();
        let header =
            Header::decode(&mut header_cursor).map_err(|_| DataStateError::invalid_rlp_data())?;
        if !header_cursor.is_empty() {
            return Err(DataStateError::invalid_rlp_data().into());
        }
        if header.parent_hash() != prev_block_hash {
            return Err(DataStateError::invalid_parent_hash().into());
        }
        if prev_block_number.checked_add(1) != Some(header.number()) {
            return Err(DataStateError::invalid_block_number().into());
        }

        l1.advance_anchor(prev_block_number, header.number())?;
        let data_block_hash = self.write_checkpoint(&header_rlp, header.number())?;
        self.emit_event(DataStateAbi::DataBlockFinalized {
            blockHash: data_block_hash,
            blockNumber: header.number(),
            stateRoot: header.state_root(),
        })?;
        Ok(())
    }

    fn apply_checkpoint<P>(
        &mut self,
        l1: &L1State<P>,
        sender: Address,
        call: DataStateAbi::finalizeDataCall,
    ) -> PrecompileResult {
        if self.storage.is_static() {
            return self.revert_error(StaticCallNotAllowed {});
        }
        if sender != ROLLUP_INBOX_ADDRESS {
            return self.revert_error(DataStateAbi::OnlyRollupInbox {});
        }

        self.finalize_checkpoint(l1, call.header)
            .encode_precompile_result(0, 0, |()| Bytes::new())
    }

    /// Returns the currently finalized Data block number from Rollup state.
    pub(crate) fn data_block_number(&mut self) -> data_precompiles::Result<u64> {
        self.data_block_number.read()
    }

    /// Returns the currently finalized Data block hash from Rollup state.
    pub(crate) fn data_block_hash(&mut self) -> data_precompiles::Result<B256> {
        self.data_block_hash.read()
    }

    fn read_data_storage_slot<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        sender: Address,
        call: DataStateAbi::readDataStorageSlotCall,
    ) -> PrecompileResult {
        if !Self::is_system_caller(sender) {
            return self
                .revert_string("DataState: only rollup system contracts can read Data state");
        }

        let block_number = match self.data_block_number.read() {
            Ok(number) => number,
            Err(err) => return self.storage.error_result(err),
        };
        let value = l1.read_l1_storage(call.account, call.slot, block_number)?;
        Ok(self.storage.success_output(
            DataStateAbi::readDataStorageSlotCall::abi_encode_returns(&value).into(),
        ))
    }

    fn read_data_storage_slots<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        sender: Address,
        call: DataStateAbi::readDataStorageSlotsCall,
    ) -> PrecompileResult {
        if !Self::is_system_caller(sender) {
            return self
                .revert_string("DataState: only rollup system contracts can read Data state");
        }

        let block_number = match self.data_block_number.read() {
            Ok(number) => number,
            Err(err) => return self.storage.error_result(err),
        };
        let mut values = Vec::with_capacity(call.slots.len());
        for slot in call.slots {
            values.push(l1.read_l1_storage(call.account, slot, block_number)?);
        }
        Ok(self.storage.success_output(
            DataStateAbi::readDataStorageSlotsCall::abi_encode_returns(&values).into(),
        ))
    }

    /// Dispatch a `DataState` call using execution-local L1 state.
    pub(crate) fn call_with_l1_state<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        calldata: &[u8],
        msg_sender: Address,
    ) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(
            calldata,
            |call| match call {
                DataStateAbi::DataStateCalls {
                    dataBlockHash(call) => view(call, |_| self.data_block_hash.read()),
                    dataBlockNumber(call) => view(call, |_| self.data_block_number.read()),
                    finalizeData(call) => self.apply_checkpoint(l1, msg_sender, call),
                    readDataStorageSlot(call) => {
                        self.read_data_storage_slot(l1, msg_sender, call)
                    },
                    readDataStorageSlots(call) => {
                        self.read_data_storage_slots(l1, msg_sender, call)
                    },
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::test_utils::{
        MockL1Reader, TestContext, call_precompile, test_context, test_env, test_storage_provider,
    };
    use alloy_evm::precompiles::DynPrecompile;
    use alloy_primitives::{address, b256};
    use alloy_rlp::Encodable as _;
    use alloy_sol_types::SolCall;
    use data_precompiles::storage::StorageCtx;

    struct DataStateHarness {
        ctx: TestContext,
        l1: L1State<MockL1Reader>,
        precompile: DynPrecompile,
    }

    impl DataStateHarness {
        fn new(header: &Header) -> eyre::Result<Self> {
            Self::with_reader(header, MockL1Reader::default())
        }

        fn with_reader(header: &Header, reader: MockL1Reader) -> eyre::Result<Self> {
            let mut ctx = test_context();
            let encoded = encode_header(header);
            let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || DataState::new().initialize(&encoded))?;
            drop(storage);

            let l1 = L1State::new(reader, Address::ZERO);
            let precompile = DataState::create(l1.clone(), &test_env(&ctx));
            Ok(Self {
                ctx,
                l1,
                precompile,
            })
        }

        fn call(
            &mut self,
            caller: Address,
            calldata: impl Into<Bytes>,
            is_static: bool,
        ) -> PrecompileResult {
            self.call_as(
                caller,
                calldata,
                is_static,
                DATA_STATE_ADDRESS,
                DATA_STATE_ADDRESS,
            )
        }

        fn call_as(
            &mut self,
            caller: Address,
            calldata: impl Into<Bytes>,
            is_static: bool,
            target: Address,
            bytecode_address: Address,
        ) -> PrecompileResult {
            let calldata = calldata.into();
            call_precompile(
                &mut self.ctx,
                &self.precompile,
                caller,
                &calldata,
                u64::MAX,
                is_static,
                target,
                bytecode_address,
            )
        }

        fn finalize_raw(
            &mut self,
            caller: Address,
            header: Bytes,
            is_static: bool,
        ) -> PrecompileResult {
            self.call(caller, finalize_calldata(header), is_static)
        }

        fn finalize(
            &mut self,
            caller: Address,
            header: &Header,
            is_static: bool,
        ) -> PrecompileResult {
            self.finalize_raw(caller, encode_header(header), is_static)
        }

        fn assert_checkpoint(
            &mut self,
            expected_hash: B256,
            expected_number: u64,
        ) -> eyre::Result<()> {
            let block_hash = self.call(
                Address::ZERO,
                DataStateAbi::dataBlockHashCall {}.abi_encode(),
                true,
            )?;
            assert_eq!(
                DataStateAbi::dataBlockHashCall::abi_decode_returns(&block_hash.bytes)?,
                expected_hash
            );

            let block_number = self.call(
                Address::ZERO,
                DataStateAbi::dataBlockNumberCall {}.abi_encode(),
                true,
            )?;
            assert_eq!(
                DataStateAbi::dataBlockNumberCall::abi_decode_returns(&block_number.bytes)?,
                expected_number
            );
            Ok(())
        }
    }

    fn encode_header(header: &Header) -> Bytes {
        let mut encoded = Vec::new();
        header.encode(&mut encoded);
        encoded.into()
    }

    fn child_header(parent_hash: B256, number: u64) -> Header {
        Header {
            parent_hash,
            beneficiary: address!("0x000000000000000000000000000000000000bEEF"),
            state_root: b256!("0x1111111111111111111111111111111111111111111111111111111111111111"),
            transactions_root: b256!(
                "0x2222222222222222222222222222222222222222222222222222222222222222"
            ),
            receipts_root: b256!(
                "0x3333333333333333333333333333333333333333333333333333333333333333"
            ),
            number,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000,
            mix_hash: b256!("0x4444444444444444444444444444444444444444444444444444444444444444"),
            ..Default::default()
        }
    }

    fn finalize_calldata(header: Bytes) -> Bytes {
        DataStateAbi::finalizeDataCall { header }
            .abi_encode()
            .into()
    }

    fn read_slot_calldata() -> Bytes {
        DataStateAbi::readDataStorageSlotCall {
            account: Address::repeat_byte(0x44),
            slot: B256::ZERO,
        }
        .abi_encode()
        .into()
    }

    #[test]
    fn explicit_read_before_finalize_blocks_advancement() -> eyre::Result<()> {
        let genesis = child_header(B256::repeat_byte(0xaa), 10);
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::with_reader(
            &genesis,
            MockL1Reader::returning(B256::repeat_byte(0x11)),
        )?;

        harness.call(ROLLUP_INBOX_ADDRESS, read_slot_calldata(), true)?;
        assert_eq!(harness.l1.get_anchor(), Some(10));

        let child = child_header(genesis_hash, 11);
        assert!(
            harness
                .finalize(ROLLUP_INBOX_ADDRESS, &child, false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn explicit_read_after_finalize_uses_advanced_anchor() -> eyre::Result<()> {
        let genesis = child_header(B256::repeat_byte(0xaa), 10);
        let genesis_hash = keccak256(encode_header(&genesis));
        let reader = MockL1Reader::returning(B256::repeat_byte(0x11));
        let mut harness = DataStateHarness::with_reader(&genesis, reader.clone())?;

        let child = child_header(genesis_hash, 11);
        harness.finalize(ROLLUP_INBOX_ADDRESS, &child, false)?;
        harness.call(ROLLUP_INBOX_ADDRESS, read_slot_calldata(), true)?;
        assert_eq!(harness.l1.get_anchor(), Some(11));
        assert!(
            reader
                .storage_requests()
                .iter()
                .all(|request| request.2 == 11)
        );
        Ok(())
    }

    #[test]
    fn initialize_sets_checkpoint() -> eyre::Result<()> {
        let header = child_header(B256::repeat_byte(0xaa), 42);
        let mut harness = DataStateHarness::new(&header)?;
        harness.assert_checkpoint(keccak256(encode_header(&header)), 42)
    }

    #[test]
    fn finalize_data_updates_checkpoint() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;
        let child = child_header(genesis_hash, 1);

        let output = harness.finalize(ROLLUP_INBOX_ADDRESS, &child, false)?;
        assert!(output.is_success());
        harness.assert_checkpoint(keccak256(encode_header(&child)), 1)
    }

    #[test]
    fn finalize_data_reverts_for_non_inbox_caller() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;
        let child = child_header(genesis_hash, 1);

        assert!(harness.finalize(Address::ZERO, &child, false)?.is_revert());
        harness.assert_checkpoint(genesis_hash, genesis.number())
    }

    #[test]
    fn delegate_call_reverts() -> eyre::Result<()> {
        let mut harness = DataStateHarness::new(&Header::default())?;
        let output = harness.call_as(
            Address::ZERO,
            DataStateAbi::dataBlockHashCall {}.abi_encode(),
            true,
            DATA_STATE_ADDRESS,
            address!("0x000000000000000000000000000000000000dEaD"),
        )?;

        assert!(output.is_revert());
        assert_eq!(output.gas_used, 0);
        Ok(())
    }

    #[test]
    fn finalize_data_reverts_on_static_call() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;
        let child = child_header(genesis_hash, 1);

        assert!(
            harness
                .finalize(ROLLUP_INBOX_ADDRESS, &child, true)?
                .is_revert()
        );
        harness.assert_checkpoint(genesis_hash, genesis.number())
    }

    #[test]
    fn finalize_data_reverts_on_invalid_rlp() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;

        assert!(
            harness
                .finalize_raw(ROLLUP_INBOX_ADDRESS, Bytes::from(vec![0xff]), false)?
                .is_revert()
        );
        harness.assert_checkpoint(genesis_hash, genesis.number())
    }

    #[test]
    fn finalize_data_reverts_on_trailing_header_bytes() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;
        let mut malformed = encode_header(&child_header(genesis_hash, 1)).to_vec();
        malformed.push(0);

        assert!(
            harness
                .finalize_raw(ROLLUP_INBOX_ADDRESS, Bytes::from(malformed), false)?
                .is_revert()
        );
        harness.assert_checkpoint(genesis_hash, genesis.number())
    }

    #[test]
    fn finalize_data_reverts_on_invalid_parent_hash() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;
        let child = child_header(B256::ZERO, 1);

        assert!(
            harness
                .finalize(ROLLUP_INBOX_ADDRESS, &child, false)?
                .is_revert()
        );
        harness.assert_checkpoint(genesis_hash, genesis.number())
    }

    #[test]
    fn finalize_data_reverts_on_invalid_block_number() -> eyre::Result<()> {
        let genesis = Header::default();
        let genesis_hash = keccak256(encode_header(&genesis));
        let mut harness = DataStateHarness::new(&genesis)?;
        let child = child_header(genesis_hash, 2);

        assert!(
            harness
                .finalize(ROLLUP_INBOX_ADDRESS, &child, false)?
                .is_revert()
        );
        harness.assert_checkpoint(genesis_hash, genesis.number())
    }

    #[test]
    fn read_data_storage_slot_is_system_only() -> eyre::Result<()> {
        let expected = b256!("0xabababababababababababababababababababababababababababababababab");
        let mut harness =
            DataStateHarness::with_reader(&Header::default(), MockL1Reader::returning(expected))?;
        let calldata: Bytes = DataStateAbi::readDataStorageSlotCall {
            account: address!("0x0000000000000000000000000000000000009999"),
            slot: B256::ZERO,
        }
        .abi_encode()
        .into();

        assert!(
            harness
                .call(
                    address!("0x000000000000000000000000000000000000aaaa"),
                    calldata.clone(),
                    true,
                )?
                .is_revert()
        );
        let system = harness.call(ROLLUP_CONFIG_ADDRESS, calldata, true)?;
        assert_eq!(
            DataStateAbi::readDataStorageSlotCall::abi_decode_returns(&system.bytes)?,
            expected
        );
        Ok(())
    }

    #[test]
    fn read_data_storage_slots_returns_batch() -> eyre::Result<()> {
        let expected = b256!("0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        let mut harness =
            DataStateHarness::with_reader(&Header::default(), MockL1Reader::returning(expected))?;
        let output = harness.call(
            ROLLUP_OUTBOX_ADDRESS,
            DataStateAbi::readDataStorageSlotsCall {
                account: address!("0x0000000000000000000000000000000000009999"),
                slots: vec![B256::ZERO, B256::with_last_byte(1)],
            }
            .abi_encode(),
            true,
        )?;

        assert_eq!(
            DataStateAbi::readDataStorageSlotsCall::abi_decode_returns(&output.bytes)?,
            vec![expected, expected]
        );
        Ok(())
    }
}
