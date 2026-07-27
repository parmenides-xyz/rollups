use crate::{
    error::DataPrecompileError,
    storage::{PrecompileStorageProvider, StorageActions, actions::StorageAction},
};
use alloy::primitives::{Address, B256, Log, LogData, U256};
use alloy_evm::EvmInternals;
use revm::{
    context::{BlockEnv, CfgEnv, journaled_state::JournalCheckpoint},
    context_interface::cfg::{GasParams, gas},
    interpreter::{SStoreResult, StateLoad, gas::GasTracker},
    state::{AccountInfo, Bytecode},
};

/// Production [`PrecompileStorageProvider`] backed by the live EVM journal.
///
/// Wraps `EvmInternals` and tracks gas consumption for storage operations.
pub struct EvmPrecompileStorageProvider<'a> {
    internals: EvmInternals<'a>,
    gas_tracker: GasTracker,
    amsterdam_eip8037_enabled: bool,
    is_static: bool,
    gas_params: GasParams,
    /// Debug-only LIFO checkpoint validator. See [`Self::assert_lifo`].
    #[cfg(debug_assertions)]
    checkpoint_stack: Vec<(usize, usize)>,
    /// Recorded storage actions.
    actions: StorageActions,
}

impl<'a> EvmPrecompileStorageProvider<'a> {
    /// Creates a new storage provider with the given gas limit and static flag.
    pub fn new(
        internals: EvmInternals<'a>,
        gas_limit: u64,
        reservoir: u64,
        amsterdam_eip8037_enabled: bool,
        is_static: bool,
        gas_params: GasParams,
    ) -> Self {
        Self {
            internals,
            gas_tracker: GasTracker::new(gas_limit, gas_limit, reservoir),
            amsterdam_eip8037_enabled,
            is_static,
            gas_params,
            #[cfg(debug_assertions)]
            checkpoint_stack: Vec::new(),
            actions: StorageActions::disabled(),
        }
    }

    /// Creates a new storage provider with maximum gas limit and non-static context.
    pub fn new_max_gas(internals: EvmInternals<'a>, cfg: &CfgEnv) -> Self {
        Self::new(
            internals,
            u64::MAX,
            0,
            cfg.enable_amsterdam_eip8037,
            false,
            cfg.gas_params.clone(),
        )
    }

    /// Creates a new storage provider with the given gas limit, deriving configuration from `cfg`.
    pub fn new_with_gas_limit(
        internals: EvmInternals<'a>,
        cfg: &CfgEnv,
        gas_limit: u64,
        reservoir: u64,
    ) -> Self {
        Self::new(
            internals,
            gas_limit,
            reservoir,
            cfg.enable_amsterdam_eip8037,
            false,
            cfg.gas_params.clone(),
        )
    }

    /// Sets the storage actions for this provider.
    pub fn with_actions(mut self, actions: StorageActions) -> Self {
        self.actions = actions;
        self
    }

    /// Replaces the recorded storage actions with an empty buffer, returning the previous actions.
    pub fn take_actions(&self) -> Option<Vec<StorageAction>> {
        self.actions.take()
    }

    /// Replaces the recorded storage actions with the given ones, returning the previous actions.
    pub fn replace_actions(&self, actions: Vec<StorageAction>) -> Option<Vec<StorageAction>> {
        self.actions.replace(actions)
    }

    #[inline]
    fn deduct_state_gas(&mut self, gas: u64) -> Result<(), DataPrecompileError> {
        if !self.gas_tracker.record_state_cost(gas) {
            return Err(DataPrecompileError::OutOfGas);
        }
        Ok(())
    }

    /// Performs a raw journaled SLOAD without metering gas or recording a storage action.
    #[inline]
    fn sload_journal(
        &mut self,
        address: Address,
        key: U256,
        skip_cold_load: bool,
    ) -> Result<StateLoad<U256>, DataPrecompileError> {
        let mut account = self.internals.load_account_mut(address)?;
        let val = account.sload(key, skip_cold_load)?;
        Ok(StateLoad::new(val.present_value, val.is_cold))
    }

    /// Performs a raw journaled SSTORE without metering gas or recording a storage action.
    #[inline]
    fn sstore_journal(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        skip_cold_load: bool,
    ) -> Result<StateLoad<SStoreResult>, DataPrecompileError> {
        Ok(self
            .internals
            .load_account_mut(address)?
            .sstore(key, value, skip_cold_load)?)
    }

    /// Performs a metered precompile SLOAD, optionally recording the storage action.
    #[inline]
    fn sload_inner(
        &mut self,
        address: Address,
        key: U256,
        record: bool,
    ) -> Result<U256, DataPrecompileError> {
        let additional_cost = self.gas_params.cold_storage_additional_cost();

        let skip_cold_load = {
            self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
            self.gas_tracker.remaining() < additional_cost
        };

        let result = self.sload_journal(address, key, skip_cold_load)?;
        if record {
            self.actions
                .record(StorageAction::Sload(address, key, result.data));
        }

        // dynamic gas
        if result.is_cold {
            self.deduct_gas(additional_cost)?;
        }

        Ok(result.data)
    }

    /// Performs a metered precompile SSTORE and records `action`.
    #[inline]
    fn sstore_inner(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        action: impl FnOnce(&SStoreResult) -> StorageAction,
    ) -> Result<(), DataPrecompileError> {
        let skip_cold_load = {
            self.deduct_gas(self.gas_params.sstore_static_gas())?;
            self.gas_tracker.remaining() < self.gas_params.cold_storage_additional_cost()
        };

        let result = self.sstore_journal(address, key, value, skip_cold_load)?;
        self.actions.record(action(&result.data));

        // dynamic gas
        self.deduct_gas(
            self.gas_params
                .sstore_dynamic_gas(true, &result.data, result.is_cold),
        )?;

        // Track state gas (cold SSTORE zero->non-zero only)
        self.deduct_state_gas(self.gas_params.sstore_state_gas(&result.data))?;

        // refund gas.
        self.refund_gas(self.gas_params.sstore_refund(true, &result.data));

        Ok(())
    }

    #[inline]
    fn with_loaded_account<R>(
        &mut self,
        address: Address,
        f: impl FnOnce(bool, &AccountInfo) -> R,
    ) -> Result<R, DataPrecompileError> {
        let additional_cost = self.gas_params.cold_account_additional_cost();

        let insufficient_gas_for_cold_load = {
            self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
            self.gas_tracker.remaining() < additional_cost
        };

        let mut account = self
            .internals
            .load_account_mut_skip_cold_load(address, insufficient_gas_for_cold_load)?;

        // Dynamic gas.
        if account.is_cold {
            deduct_gas(&mut self.gas_tracker, additional_cost)?;
        }

        let exists = !account.data.account().is_loaded_as_not_existing();
        account.load_code()?;

        Ok(f(exists, &account.data.account().info))
    }
}

impl<'a> PrecompileStorageProvider for EvmPrecompileStorageProvider<'a> {
    fn chain_id(&self) -> u64 {
        self.internals.chain_id()
    }

    fn block_env(&self) -> &BlockEnv {
        self.internals
            .block_env_downcast_ref::<BlockEnv>()
            .expect("EvmPrecompileStorageProvider requires BlockEnv")
    }

    #[inline]
    fn set_code(&mut self, address: Address, code: Bytecode) -> Result<(), DataPrecompileError> {
        let code_len = code.len();
        self.deduct_gas(self.gas_params.code_deposit_cost(code_len))?;

        // Track state gas for code deposit
        self.deduct_state_gas(self.gas_params.code_deposit_state_gas(code_len))?;

        let was_empty = {
            let mut account = self.internals.load_account_mut(address)?;
            let was_empty = account.data.account().info.is_empty();
            account.set_code_and_hash_slow(code);
            was_empty
        };

        // When EIP-8037-style accounting is enabled, charge first code deployment as CREATE.
        if self.amsterdam_eip8037_enabled && was_empty {
            self.deduct_gas(self.gas_params.create_cost())?;
            self.deduct_state_gas(self.gas_params.create_state_gas())?;
            self.deduct_gas(self.gas_params.keccak256_cost(code_len.div_ceil(32)))?;
        }

        Ok(())
    }

    #[inline]
    fn with_account_info(
        &mut self,
        address: Address,
        f: &mut dyn FnMut(&AccountInfo),
    ) -> Result<(), DataPrecompileError> {
        self.with_loaded_account(address, |_, info| f(info))
    }

    #[inline]
    fn account_code(&mut self, address: Address) -> Result<(B256, Bytecode), DataPrecompileError> {
        self.with_loaded_account(address, |exists, info| {
            let code_hash = if exists { info.code_hash } else { B256::ZERO };
            let code = info.code.clone().unwrap_or_default();
            (code_hash, code)
        })
    }

    #[inline]
    fn sstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
    ) -> Result<(), DataPrecompileError> {
        self.sstore_inner(address, key, value, |result| {
            StorageAction::Sstore(address, key, result.present_value, value)
        })
    }

    #[inline]
    fn sinc(
        &mut self,
        address: Address,
        key: U256,
        delta: U256,
    ) -> Result<(), DataPrecompileError> {
        let current = self.sload_inner(address, key, false)?;
        let value = current
            .checked_add(delta)
            .ok_or_else(DataPrecompileError::under_overflow)?;

        let sstore_action = if current == U256::ZERO && value != U256::ZERO {
            self.actions
                .record(StorageAction::Sload(address, key, current));
            StorageAction::Sstore(address, key, current, value)
        } else {
            StorageAction::Sinc(address, key, current, delta)
        };

        self.sstore_inner(address, key, value, |_| sstore_action)
    }

    #[inline]
    fn sdec(
        &mut self,
        address: Address,
        key: U256,
        delta: U256,
    ) -> Result<(), DataPrecompileError> {
        let current = self.sload_inner(address, key, false)?;
        let value = current
            .checked_sub(delta)
            .ok_or_else(|| DataPrecompileError::storage_delta_underflow(current))?;

        let sstore_action = if current != U256::ZERO && value == U256::ZERO {
            self.actions
                .record(StorageAction::Sload(address, key, current));
            StorageAction::Sstore(address, key, current, value)
        } else {
            StorageAction::Sdec(address, key, current, delta)
        };

        self.sstore_inner(address, key, value, |_| sstore_action)
    }

    #[inline]
    fn tstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
    ) -> Result<(), DataPrecompileError> {
        self.deduct_gas(self.gas_params.warm_storage_read_cost())?;
        self.internals.tstore(address, key, value);
        Ok(())
    }

    #[inline]
    fn emit_event(&mut self, address: Address, event: LogData) -> Result<(), DataPrecompileError> {
        self.deduct_gas(
            gas::LOG
                + self
                    .gas_params
                    .log_cost(event.topics().len() as u8, event.data.len() as u64),
        )?;

        self.internals.log(Log {
            address,
            data: event,
        });

        Ok(())
    }

    #[inline]
    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DataPrecompileError> {
        self.sload_inner(address, key, true)
    }

    #[inline]
    fn tload(&mut self, address: Address, key: U256) -> Result<U256, DataPrecompileError> {
        self.deduct_gas(self.gas_params.warm_storage_read_cost())?;

        Ok(self.internals.tload(address, key))
    }

    #[inline]
    fn deduct_gas(&mut self, gas: u64) -> Result<(), DataPrecompileError> {
        deduct_gas(&mut self.gas_tracker, gas)
    }

    #[inline]
    fn refund_gas(&mut self, gas: i64) {
        self.gas_tracker.record_refund(gas);
    }

    #[inline]
    fn gas_limit(&self) -> u64 {
        self.gas_tracker.limit()
    }

    #[inline]
    fn gas_used(&self) -> u64 {
        self.gas_tracker.limit() - self.gas_tracker.remaining()
    }

    #[inline]
    fn state_gas_used(&self) -> u64 {
        // SAFETY: we never decrement the state gas spent counter
        self.gas_tracker.state_gas_spent() as u64
    }

    #[inline]
    fn gas_refunded(&self) -> i64 {
        self.gas_tracker.refunded()
    }

    #[inline]
    fn reservoir(&self) -> u64 {
        self.gas_tracker.reservoir()
    }

    #[inline]
    fn storage_actions(&self) -> StorageActions {
        self.actions.clone()
    }

    #[inline]
    fn amsterdam_eip8037_enabled(&self) -> bool {
        self.amsterdam_eip8037_enabled
    }

    #[inline]
    fn is_static(&self) -> bool {
        self.is_static
    }

    #[inline]
    fn checkpoint(&mut self) -> JournalCheckpoint {
        let cp = self.internals.checkpoint();
        #[cfg(debug_assertions)]
        self.track_checkpoint(&cp);
        cp
    }

    #[inline]
    fn checkpoint_commit(&mut self, _checkpoint: JournalCheckpoint) {
        #[cfg(debug_assertions)]
        self.assert_lifo(&_checkpoint, "commit");
        self.internals.checkpoint_commit()
    }

    #[inline]
    fn checkpoint_revert(&mut self, checkpoint: JournalCheckpoint) {
        #[cfg(debug_assertions)]
        self.assert_lifo(&checkpoint, "revert");
        self.internals.checkpoint_revert(checkpoint)
    }
}

/// LIFO checkpoint validation (debug builds only).
///
/// Since `EvmInternals` doesn't expose revm's journal depth, we mirror it by
/// recording each checkpoint's (`journal_i`, `log_i`) on creation and asserting
/// that commits/reverts always resolve the most recent checkpoint first.
#[cfg(debug_assertions)]
impl EvmPrecompileStorageProvider<'_> {
    /// Records a newly created checkpoint for later LIFO validation.
    fn track_checkpoint(&mut self, cp: &JournalCheckpoint) {
        self.checkpoint_stack.push((cp.journal_i, cp.log_i));
    }

    /// Panics if `cp` is not the most recently created checkpoint.
    fn assert_lifo(&mut self, cp: &JournalCheckpoint, op: &str) {
        let top = self
            .checkpoint_stack
            .pop()
            .unwrap_or_else(|| panic!("checkpoint_{op}: no active checkpoint"));

        assert_eq!(
            (cp.journal_i, cp.log_i),
            top,
            "out-of-order checkpoint {op} (expected top of stack)"
        );
    }
}

/// Deducts gas from the remaining gas and returns an error if insufficient.
#[inline]
pub fn deduct_gas(
    gas_tracker: &mut GasTracker,
    additional_cost: u64,
) -> Result<(), DataPrecompileError> {
    if !gas_tracker.record_regular_cost(additional_cost) {
        return Err(DataPrecompileError::OutOfGas);
    }
    Ok(())
}
