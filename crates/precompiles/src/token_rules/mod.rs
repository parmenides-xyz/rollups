//! Rollup pre-execution rules for the upstream DATA DataToken precompile.
//!
//! `DataToken` remains the source of truth for token behavior.
//! Before forwarding a call to DATA, `DataTokenRules` applies only rollup-specific checks:
//! privacy-gated reads, fixed gas for selected selectors, and bridge mint/burn callers.
//!
//! Accepted calldata and callers are forwarded unchanged to DATA. Ordinary token state remains
//! Rollup-local while the EVM context's database adapter exposes selected values from the finalized
//! DATA L1 state.

use alloy_primitives::Address;
use alloy_sol_types::{SolCall, SolError};
use data_precompiles::{
    dispatch::selector_from_calldata,
    storage::Handler,
    token::{IDataToken, IRolesAuth},
};
use data_rollup_contracts::Unauthorized;
use rollup_primitives::constants::{ROLLUP_INBOX_ADDRESS, ROLLUP_OUTBOX_ADDRESS};

use crate::{
    data_state::DataState,
    execution::{CallCheck, CallRuleError, CallRules},
    l1_storage::{L1State, L1StorageReader},
};

/// Fixed gas charged for DataToken transfer and approval selectors on the rollup.
///
/// A constant charge hides storage-dependent execution costs that could reveal whether a recipient
/// has previously received tokens. This intentionally replaces upstream variable gas pricing.
pub const DATA_TOKEN_FIXED_TRANSFER_GAS: u64 = 100_000;

pub(crate) const DATA_TOKEN_FIXED_GAS_SELECTORS: &[[u8; 4]] = &[
    IDataToken::transferCall::SELECTOR,
    IDataToken::transferFromCall::SELECTOR,
    IDataToken::transferWithMemoCall::SELECTOR,
    IDataToken::transferFromWithMemoCall::SELECTOR,
    IDataToken::approveCall::SELECTOR,
];

fn decode_and_check<C: SolCall>(args: &[u8], check: impl FnOnce(C) -> CallCheck) -> CallCheck {
    match C::abi_decode_raw(args) {
        Ok(decoded) => check(decoded),
        Err(_) => CallCheck::Continue,
    }
}

/// Rollup-specific rules applied before forwarding to upstream `DataToken`.
#[derive(Clone)]
pub(crate) struct DataTokenRules<P> {
    /// Execution-local L1 state shared with other Data-backed reads.
    l1: L1State<P>,
}

impl<P> DataTokenRules<P> {
    pub(crate) fn new(l1: L1State<P>) -> Self {
        Self { l1 }
    }
}

impl<P: L1StorageReader> CallRules for DataTokenRules<P> {
    fn fixed_gas(&self, selector: Option<[u8; 4]>) -> Option<u64> {
        selector
            .is_some_and(|selector| DATA_TOKEN_FIXED_GAS_SELECTORS.contains(&selector))
            .then_some(DATA_TOKEN_FIXED_TRANSFER_GAS)
    }

    /// Apply rollup privacy and bridge-path checks before upstream execution.
    fn admit(&self, data: &[u8], caller: Address) -> CallCheck {
        let Some(selector) = selector_from_calldata(data) else {
            return CallCheck::Continue;
        };
        let args = &data[4..];

        match selector {
            IDataToken::mintCall::SELECTOR | IDataToken::mintWithMemoCall::SELECTOR => {
                self.check_auth(caller, &[ROLLUP_INBOX_ADDRESS])
            }
            IDataToken::burnCall::SELECTOR | IDataToken::burnWithMemoCall::SELECTOR => {
                self.check_auth(caller, &[ROLLUP_OUTBOX_ADDRESS])
            }
            IDataToken::balanceOfCall::SELECTOR => {
                decode_and_check::<IDataToken::balanceOfCall>(args, |call| {
                    self.check_auth_with_sequencer(caller, &[call.account])
                })
            }
            IDataToken::allowanceCall::SELECTOR => {
                decode_and_check::<IDataToken::allowanceCall>(args, |call| {
                    self.check_auth_with_sequencer(caller, &[call.owner, call.spender])
                })
            }
            IRolesAuth::hasRoleCall::SELECTOR => {
                decode_and_check::<IRolesAuth::hasRoleCall>(args, |call| {
                    self.check_auth_with_sequencer(caller, &[call.account])
                })
            }
            _ => CallCheck::Continue,
        }
    }
}

impl<P: L1StorageReader> DataTokenRules<P> {
    fn check_auth(&self, caller: Address, auths: &[Address]) -> CallCheck {
        if auths.contains(&caller) {
            CallCheck::Continue
        } else {
            CallCheck::Revert(Unauthorized {}.abi_encode().into())
        }
    }

    fn check_auth_with_sequencer(&self, caller: Address, auths: &[Address]) -> CallCheck {
        match self.check_auth(caller, auths) {
            CallCheck::Continue => CallCheck::Continue,
            revert => match self.is_sequencer(caller) {
                Ok(true) => CallCheck::Continue,
                Ok(false) => revert,
                Err(error) => CallCheck::Error(error),
            },
        }
    }

    #[inline]
    fn is_sequencer(&self, caller: Address) -> Result<bool, CallRuleError> {
        let block_number = DataState::new()
            .data_block_number
            .read()
            .map_err(CallRuleError::Data)?;

        self.l1
            .is_active_sequencer(caller, block_number)
            .map_err(|error| CallRuleError::Fatal(error.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, Bytes, U256, address};
    use alloy_evm::precompiles::DynPrecompile;
    use alloy_sol_types::{SolCall, SolInterface};
    use data_precompiles::{
        DATA_USD_ADDRESS,
        storage::StorageCtx,
        test_util::DataTokenSetup,
        token::{DataToken, IDataToken, IRolesAuth, ISSUER_ROLE},
    };
    use data_rollup_contracts::Unauthorized;
    use data_rollup_contracts::precompiles::DataTokenError;
    use revm::precompile::{PrecompileError, PrecompileResult};

    use crate::test_utils::{
        MockL1Reader, TestContext, call_precompile, test_context, test_env, test_storage_provider,
    };

    const DATA_BLOCK_NUMBER: u64 = 7;
    const PORTAL_ADDRESS: Address = address!("0x0000000000000000000000000000000000000b01");

    fn rules(sequencer: Address) -> DataTokenRules<MockL1Reader> {
        let reader = MockL1Reader::default();
        reader.seed_active_sequencer(PORTAL_ADDRESS, DATA_BLOCK_NUMBER, sequencer);
        DataTokenRules::new(L1State::new(reader, PORTAL_ADDRESS))
    }

    fn assert_allowed(rules: &DataTokenRules<MockL1Reader>, call: impl SolCall, caller: Address) {
        assert!(matches!(
            rules.admit(&call.abi_encode(), caller),
            CallCheck::Continue
        ));
    }

    fn assert_unauthorized(
        rules: &DataTokenRules<MockL1Reader>,
        call: impl SolCall,
        caller: Address,
    ) {
        assert!(matches!(
            rules.admit(&call.abi_encode(), caller),
            CallCheck::Revert(data) if data == Unauthorized {}.abi_encode()
        ));
    }

    struct PrecompileHarness {
        ctx: TestContext,
        token: Address,
        alice: Address,
        bob: Address,
        spender: Address,
        sequencer: Address,
        l1: L1State<MockL1Reader>,
        l1_reader: MockL1Reader,
        precompile: DynPrecompile,
    }

    impl PrecompileHarness {
        fn new() -> eyre::Result<Self> {
            let token = DATA_USD_ADDRESS;
            let admin = address!("0x00000000000000000000000000000000000000a1");
            let alice = address!("0x00000000000000000000000000000000000000a2");
            let bob = address!("0x00000000000000000000000000000000000000a3");
            let spender = address!("0x00000000000000000000000000000000000000a4");
            let issuer = address!("0x00000000000000000000000000000000000000a5");
            let sequencer = address!("0x00000000000000000000000000000000000000a6");
            let mut ctx = test_context();

            {
                let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
                StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
                    DataState::new()
                        .data_block_number
                        .write(DATA_BLOCK_NUMBER)?;
                    DataTokenSetup::data_usd(admin)
                        .with_issuer(admin)
                        .with_issuer(issuer)
                        .with_issuer(ROLLUP_INBOX_ADDRESS)
                        .with_issuer(ROLLUP_OUTBOX_ADDRESS)
                        .with_mint(alice, U256::from(1_000_000u64))
                        .with_mint(ROLLUP_OUTBOX_ADDRESS, U256::from(10_000u64))
                        .with_approval(alice, spender, U256::from(300_000u64))
                        .apply()?;
                    Ok(())
                })?;
            }

            let env = test_env(&ctx);
            let l1_reader = MockL1Reader::default();
            l1_reader.seed_active_sequencer(PORTAL_ADDRESS, DATA_BLOCK_NUMBER, sequencer);
            let l1 = L1State::new(l1_reader.clone(), PORTAL_ADDRESS);
            let precompile = crate::create_token_precompile(token, &env, l1.clone());

            Ok(Self {
                ctx,
                token,
                alice,
                bob,
                spender,
                sequencer,
                l1,
                l1_reader,
                precompile,
            })
        }

        fn call(
            &mut self,
            caller: Address,
            calldata: Bytes,
            gas: u64,
            is_static: bool,
        ) -> PrecompileResult {
            self.l1.reset_anchor();
            call_precompile(
                &mut self.ctx,
                &self.precompile,
                caller,
                &calldata,
                gas,
                is_static,
                self.token,
                self.token,
            )
        }

        fn balance_of(&mut self, account: Address) -> eyre::Result<U256> {
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                let token = DataToken::from_address(self.token).expect("token must exist");
                Ok(token.balance_of(IDataToken::balanceOfCall { account })?)
            })
        }

        fn allowance(&mut self, owner: Address, spender: Address) -> eyre::Result<U256> {
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                let token = DataToken::from_address(self.token).expect("token must exist");
                Ok(token.allowance(IDataToken::allowanceCall { owner, spender })?)
            })
        }

        fn set_data_block_number(&mut self, block_number: u64) -> eyre::Result<()> {
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                DataState::new().data_block_number.write(block_number)?;
                Ok(())
            })
        }
    }

    #[test]
    fn read_privacy_rules_allow_owner_spender_and_sequencer() {
        let owner = Address::repeat_byte(0x11);
        let spender = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let outsider = Address::repeat_byte(0x44);
        let rules = rules(sequencer);
        let mut ctx = test_context();
        let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);

        StorageCtx::enter(&mut storage, || {
            DataState::new()
                .data_block_number
                .write(DATA_BLOCK_NUMBER)
                .unwrap();

            let balance = IDataToken::balanceOfCall { account: owner };
            assert_allowed(&rules, balance.clone(), owner);
            assert_allowed(&rules, balance.clone(), sequencer);
            assert_unauthorized(&rules, balance, outsider);

            let allowance = IDataToken::allowanceCall { owner, spender };
            for caller in [owner, spender, sequencer] {
                assert_allowed(&rules, allowance.clone(), caller);
            }
            assert_unauthorized(&rules, allowance, outsider);

            let role = IRolesAuth::hasRoleCall {
                account: owner,
                role: *ISSUER_ROLE,
            };
            assert_allowed(&rules, role.clone(), owner);
            assert_allowed(&rules, role.clone(), sequencer);
            assert_unauthorized(&rules, role, outsider);
        });
    }

    #[test]
    fn sequencer_privacy_access_uses_rollup_data_block_number() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let next_sequencer = Address::repeat_byte(0x77);
        harness.l1_reader.seed_active_sequencer(
            PORTAL_ADDRESS,
            DATA_BLOCK_NUMBER + 1,
            next_sequencer,
        );
        let calldata: Bytes = IDataToken::balanceOfCall {
            account: harness.alice,
        }
        .abi_encode()
        .into();

        assert!(
            harness
                .call(harness.sequencer, calldata.clone(), 100_000, true)?
                .is_success()
        );
        assert!(
            harness
                .call(next_sequencer, calldata.clone(), 100_000, true)?
                .is_revert()
        );

        harness.set_data_block_number(DATA_BLOCK_NUMBER + 1)?;
        assert!(
            harness
                .call(next_sequencer, calldata.clone(), 100_000, true)?
                .is_success()
        );
        assert!(
            harness
                .call(harness.sequencer, calldata, 100_000, true)?
                .is_revert()
        );

        let requests = harness.l1_reader.storage_requests();
        assert!(
            requests
                .iter()
                .all(|(address, _, _)| *address == PORTAL_ADDRESS)
        );
        assert_eq!(
            requests
                .iter()
                .map(|(_, _, block_number)| *block_number)
                .collect::<Vec<_>>(),
            vec![
                DATA_BLOCK_NUMBER,
                DATA_BLOCK_NUMBER,
                DATA_BLOCK_NUMBER + 1,
                DATA_BLOCK_NUMBER + 1,
            ]
        );

        Ok(())
    }

    #[test]
    fn sequencer_storage_errors_propagate() -> eyre::Result<()> {
        let token = DATA_USD_ADDRESS;
        let account = Address::repeat_byte(0x11);
        let caller = Address::repeat_byte(0x22);
        let mut ctx = test_context();
        {
            let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                DataState::new().data_block_number.write(DATA_BLOCK_NUMBER)
            })?;
        }
        let env = test_env(&ctx);
        let precompile = crate::create_token_precompile(
            token,
            &env,
            L1State::new(MockL1Reader::failing_storage(), PORTAL_ADDRESS),
        );
        let calldata: Bytes = IDataToken::balanceOfCall { account }.abi_encode().into();

        let error = call_precompile(
            &mut ctx,
            &precompile,
            caller,
            &calldata,
            100_000,
            true,
            token,
            token,
        )
        .expect_err("L1 storage failure must abort precompile execution");

        assert!(matches!(error, PrecompileError::FatalAny(_)));
        assert!(error.to_string().contains("RPC unavailable"));
        Ok(())
    }

    #[test]
    fn non_canonical_address_padding_cannot_bypass_read_privacy() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let mut calldata = IDataToken::balanceOfCall {
            account: harness.alice,
        }
        .abi_encode();

        calldata[4] = 1;
        assert!(IDataToken::balanceOfCall::abi_decode_raw_validate(&calldata[4..]).is_err());
        assert_eq!(
            IDataToken::balanceOfCall::abi_decode_raw(&calldata[4..])?.account,
            harness.alice
        );

        let allowed = harness.call(harness.alice, calldata.clone().into(), 100_000, true)?;
        assert!(allowed.is_success());

        let blocked = harness.call(harness.bob, calldata.into(), 100_000, true)?;
        assert!(blocked.is_revert());
        assert_eq!(blocked.bytes, Bytes::from(Unauthorized {}.abi_encode()));

        Ok(())
    }

    #[test]
    fn wrapper_still_enforces_privacy_and_fixed_gas() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;

        let private_balance = harness.call(
            harness.bob,
            IDataToken::balanceOfCall {
                account: harness.alice,
            }
            .abi_encode()
            .into(),
            DATA_TOKEN_FIXED_TRANSFER_GAS,
            true,
        )?;
        assert!(private_balance.is_revert());
        assert_eq!(
            private_balance.bytes,
            Bytes::from(Unauthorized {}.abi_encode())
        );

        let transfer = harness.call(
            harness.alice,
            IDataToken::transferCall {
                to: harness.bob,
                amount: U256::from(12_345u64),
            }
            .abi_encode()
            .into(),
            DATA_TOKEN_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(transfer.is_success());
        assert_eq!(transfer.gas_used, DATA_TOKEN_FIXED_TRANSFER_GAS);
        assert_eq!(harness.balance_of(harness.bob)?, U256::from(12_345u64));

        Ok(())
    }

    #[test]
    fn uninitialized_token_rejects_before_policy_read() -> eyre::Result<()> {
        let token = address!("20C0000000000000000000000000000000000999");
        let caller = address!("0x00000000000000000000000000000000000000a2");
        let to = address!("0x00000000000000000000000000000000000000a3");
        let mut ctx = test_context();
        let env = test_env(&ctx);
        let precompile = crate::create_token_precompile(
            token,
            &env,
            L1State::new(MockL1Reader::default(), PORTAL_ADDRESS),
        );
        let calldata: Bytes = IDataToken::transferCall {
            to,
            amount: U256::from(1u64),
        }
        .abi_encode()
        .into();

        let result = call_precompile(
            &mut ctx,
            &precompile,
            caller,
            &calldata,
            DATA_TOKEN_FIXED_TRANSFER_GAS,
            false,
            token,
            token,
        )?;

        assert!(result.is_revert());
        assert_eq!(
            result.bytes,
            Bytes::from(DataTokenError::uninitialized().selector().to_vec())
        );

        Ok(())
    }

    #[test]
    fn malformed_calldata_uses_upstream_dispatch() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;

        let balance_of = harness.call(
            harness.alice,
            Bytes::from(IDataToken::balanceOfCall::SELECTOR.to_vec()),
            100_000,
            true,
        )?;
        assert!(balance_of.is_revert());
        assert_eq!(balance_of.bytes, Bytes::new());

        let transfer = harness.call(
            harness.alice,
            Bytes::from(IDataToken::transferCall::SELECTOR.to_vec()),
            DATA_TOKEN_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(transfer.is_revert());
        assert_eq!(transfer.bytes, Bytes::new());
        assert_eq!(transfer.gas_used, DATA_TOKEN_FIXED_TRANSFER_GAS);

        Ok(())
    }

    #[test]
    fn bridge_auth_rules_and_allowed_paths() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let rules = rules(harness.sequencer);
        assert_unauthorized(
            &rules,
            IDataToken::mintCall {
                to: harness.bob,
                amount: U256::ONE,
            },
            ROLLUP_OUTBOX_ADDRESS,
        );
        assert_unauthorized(
            &rules,
            IDataToken::burnCall { amount: U256::ONE },
            ROLLUP_INBOX_ADDRESS,
        );

        let inbox_mint = harness.call(
            ROLLUP_INBOX_ADDRESS,
            IDataToken::mintCall {
                to: harness.bob,
                amount: U256::from(50_000u64),
            }
            .abi_encode()
            .into(),
            100_000,
            false,
        )?;
        assert!(inbox_mint.is_success());
        assert_eq!(harness.balance_of(harness.bob)?, U256::from(50_000u64));

        let outbox_burn = harness.call(
            ROLLUP_OUTBOX_ADDRESS,
            IDataToken::burnCall {
                amount: U256::from(10_000u64),
            }
            .abi_encode()
            .into(),
            100_000,
            false,
        )?;
        assert!(outbox_burn.is_success());
        assert_eq!(harness.balance_of(ROLLUP_OUTBOX_ADDRESS)?, U256::ZERO);

        Ok(())
    }

    #[test]
    fn fixed_gas_selectors_charge_exactly_one_hundred_thousand_gas() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let calls: Vec<(Address, IDataToken::IDataTokenCalls)> = vec![
            (
                harness.alice,
                IDataToken::IDataTokenCalls::approve(IDataToken::approveCall {
                    spender: harness.spender,
                    amount: U256::from(111_111u64),
                }),
            ),
            (
                harness.alice,
                IDataToken::IDataTokenCalls::approve(IDataToken::approveCall {
                    spender: harness.spender,
                    amount: U256::from(222_222u64),
                }),
            ),
            (
                harness.alice,
                IDataToken::IDataTokenCalls::transfer(IDataToken::transferCall {
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                }),
            ),
            (
                harness.alice,
                IDataToken::IDataTokenCalls::transfer(IDataToken::transferCall {
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                }),
            ),
            (
                harness.alice,
                IDataToken::IDataTokenCalls::transferWithMemo(IDataToken::transferWithMemoCall {
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                    memo: Default::default(),
                }),
            ),
            (
                harness.spender,
                IDataToken::IDataTokenCalls::transferFrom(IDataToken::transferFromCall {
                    from: harness.alice,
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                }),
            ),
            (
                harness.spender,
                IDataToken::IDataTokenCalls::transferFromWithMemo(
                    IDataToken::transferFromWithMemoCall {
                        from: harness.alice,
                        to: harness.bob,
                        amount: U256::from(10_000u64),
                        memo: Default::default(),
                    },
                ),
            ),
        ];

        for (caller, call) in calls {
            let calldata = call.abi_encode().into();
            let output = harness.call(caller, calldata, DATA_TOKEN_FIXED_TRANSFER_GAS, false)?;
            assert_eq!(output.gas_used, DATA_TOKEN_FIXED_TRANSFER_GAS);
            assert_eq!(output.state_gas_used, 0);
        }
        Ok(())
    }

    #[test]
    fn fixed_gas_selector_mapping_is_complete() {
        let rules = rules(Address::ZERO);
        for selector in DATA_TOKEN_FIXED_GAS_SELECTORS {
            assert_eq!(
                rules.fixed_gas(Some(*selector)),
                Some(DATA_TOKEN_FIXED_TRANSFER_GAS)
            );
        }
        assert_eq!(rules.fixed_gas(Some([0xff; 4])), None);
        assert_eq!(rules.fixed_gas(None), None);
    }

    #[test]
    fn fixed_gas_keeps_allowance_and_balance_state_changes_intact() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;

        let approve = harness.call(
            harness.alice,
            IDataToken::approveCall {
                spender: harness.spender,
                amount: U256::from(123_456u64),
            }
            .abi_encode()
            .into(),
            DATA_TOKEN_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(approve.is_success());
        assert_eq!(
            harness.allowance(harness.alice, harness.spender)?,
            U256::from(123_456u64)
        );

        let transfer = harness.call(
            harness.alice,
            IDataToken::transferCall {
                to: harness.bob,
                amount: U256::from(7_654u64),
            }
            .abi_encode()
            .into(),
            DATA_TOKEN_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(transfer.is_success());
        assert_eq!(harness.balance_of(harness.bob)?, U256::from(7_654u64));

        Ok(())
    }
}
