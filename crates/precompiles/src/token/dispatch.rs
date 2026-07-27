//! ABI dispatch for the [`DataToken`] precompile.

use crate::{
    Precompile, charge_input_cost, dispatch, metadata, mutate, mutate_void,
    storage::ContractStorage,
    token::{DataToken, IDataToken},
    view,
};
use alloy::primitives::Address;
use data_rollup_contracts::precompiles::{DataTokenError, IRolesAuth};
use revm::precompile::PrecompileResult;

impl Precompile for DataToken {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        // Ensure that the token is initialized (has bytecode)
        let initialized = match self.is_initialized() {
            Ok(v) => v,
            Err(e) => return self.storage.error_result(e),
        };
        if !initialized {
            return self.storage.error_result(DataTokenError::uninitialized());
        }

        dispatch!(
            calldata,
            |call| match call {
                IDataToken::IDataTokenCalls {
                    // Metadata functions (no calldata decoding needed)
                    name(_) => metadata::<IDataToken::nameCall>(|| self.name()),
                    symbol(_) => metadata::<IDataToken::symbolCall>(|| self.symbol()),
                    decimals(_) => metadata::<IDataToken::decimalsCall>(|| self.decimals()),
                    currency(_) => metadata::<IDataToken::currencyCall>(|| self.currency()),
                    totalSupply(_) => metadata::<IDataToken::totalSupplyCall>(|| self.total_supply()),
                    supplyCap(_) => metadata::<IDataToken::supplyCapCall>(|| self.supply_cap()),
                    paused(_) => metadata::<IDataToken::pausedCall>(|| self.paused()),
                    logoURI(_) => metadata::<IDataToken::logoURICall>(|| self.logo_uri()),

                    // View functions
                    balanceOf(call) => view(call, |c| self.balance_of(c)),
                    allowance(call) => view(call, |c| self.allowance(c)),
                    PAUSE_ROLE(call) => view(call, |_| Ok(Self::pause_role())),
                    UNPAUSE_ROLE(call) => view(call, |_| Ok(Self::unpause_role())),
                    ISSUER_ROLE(call) => view(call, |_| Ok(Self::issuer_role())),

                    // State changing functions
                    transferFrom(call) => mutate(call, msg_sender, |s, c| self.transfer_from(s, c)),
                    transfer(call) => mutate(call, msg_sender, |s, c| self.transfer(s, c)),
                    approve(call) => mutate(call, msg_sender, |s, c| self.approve(s, c)),
                    setSupplyCap(call) => mutate_void(call, msg_sender, |s, c| self.set_supply_cap(s, c)),
                    setLogoURI(call) => mutate_void(call, msg_sender, |s, c| self.set_logo_uri(s, c)),
                    pause(call) => mutate_void(call, msg_sender, |s, c| self.pause(s, c)),
                    unpause(call) => mutate_void(call, msg_sender, |s, c| self.unpause(s, c)),
                    mint(call) => mutate_void(call, msg_sender, |s, c| self.mint(s, c)),
                    mintWithMemo(call) => mutate_void(call, msg_sender, |s, c| self.mint_with_memo(s, c)),
                    burn(call) => mutate_void(call, msg_sender, |s, c| self.burn(s, c)),
                    burnWithMemo(call) => mutate_void(call, msg_sender, |s, c| self.burn_with_memo(s, c)),
                    transferWithMemo(call) => mutate_void(call, msg_sender, |s, c| self.transfer_with_memo(s, c)),
                    transferFromWithMemo(call) => mutate(call, msg_sender, |sender, c| {
                        self.transfer_from_with_memo(sender, c)
                    }),

                    permit(call) => mutate_void(call, msg_sender, |_s, c| self.permit(c)),
                    nonces(call) => view(call, |c| self.nonces(c)),
                    DOMAIN_SEPARATOR(call) => view(call, |_| self.domain_separator())
                }

                IRolesAuth::IRolesAuthCalls {
                    // RolesAuth functions
                    hasRole(call) => view(call, |c| self.has_role(c)),
                    getRoleAdmin(call) => view(call, |c| self.get_role_admin(c)),
                    grantRole(call) => mutate_void(call, msg_sender, |s, c| self.grant_role(s, c)),
                    revokeRole(call) => mutate_void(call, msg_sender, |s, c| self.revoke_role(s, c)),
                    renounceRole(call) => mutate_void(call, msg_sender, |s, c| self.renounce_role(s, c)),
                    setRoleAdmin(call) => mutate_void(call, msg_sender, |s, c| self.set_role_admin(s, c))
                }
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{DataTokenSetup, setup_storage},
        token::{ISSUER_ROLE, PAUSE_ROLE, UNPAUSE_ROLE},
    };
    use alloy::{
        primitives::{Bytes, U256, address},
        sol_types::{SolCall, SolInterface, SolValue},
    };
    use data_rollup_contracts::precompiles::{DataTokenError, IRolesAuth, RolesAuthError};

    #[test]
    fn test_function_selector_dispatch() -> eyre::Result<()> {
        let (_, sender) = setup_storage();

        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut token = DataTokenSetup::create("Test", "TST", sender).apply()?;

            let result = token.call(&Bytes::from([0x12, 0x34, 0x56, 0x78]), sender)?;
            assert!(result.is_revert());

            let result = token.call(&Bytes::from([0x12, 0x34]), sender)?;
            assert!(result.is_revert());

            Ok(())
        })
    }

    #[test]
    fn test_balance_of_calldata_handling() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let sender = Address::random();
        let account = Address::random();
        let test_balance = U256::from(1000);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(account, test_balance)
                .apply()?;

            let balance_of_call = IDataToken::balanceOfCall { account };
            let calldata = balance_of_call.abi_encode();

            let result = token.call(&calldata, sender)?;
            assert!(result.status.is_success());

            let decoded = U256::abi_decode(&result.bytes)?;
            assert_eq!(decoded, test_balance);

            Ok(())
        })
    }

    #[test]
    fn test_mint_updates_storage() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let recipient = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .apply()?;

            let initial_balance =
                token.balance_of(IDataToken::balanceOfCall { account: recipient })?;
            assert_eq!(initial_balance, U256::ZERO);

            let mint_amount = U256::random().min(U256::from(u128::MAX)) % token.supply_cap()?;
            let mint_call = IDataToken::mintCall {
                to: recipient,
                amount: mint_amount,
            };
            let calldata = mint_call.abi_encode();

            let result = token.call(&calldata, admin)?;
            assert!(result.status.is_success());

            let final_balance =
                token.balance_of(IDataToken::balanceOfCall { account: recipient })?;
            assert_eq!(final_balance, mint_amount);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_updates_balances() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let sender = Address::random();
        let recipient = Address::random();
        let transfer_amount = U256::from(300);
        let initial_sender_balance = U256::from(1000);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(sender, initial_sender_balance)
                .apply()?;

            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: sender })?,
                initial_sender_balance
            );
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: recipient })?,
                U256::ZERO
            );

            let transfer_call = IDataToken::transferCall {
                to: recipient,
                amount: transfer_amount,
            };
            let calldata = transfer_call.abi_encode();
            let result = token.call(&calldata, sender)?;
            assert!(result.status.is_success());

            let success = bool::abi_decode(&result.bytes)?;
            assert!(success);

            let final_sender_balance =
                token.balance_of(IDataToken::balanceOfCall { account: sender })?;
            let final_recipient_balance =
                token.balance_of(IDataToken::balanceOfCall { account: recipient })?;

            assert_eq!(
                final_sender_balance,
                initial_sender_balance - transfer_amount
            );
            assert_eq!(final_recipient_balance, transfer_amount);

            Ok(())
        })
    }

    #[test]
    fn test_approve_and_transfer_from() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let owner = Address::random();
        let spender = Address::random();
        let recipient = Address::random();
        let approve_amount = U256::from(500);
        let transfer_amount = U256::from(300);
        let initial_owner_balance = U256::from(1000);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(owner, initial_owner_balance)
                .apply()?;

            let approve_call = IDataToken::approveCall {
                spender,
                amount: approve_amount,
            };
            let calldata = approve_call.abi_encode();
            let result = token.call(&calldata, owner)?;
            assert!(result.status.is_success());
            let success = bool::abi_decode(&result.bytes)?;
            assert!(success);

            let allowance = token.allowance(IDataToken::allowanceCall { owner, spender })?;
            assert_eq!(allowance, approve_amount);

            let transfer_from_call = IDataToken::transferFromCall {
                from: owner,
                to: recipient,
                amount: transfer_amount,
            };
            let calldata = transfer_from_call.abi_encode();
            let result = token.call(&calldata, spender)?;
            assert!(result.status.is_success());
            let success = bool::abi_decode(&result.bytes)?;
            assert!(success);

            // Verify balances
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: owner })?,
                initial_owner_balance - transfer_amount
            );
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: recipient })?,
                transfer_amount
            );

            // Verify allowance was reduced
            let remaining_allowance =
                token.allowance(IDataToken::allowanceCall { owner, spender })?;
            assert_eq!(remaining_allowance, approve_amount - transfer_amount);

            Ok(())
        })
    }

    #[test]
    fn test_pause_and_unpause() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let pauser = Address::random();
        let unpauser = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_role(pauser, *PAUSE_ROLE)
                .with_role(unpauser, *UNPAUSE_ROLE)
                .apply()?;
            assert!(!token.paused()?);

            // Pause the token
            let pause_call = IDataToken::pauseCall {};
            let calldata = pause_call.abi_encode();
            let result = token.call(&calldata, pauser)?;
            assert!(result.status.is_success());
            assert!(token.paused()?);

            // Unpause the token
            let unpause_call = IDataToken::unpauseCall {};
            let calldata = unpause_call.abi_encode();
            let result = token.call(&calldata, unpauser)?;
            assert!(result.status.is_success());
            assert!(!token.paused()?);

            Ok(())
        })
    }

    #[test]
    fn test_burn_functionality() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let burner = Address::random();
        let initial_balance = U256::from(1000);
        let burn_amount = U256::from(300);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(burner, *ISSUER_ROLE)
                .with_mint(burner, initial_balance)
                .apply()?;

            // Check initial state
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: burner })?,
                initial_balance
            );
            assert_eq!(token.total_supply()?, initial_balance);

            // Burn tokens
            let burn_call = IDataToken::burnCall {
                amount: burn_amount,
            };
            let calldata = burn_call.abi_encode();
            let result = token.call(&calldata, burner)?;
            assert!(result.status.is_success());
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: burner })?,
                initial_balance - burn_amount
            );
            assert_eq!(token.total_supply()?, initial_balance - burn_amount);

            Ok(())
        })
    }

    #[test]
    fn test_metadata_functions() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let caller = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test Token", "TEST", admin).apply()?;

            // Test name()
            let name_call = IDataToken::nameCall {};
            let calldata = name_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            // HashMapStorageProvider does not do gas accounting, so we expect 0 here.
            assert!(result.status.is_success());
            let name = String::abi_decode(&result.bytes)?;
            assert_eq!(name, "Test Token");

            // Test symbol()
            let symbol_call = IDataToken::symbolCall {};
            let calldata = symbol_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            assert!(result.status.is_success());
            let symbol = String::abi_decode(&result.bytes)?;
            assert_eq!(symbol, "TEST");

            // Test decimals()
            let decimals_call = IDataToken::decimalsCall {};
            let calldata = decimals_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            assert!(result.status.is_success());
            let decimals = IDataToken::decimalsCall::abi_decode_returns(&result.bytes)?;
            assert_eq!(decimals, 6);

            // Test currency()
            let currency_call = IDataToken::currencyCall {};
            let calldata = currency_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            assert!(result.status.is_success());
            let currency = String::abi_decode(&result.bytes)?;
            assert_eq!(currency, "USD");

            // Test totalSupply()
            let total_supply_call = IDataToken::totalSupplyCall {};
            let calldata = total_supply_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            // HashMapStorageProvider does not do gas accounting, so we expect 0 here.
            assert!(result.status.is_success());
            let total_supply = U256::abi_decode(&result.bytes)?;
            assert_eq!(total_supply, U256::ZERO);

            Ok(())
        })
    }

    #[test]
    fn test_supply_cap_enforcement() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let recipient = Address::random();
        let supply_cap = U256::from(1000);
        let mint_amount = U256::from(1001);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .apply()?;

            let set_cap_call = IDataToken::setSupplyCapCall {
                newSupplyCap: supply_cap,
            };
            let calldata = set_cap_call.abi_encode();
            let result = token.call(&calldata, admin)?;
            assert!(result.status.is_success());

            let mint_call = IDataToken::mintCall {
                to: recipient,
                amount: mint_amount,
            };
            let calldata = mint_call.abi_encode();
            let output = token.call(&calldata, admin)?;
            assert!(output.is_revert());

            let expected: Bytes = DataTokenError::supply_cap_exceeded().selector().into();
            assert_eq!(output.bytes, expected);

            Ok(())
        })
    }

    #[test]
    fn test_role_based_access_control() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let user1 = Address::random();
        let user2 = Address::random();
        let unauthorized = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(user1, *ISSUER_ROLE)
                .apply()?;

            let has_role_call = IRolesAuth::hasRoleCall {
                role: *ISSUER_ROLE,
                account: user1,
            };
            let calldata = has_role_call.abi_encode();
            let result = token.call(&calldata, admin)?;
            assert!(result.status.is_success());
            let has_role = bool::abi_decode(&result.bytes)?;
            assert!(has_role);

            let has_role_call = IRolesAuth::hasRoleCall {
                role: *ISSUER_ROLE,
                account: user2,
            };
            let calldata = has_role_call.abi_encode();
            let result = token.call(&calldata, admin)?;
            let has_role = bool::abi_decode(&result.bytes)?;
            assert!(!has_role);

            let mint_call = IDataToken::mintCall {
                to: user2,
                amount: U256::from(100),
            };
            let calldata = mint_call.abi_encode();
            let output = token.call(&Bytes::from(calldata.clone()), unauthorized)?;
            assert!(output.is_revert());
            let expected: Bytes = RolesAuthError::unauthorized().selector().into();
            assert_eq!(output.bytes, expected);

            let result = token.call(&calldata, user1)?;
            assert!(result.status.is_success());

            Ok(())
        })
    }

    #[test]
    fn test_transfer_with_memo() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let sender = Address::random();
        let recipient = Address::random();
        let transfer_amount = U256::from(100);
        let initial_balance = U256::from(500);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(sender, initial_balance)
                .apply()?;

            let memo = alloy::primitives::B256::from([1u8; 32]);
            let transfer_call = IDataToken::transferWithMemoCall {
                to: recipient,
                amount: transfer_amount,
                memo,
            };
            let calldata = transfer_call.abi_encode();
            let result = token.call(&calldata, sender)?;
            assert!(result.status.is_success());
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: sender })?,
                initial_balance - transfer_amount
            );
            assert_eq!(
                token.balance_of(IDataToken::balanceOfCall { account: recipient })?,
                transfer_amount
            );

            Ok(())
        })
    }

    #[test]
    fn test_call_uninitialized_token_reverts() -> eyre::Result<()> {
        let (mut storage, _) = setup_storage();
        let caller = Address::random();

        StorageCtx::enter(&mut storage, || {
            let uninitialized_addr = address!("20C0000000000000000000000000000000000999");
            let mut token = DataToken::from_address(uninitialized_addr)?;

            let calldata = IDataToken::approveCall {
                spender: Address::random(),
                amount: U256::random(),
            }
            .abi_encode();
            let result = token.call(&calldata, caller)?;

            assert!(result.is_revert());
            let expected: Bytes = DataTokenError::uninitialized().selector().into();
            assert_eq!(result.bytes, expected);

            Ok(())
        })
    }

    #[test]
    fn token_test_selector_coverage() -> eyre::Result<()> {
        use crate::test_util::{assert_full_coverage, check_selector_coverage};
        use data_rollup_contracts::precompiles::{
            IDataToken::IDataTokenCalls, IRolesAuth::IRolesAuthCalls,
        };

        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

            let itoken_unsupported = check_selector_coverage(
                &mut token,
                IDataTokenCalls::SELECTORS,
                "IDataToken",
                |s| IDataTokenCalls::name_by_selector(s),
            );

            let roles_unsupported = check_selector_coverage(
                &mut token,
                IRolesAuthCalls::SELECTORS,
                "IRolesAuth",
                IRolesAuthCalls::name_by_selector,
            );

            assert_full_coverage([itoken_unsupported, roles_unsupported]);
            Ok(())
        })
    }

    #[test]
    fn test_logo_uri_default_read_returns_empty() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let token_address = StorageCtx::enter(&mut storage, || -> eyre::Result<Address> {
            let token = DataTokenSetup::create("Test", "TST", admin).apply()?;
            Ok(token.address())
        })?;

        StorageCtx::enter(&mut storage, || {
            let mut token = DataToken::from_address(token_address)?;

            assert_eq!(token.logo_uri()?, "");

            let calldata = IDataToken::logoURICall {}.abi_encode();
            let result = token.call(&calldata, admin)?;
            assert!(!result.is_revert(), "logoURI() must succeed");
            let decoded = IDataToken::logoURICall::abi_decode_returns(&result.bytes)?;
            assert_eq!(decoded, "");

            Ok(())
        })
    }
}
