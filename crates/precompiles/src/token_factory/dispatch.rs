//! ABI dispatch for the [`DataTokenFactory`] precompile.

use crate::{
    Precompile, charge_input_cost, dispatch, mutate, token_factory::DataTokenFactory, view,
};
use alloy::primitives::Address;
use data_rollup_contracts::precompiles::IDataTokenFactory;
use revm::precompile::PrecompileResult;

impl Precompile for DataTokenFactory {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(
            calldata,
            |call| match call {
                IDataTokenFactory::IDataTokenFactoryCalls {
                    createToken_0(call) => mutate(call, msg_sender, |s, c| self.create_token(s, c)),
                    createToken_1(call) => mutate(call, msg_sender, |s, c| self.create_token_with_logo(s, c)),
                    isDataToken(call) => view(call, |c| self.is_token(c.token)),
                    getTokenAddress(call) => view(call, |c| self.get_token_address(c)),
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{assert_full_coverage, check_selector_coverage},
    };
    use alloy::{primitives::B256, sol_types::SolCall};
    use data_rollup_contracts::precompiles::{
        IDataTokenFactory::IDataTokenFactoryCalls, createTokenWithLogoCall,
    };

    #[test]
    fn token_factory_test_selector_coverage() {
        let mut storage = HashMapStorageProvider::new(1);

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenFactory::new();

            let unsupported = check_selector_coverage(
                &mut factory,
                IDataTokenFactoryCalls::SELECTORS,
                "IDataTokenFactory",
                IDataTokenFactoryCalls::name_by_selector,
            );

            assert_full_coverage([unsupported]);
        })
    }

    #[test]
    fn test_create_token_with_logo_dispatches() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenFactory::new();

            let calldata = createTokenWithLogoCall {
                name: "Logo".to_string(),
                symbol: "LOGO".to_string(),
                currency: "USD".to_string(),
                admin: sender,
                salt: B256::ZERO,
                logoURI: String::new(),
            }
            .abi_encode();

            let result = factory.call(&calldata, sender)?;
            assert!(!result.is_revert());

            Ok(())
        })
    }
}
