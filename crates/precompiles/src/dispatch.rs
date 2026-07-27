//! ABI dispatch helpers for DATA rollup precompiles.

use crate::{
    EncodePrecompileResult, IntoPrecompileResult, Result, error, input_cost, storage::StorageCtx,
};
use alloy::{
    primitives::{Address, Bytes},
    sol,
    sol_types::{SolCall, SolError},
};
use revm::precompile::{PrecompileHalt, PrecompileOutput, PrecompileResult};

sol! {
    error StaticCallNotAllowed();
}

pub mod typed {
    use super::*;

    /// Dispatches a parameterless view call, encoding the return via `T`.
    #[inline]
    pub fn metadata<T: SolCall, E: IntoPrecompileResult>(
        f: impl FnOnce() -> core::result::Result<T::Return, E>,
    ) -> PrecompileResult {
        f().encode_precompile_result(0, 0, |ret| T::abi_encode_returns(&ret).into())
    }

    /// Dispatches a read-only call with decoded arguments, encoding the return via `T`.
    #[inline]
    pub fn view<T: SolCall, E: IntoPrecompileResult>(
        call: T,
        f: impl FnOnce(T) -> core::result::Result<T::Return, E>,
    ) -> PrecompileResult {
        f(call).encode_precompile_result(0, 0, |ret| T::abi_encode_returns(&ret).into())
    }

    /// Dispatches a state-mutating call that returns ABI-encoded data.
    ///
    /// Rejects static calls with [`StaticCallNotAllowed`].
    #[inline]
    pub fn mutate<T: SolCall, E: IntoPrecompileResult>(
        call: T,
        sender: Address,
        f: impl FnOnce(Address, T) -> core::result::Result<T::Return, E>,
    ) -> PrecompileResult {
        if StorageCtx.is_static() {
            return Ok(PrecompileOutput::revert(
                0,
                StaticCallNotAllowed {}.abi_encode().into(),
                StorageCtx.reservoir(),
            ));
        }
        f(sender, call).encode_precompile_result(0, 0, |ret| T::abi_encode_returns(&ret).into())
    }

    /// Dispatches a state-mutating call that returns no data (e.g. `approve`, `transfer`).
    ///
    /// Rejects static calls with [`StaticCallNotAllowed`].
    #[inline]
    pub fn mutate_void<T: SolCall, E: IntoPrecompileResult>(
        call: T,
        sender: Address,
        f: impl FnOnce(Address, T) -> core::result::Result<(), E>,
    ) -> PrecompileResult {
        if StorageCtx.is_static() {
            return Ok(PrecompileOutput::revert(
                0,
                StaticCallNotAllowed {}.abi_encode().into(),
                StorageCtx.reservoir(),
            ));
        }
        f(sender, call).encode_precompile_result(0, 0, |()| Bytes::new())
    }
}

/// Dispatches a parameterless view call, encoding the return via `T`.
#[inline]
pub fn metadata<T: SolCall>(f: impl FnOnce() -> Result<T::Return>) -> PrecompileResult {
    typed::metadata::<T, crate::error::DataPrecompileError>(f)
}

/// Dispatches a read-only call with decoded arguments, encoding the return via `T`.
#[inline]
pub fn view<T: SolCall>(call: T, f: impl FnOnce(T) -> Result<T::Return>) -> PrecompileResult {
    typed::view::<T, crate::error::DataPrecompileError>(call, f)
}

/// Dispatches a state-mutating call that returns ABI-encoded data.
///
/// Rejects static calls with [`StaticCallNotAllowed`].
#[inline]
pub fn mutate<T: SolCall>(
    call: T,
    sender: Address,
    f: impl FnOnce(Address, T) -> Result<T::Return>,
) -> PrecompileResult {
    typed::mutate::<T, crate::error::DataPrecompileError>(call, sender, f)
}

/// Dispatches a state-mutating call that returns no data (e.g. `approve`, `transfer`).
///
/// Rejects static calls with [`StaticCallNotAllowed`].
#[inline]
pub fn mutate_void<T: SolCall>(
    call: T,
    sender: Address,
    f: impl FnOnce(Address, T) -> Result<()>,
) -> PrecompileResult {
    typed::mutate_void::<T, crate::error::DataPrecompileError>(call, sender, f)
}

/// Deducts the calldata input cost, returning an OOG halt result if insufficient gas.
#[inline]
pub fn charge_input_cost(storage: &mut StorageCtx, calldata: &[u8]) -> Option<PrecompileResult> {
    if storage.deduct_gas(input_cost(calldata.len())).is_err() {
        return Some(Ok(storage.halt_output(PrecompileHalt::OutOfGas)));
    }
    None
}

/// Fills state gas accounting on a [`PrecompileOutput`] from the storage context.
///
/// State gas / reservoir tracking is only set when the EIP-8037-style split is enabled.
/// When disabled, `state_gas_used` must remain 0 to avoid leaking into revm's reservoir
/// accounting and corrupting `tx_gas_used()` via `handle_reservoir_remaining_gas`.
#[inline]
fn fill_state_gas(output: &mut PrecompileOutput, storage: &StorageCtx) {
    if output.is_success() {
        output.gas_refunded = storage.gas_refunded();
    }

    if storage.amsterdam_eip8037_enabled() {
        if output.is_success() {
            // On success: parent takes the child's final reservoir.
            output.reservoir = storage.reservoir();
            output.state_gas_used = storage.state_gas_used();
        } else {
            // On revert or halt: state changes are undone, so ALL state gas returns
            // to the parent's reservoir.
            output.reservoir = storage.state_gas_used() + storage.reservoir();
            output.state_gas_used = 0;
        }
    }
}

/// Decodes and classifies precompile calldata without executing the `decoded` call.
///
/// Handles missing selectors, unknown selectors (ABI-encoded `UnknownFunctionSelector`), and
/// malformed ABI data (empty revert).
#[inline]
pub fn decode_call<T>(
    calldata: &[u8],
    decode: impl FnOnce(&[u8]) -> core::result::Result<T, alloy::sol_types::Error>,
) -> core::result::Result<T, PrecompileResult> {
    if calldata.len() < 4 {
        return Err(missing_selector_result());
    }

    match decode(calldata) {
        Ok(call) => Ok(call),
        Err(alloy::sol_types::Error::UnknownSelector { selector, .. }) => {
            Err(StorageCtx::default().error_result(
                error::DataPrecompileError::UnknownFunctionSelector(*selector),
            ))
        }
        Err(_) => Err(Ok(StorageCtx::default().revert_output(Bytes::new()))),
    }
}

/// Finalizes gas, refund, and state-gas reservoir accounting for a dispatched result.
///
/// This must be called while the [`StorageCtx`] used to execute the call is active.
/// Fatal errors are returned unchanged.
#[inline]
pub fn finalize_dispatch_result(result: PrecompileResult) -> PrecompileResult {
    let storage = StorageCtx::default();
    result.map(|mut output| {
        // TODO: fix this, each precompile handler should either return output with proper gas values or don't return any gas values at all.
        output.gas_used = storage.gas_used();
        fill_state_gas(&mut output, &storage);
        output
    })
}

/// Decodes calldata via [`decode_call`], dispatches to `f`, and finalizes its accounting.
#[inline]
pub fn dispatch_call<T>(
    calldata: &[u8],
    decode: impl FnOnce(&[u8]) -> core::result::Result<T, alloy::sol_types::Error>,
    f: impl FnOnce(T) -> PrecompileResult,
) -> PrecompileResult {
    let call = match decode_call(calldata, decode) {
        Ok(call) => call,
        Err(result) => return result,
    };
    finalize_dispatch_result(f(call))
}

#[macro_export]
macro_rules! dispatch {
    ($calldata:expr, |$call:ident| match $match_call:ident {
        $($iface:ident::$calls:ident {
            $(
                $variant:ident($binding:pat) => $body:expr
            ),* $(,)?
        })+
    } $(,)?) => {
        paste::paste! {{
            #[cfg(debug_assertions)]
            {
                extern crate alloc as __alloc;
                let mut selectors = __alloc::collections::BTreeSet::new();
                $(assert!(
                    <$iface::$calls as alloy::sol_types::SolInterface>::selectors().all(|s| selectors.insert(s)),
                    "duplicate precompile selector in dispatch! macro",
                );)*
            }

            if let Some(selector) = $crate::dispatch::selector_from_calldata($calldata) {
                $(
                    if <$iface::$calls as alloy::sol_types::SolInterface>::valid_selector(selector) {
                        type Calls = $iface::$calls;
                        return $crate::dispatch::dispatch_call($calldata, <Calls as alloy::sol_types::SolInterface>::abi_decode, |$call| match $match_call {
                            $(Calls::$variant($binding) => $body,)*
                        });
                    }
                )*
                return $crate::dispatch::unknown_selector_result($calldata);
            }
            $crate::dispatch::missing_selector_result()
        }}
    };
}

pub use crate::dispatch;

pub fn selector_from_calldata(calldata: &[u8]) -> Option<[u8; 4]> {
    calldata.first_chunk::<4>().copied()
}

pub fn missing_selector_result() -> PrecompileResult {
    let storage = StorageCtx::default();
    Ok(storage.revert_output(Bytes::new()))
}

pub fn unknown_selector_result(calldata: &[u8]) -> PrecompileResult {
    let selector = selector_from_calldata(calldata).expect("calldata len >= 4 after decode");
    StorageCtx::default().error_result(error::DataPrecompileError::UnknownFunctionSelector(
        selector,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        IntoPrecompileResult,
        error::DataPrecompileError,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
    };
    use alloy::{
        primitives::U256,
        sol_types::{SolCall, SolError},
    };
    use revm::precompile::{PrecompileError, PrecompileHalt, PrecompileStatus};

    sol! {
        interface ITestDispatch {
            function get(uint256 value) external view returns (uint256);
            function set(uint256 value) external returns (uint256);
            function clear(uint256 value) external;
        }

        error CustomTypedError(uint256 code);
    }

    enum CustomError {
        Typed(CustomTypedError),
        Data(DataPrecompileError),
    }

    impl IntoPrecompileResult for CustomError {
        fn into_precompile_result(self, gas: u64, reservoir: u64) -> PrecompileResult {
            match self {
                Self::Typed(error) => Ok(PrecompileOutput::revert(
                    gas,
                    error.abi_encode().into(),
                    reservoir,
                )),
                Self::Data(error) => error.into_precompile_result(gas, reservoir),
            }
        }
    }

    #[test]
    fn generic_helpers_encode_success_outputs() -> eyre::Result<()> {
        let output = typed::view(
            ITestDispatch::getCall {
                value: U256::from(41),
            },
            |c| core::result::Result::<_, CustomError>::Ok(c.value + U256::from(1)),
        )?;
        assert!(output.is_success());
        assert_eq!(
            output.bytes,
            ITestDispatch::getCall::abi_encode_returns(&U256::from(42))
        );

        let sender = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let output = typed::mutate(
                ITestDispatch::setCall {
                    value: U256::from(7),
                },
                sender,
                |_, c| core::result::Result::<_, CustomError>::Ok(c.value),
            )?;
            assert!(output.is_success());
            assert_eq!(
                output.bytes,
                ITestDispatch::setCall::abi_encode_returns(&U256::from(7))
            );

            let output = typed::mutate_void(
                ITestDispatch::clearCall {
                    value: U256::from(7),
                },
                sender,
                |_, _| core::result::Result::<_, CustomError>::Ok(()),
            )?;
            assert!(output.is_success());
            assert!(output.bytes.is_empty());
            Ok(())
        })
    }

    #[test]
    fn downstream_typed_error_reverts_with_exact_bytes() -> eyre::Result<()> {
        let error = CustomTypedError {
            code: U256::from(9),
        };
        let output = typed::view(ITestDispatch::getCall { value: U256::ZERO }, |_| {
            core::result::Result::<U256, _>::Err(CustomError::Typed(error.clone()))
        })?;
        assert!(output.is_revert());
        assert_eq!(output.bytes, error.abi_encode());
        Ok(())
    }

    #[test]
    fn data_error_behavior_is_preserved_through_extension_trait() -> eyre::Result<()> {
        let output =
            CustomError::Data(DataPrecompileError::OutOfGas).into_precompile_result(123, 456)?;
        assert!(matches!(
            output.status,
            PrecompileStatus::Halt(PrecompileHalt::OutOfGas)
        ));
        assert_eq!(output.reservoir, 456);

        let error = CustomError::Data(DataPrecompileError::Fatal("boom".into()))
            .into_precompile_result(0, 0)
            .unwrap_err();
        assert!(matches!(error, PrecompileError::Fatal(message) if message == "boom"));
        Ok(())
    }
}
