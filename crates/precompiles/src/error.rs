//! Unified error handling for DATA rollup precompiles.
//!
//! Provides [`DataPrecompileError`] — the top-level error enum — along with an
//! ABI-selector-based decoder registry for mapping raw revert bytes back to
//! typed error variants.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
};

use crate::{l1_storage::L1StateError, token::DataTokenError};
use alloy::{
    primitives::{FixedBytes, Selector, U256},
    sol_types::{Panic, PanicKind, SolError, SolInterface},
};
use alloy_evm::EvmInternalsError;
use data_rollup_contracts::{
    DataStateError, RollupInboxError, RollupOutboxError, RollupPortalError,
    precompiles::{DataTokenFactoryError, RolesAuthError, UnknownFunctionSelector},
};
use revm::{
    context::journaled_state::JournalLoadError,
    precompile::{PrecompileError, PrecompileHalt, PrecompileOutput, PrecompileResult},
};

/// Top-level error type for shared DATA rollup precompile operations.
#[derive(
    Debug, Clone, PartialEq, Eq, thiserror::Error, derive_more::From, derive_more::TryInto,
)]
pub enum DataPrecompileError {
    /// Error from DataToken token
    #[error("DataToken token error: {0:?}")]
    DataToken(DataTokenError),

    /// Error from DataToken factory
    #[error("DataToken factory error: {0:?}")]
    DataTokenFactory(DataTokenFactoryError),

    /// Error from roles auth
    #[error("Roles auth error: {0:?}")]
    RolesAuthError(RolesAuthError),

    /// EVM panic (i.e. arithmetic under/overflow, out-of-bounds access).
    #[error("Panic({0:?})")]
    Panic(PanicKind),

    /// Internal storage delta underflow that carries the observed slot value for error mapping.
    #[error("Storage delta underflow: current={0}")]
    StorageDeltaUnderflow(U256),

    /// Gas limit exceeded during precompile execution.
    #[error("Gas limit exceeded")]
    OutOfGas,

    /// The calldata's 4-byte selector does not match any known precompile function.
    #[error("Unknown function selector: {0:?}")]
    UnknownFunctionSelector([u8; 4]),

    /// Unrecoverable internal error (e.g. database failure).
    #[error("Fatal precompile error: {0:?}")]
    #[from(skip)]
    Fatal(String),
}

impl From<EvmInternalsError> for DataPrecompileError {
    fn from(value: EvmInternalsError) -> Self {
        match value {
            EvmInternalsError::Database(e) => Self::Fatal(e.to_string()),
        }
    }
}

impl From<JournalLoadError<EvmInternalsError>> for DataPrecompileError {
    fn from(value: JournalLoadError<EvmInternalsError>) -> Self {
        match value {
            JournalLoadError::DBError(e) => Self::from(e),
            JournalLoadError::ColdLoadSkipped => Self::OutOfGas,
        }
    }
}

impl From<JournalLoadError<revm::context::ErasedError>> for DataPrecompileError {
    fn from(value: JournalLoadError<revm::context::ErasedError>) -> Self {
        match value {
            JournalLoadError::DBError(e) => Self::Fatal(e.to_string()),
            JournalLoadError::ColdLoadSkipped => Self::OutOfGas,
        }
    }
}

/// Result type alias for shared DATA rollup precompile operations.
pub type Result<T> = std::result::Result<T, DataPrecompileError>;

/// Result type for rollup-native precompile operations.
pub type RollupResult<T> = core::result::Result<T, RollupPrecompileError>;

/// An error raised while executing a rollup-specific precompile.
///
/// Shared precompile errors retain their original halt/revert/fatal behavior, L1 state failures are
/// fatal, and protocol-specific errors are returned as ABI-encoded EVM reverts.
#[derive(
    Debug, Clone, PartialEq, Eq, thiserror::Error, derive_more::From, derive_more::TryInto,
)]
pub enum RollupPrecompileError {
    /// An error originating in the shared precompile implementation.
    #[error(transparent)]
    Data(DataPrecompileError),
    /// A finalized DATA L1 read failed or conflicted with the active anchor.
    #[error(transparent)]
    L1State(L1StateError),
    /// Error from the RollupPortal.
    #[error("RollupPortal error: {0:?}")]
    Portal(RollupPortalError),
    /// Error from the RollupOutbox.
    #[error("RollupOutbox error: {0:?}")]
    Outbox(RollupOutboxError),
    /// Error from DataState checkpoint validation.
    #[error("DataState error: {0:?}")]
    DataState(DataStateError),
    /// Error from the RollupInbox.
    #[error("RollupInbox error: {0:?}")]
    Inbox(RollupInboxError),
    /// Malformed nested ABI data, matching Solidity's empty revert.
    #[error("malformed ABI calldata")]
    MalformedCalldata,
}

impl DataPrecompileError {
    /// Returns this error's ABI selector. For those variants which can't be encoded as a selector, it returns `FixedBytes<4>::ZERO`.
    pub fn selector(&self) -> FixedBytes<4> {
        match self {
            Self::DataToken(e) => e.selector(),
            Self::DataTokenFactory(e) => e.selector(),
            Self::RolesAuthError(e) => e.selector(),
            Self::UnknownFunctionSelector(selector) => *selector,
            Self::Panic(_) | Self::StorageDeltaUnderflow(_) => Panic::SELECTOR,
            Self::OutOfGas | Self::Fatal(_) => [0, 0, 0, 0],
        }
        .into()
    }

    /// Returns true if this error represents a system-level failure that must be propagated
    /// rather than swallowed, because state may be inconsistent.
    pub fn is_system_error(&self) -> bool {
        match self {
            Self::OutOfGas | Self::Fatal(_) | Self::Panic(_) | Self::StorageDeltaUnderflow(_) => {
                true
            }
            Self::DataToken(_)
            | Self::DataTokenFactory(_)
            | Self::RolesAuthError(_)
            | Self::UnknownFunctionSelector(_) => false,
        }
    }

    /// Creates an arithmetic under/overflow panic error.
    pub fn under_overflow() -> Self {
        Self::Panic(PanicKind::UnderOverflow)
    }

    /// Creates a storage delta underflow that carries the current slot value.
    pub fn storage_delta_underflow(current: U256) -> Self {
        Self::StorageDeltaUnderflow(current)
    }

    /// Creates an enum conversion error panic (Solidity Panic `0x21`).
    pub fn enum_conversion_error() -> Self {
        Self::Panic(PanicKind::EnumConversionError)
    }

    /// Creates an array out-of-bounds panic error.
    pub fn array_oob() -> Self {
        Self::Panic(PanicKind::ArrayOutOfBounds)
    }

    /// ABI-encodes this error and wraps it as a reverted [`PrecompileResult`].
    ///
    /// # Errors
    /// - `PrecompileOutput::halt(PrecompileHalt::OutOfGas, ..)` — if the variant is [`OutOfGas`](Self::OutOfGas)
    /// - `PrecompileError::Fatal` — if the variant is [`Fatal`](Self::Fatal)
    pub fn into_precompile_result(self, gas: u64, reservoir: u64) -> PrecompileResult {
        let bytes = match self {
            Self::DataToken(e) => e.abi_encode().into(),
            Self::DataTokenFactory(e) => e.abi_encode().into(),
            Self::RolesAuthError(e) => e.abi_encode().into(),
            Self::Panic(kind) => {
                let panic = Panic {
                    code: U256::from(kind as u32),
                };

                panic.abi_encode().into()
            }
            Self::StorageDeltaUnderflow(_) => {
                let panic = Panic {
                    code: U256::from(PanicKind::UnderOverflow as u32),
                };

                panic.abi_encode().into()
            }
            Self::OutOfGas => {
                return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir));
            }
            Self::UnknownFunctionSelector(selector) => UnknownFunctionSelector {
                selector: selector.into(),
            }
            .abi_encode()
            .into(),
            Self::Fatal(msg) => {
                return Err(PrecompileError::Fatal(msg));
            }
        };
        Ok(PrecompileOutput::revert(gas, bytes, reservoir))
    }
}

/// Registers all ABI error selectors for a [`SolInterface`] type into the decoder registry.
pub fn add_errors_to_registry<T: SolInterface>(
    registry: &mut DataPrecompileErrorRegistry,
    converter: impl Fn(T) -> DataPrecompileError + 'static + Send + Sync,
) {
    let converter = Arc::new(converter);
    for selector in T::selectors() {
        let converter = Arc::clone(&converter);
        registry.insert(
            selector.into(),
            Box::new(move |data: &[u8]| {
                T::abi_decode(data)
                    .ok()
                    .map(|error| DecodedDataPrecompileError {
                        error: converter(error),
                        revert_bytes: data,
                    })
            }),
        );
    }
}

/// A decoded precompile error together with the raw revert bytes.
pub struct DecodedDataPrecompileError<'a> {
    pub error: DataPrecompileError,
    pub revert_bytes: &'a [u8],
}

/// Maps ABI error selectors to their decoder functions.
pub type DataPrecompileErrorRegistry = HashMap<
    Selector,
    Box<dyn for<'a> Fn(&'a [u8]) -> Option<DecodedDataPrecompileError<'a>> + Send + Sync>,
>;

/// Builds a [`DataPrecompileErrorRegistry`] mapping every known error selector to its decoder.
pub fn error_decoder_registry() -> DataPrecompileErrorRegistry {
    let mut registry: DataPrecompileErrorRegistry = HashMap::new();

    add_errors_to_registry(&mut registry, DataPrecompileError::DataToken);
    add_errors_to_registry(&mut registry, DataPrecompileError::DataTokenFactory);
    add_errors_to_registry(&mut registry, DataPrecompileError::RolesAuthError);

    registry
}

/// Global lazily-initialized registry of all DATA precompile error decoders.
pub static ERROR_REGISTRY: LazyLock<DataPrecompileErrorRegistry> =
    LazyLock::new(error_decoder_registry);

/// Decodes raw revert bytes into a typed [`DecodedDataPrecompileError`] using the global
/// [`ERROR_REGISTRY`], returning `None` if the data is shorter than 4 bytes or the selector
/// is unrecognized.
pub fn decode_error<'a>(data: &'a [u8]) -> Option<DecodedDataPrecompileError<'a>> {
    if data.len() < 4 {
        return None;
    }

    let selector: [u8; 4] = data[0..4].try_into().ok()?;
    ERROR_REGISTRY
        .get(&selector)
        .and_then(|decoder| decoder(data))
}

/// Extension trait to convert an error into a [`PrecompileResult`].
pub trait IntoPrecompileResult {
    /// Converts `self` into a [`PrecompileResult`].
    fn into_precompile_result(self, gas: u64, reservoir: u64) -> PrecompileResult;
}

impl<E: Into<DataPrecompileError>> IntoPrecompileResult for E {
    #[inline]
    fn into_precompile_result(self, gas: u64, reservoir: u64) -> PrecompileResult {
        self.into().into_precompile_result(gas, reservoir)
    }
}

/// Extension trait to convert a [`Result`](core::result::Result) into a [`PrecompileResult`].
pub trait EncodePrecompileResult<T> {
    /// Converts `self` into a [`PrecompileResult`], using `encode_ok` for the success path.
    fn encode_precompile_result(
        self,
        gas: u64,
        reservoir: u64,
        encode_ok: impl FnOnce(T) -> alloy::primitives::Bytes,
    ) -> PrecompileResult;
}

impl<T, E> EncodePrecompileResult<T> for core::result::Result<T, E>
where
    E: IntoPrecompileResult,
{
    fn encode_precompile_result(
        self,
        gas: u64,
        reservoir: u64,
        encode_ok: impl FnOnce(T) -> alloy::primitives::Bytes,
    ) -> PrecompileResult {
        match self {
            Ok(res) => Ok(PrecompileOutput::new(gas, encode_ok(res), reservoir)),
            Err(err) => err.into_precompile_result(gas, reservoir),
        }
    }
}

impl IntoPrecompileResult for RollupPrecompileError {
    fn into_precompile_result(self, gas: u64, reservoir: u64) -> PrecompileResult {
        let data = match self {
            Self::Data(error) => return error.into_precompile_result(gas, reservoir),
            Self::L1State(error) => return Err(error.into()),
            Self::Portal(error) => error.abi_encode(),
            Self::Outbox(error) => error.abi_encode(),
            Self::DataState(error) => error.abi_encode(),
            Self::Inbox(error) => error.abi_encode(),
            Self::MalformedCalldata => Default::default(),
        };
        Ok(PrecompileOutput::revert(gas, data.into(), reservoir))
    }
}

#[cfg(test)]
mod rollup_error_tests {
    use super::*;
    use alloy_primitives::{Address, B256, U256};
    use alloy_sol_types::SolError;
    use data_rollup_contracts::IRollupOutbox;
    use revm::precompile::PrecompileHalt;

    #[test]
    fn outbox_errors_revert_with_exact_abi_data() {
        for (error, expected) in [
            (
                RollupOutboxError::GasLimitTooHigh(IRollupOutbox::GasLimitTooHigh {}),
                IRollupOutbox::GasLimitTooHigh {}.abi_encode(),
            ),
            (
                RollupOutboxError::InvalidWithdrawalCount(IRollupOutbox::InvalidWithdrawalCount {
                    actual: U256::from(1),
                    expected: U256::from(2),
                }),
                IRollupOutbox::InvalidWithdrawalCount {
                    actual: U256::from(1),
                    expected: U256::from(2),
                }
                .abi_encode(),
            ),
        ] {
            let output = RollupPrecompileError::from(error)
                .into_precompile_result(10, 20)
                .unwrap();
            assert!(output.is_revert());
            assert_eq!(output.gas_used, 10);
            assert_eq!(output.reservoir, 20);
            assert_eq!(output.bytes, expected);
        }
    }

    #[test]
    fn other_rollup_and_data_errors_preserve_conversion_behavior() {
        let output = RollupPrecompileError::from(DataPrecompileError::OutOfGas)
            .into_precompile_result(10, 20)
            .unwrap();
        assert_eq!(output.halt_reason(), Some(&PrecompileHalt::OutOfGas));
        assert_eq!(output.reservoir, 20);

        let l1_error = L1StateError::StorageUnavailable {
            account: Address::ZERO,
            slot: B256::ZERO,
            block_number: 1,
            reason: "unavailable".into(),
        };
        assert!(
            RollupPrecompileError::from(l1_error)
                .into_precompile_result(10, 20)
                .is_err(),
            "L1 state failures must remain fatal"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_errors_to_registry_populates_registry() {
        let mut registry: DataPrecompileErrorRegistry = HashMap::new();

        assert!(registry.is_empty());

        add_errors_to_registry(&mut registry, DataPrecompileError::DataToken);

        assert!(!registry.is_empty());

        let insufficient_allowance_selector = DataTokenError::insufficient_allowance().selector();
        assert!(
            registry.contains_key(&insufficient_allowance_selector),
            "Registry should contain InsufficientAllowance selector"
        );
    }

    #[test]
    fn test_error_decoder_registry_is_not_empty() {
        let registry = error_decoder_registry();

        assert!(
            !registry.is_empty(),
            "error_decoder_registry should return a populated registry"
        );

        let token_selector = DataTokenError::insufficient_allowance().selector();
        assert!(registry.contains_key(&token_selector));
    }

    #[test]
    fn test_decode_error_returns_some_for_valid_error() {
        let error = DataTokenError::insufficient_allowance();
        let encoded = error.abi_encode();

        let result = decode_error(&encoded);
        assert!(
            result.is_some(),
            "decode_error should return Some for valid error"
        );

        let decoded = result.unwrap();
        assert!(matches!(decoded.error, DataPrecompileError::DataToken(_)));
    }

    #[test]
    fn test_decode_error_data_length_boundary() {
        // Empty data (len = 0) should return None (0 < 4)
        let result = decode_error(&[]);
        assert!(result.is_none(), "Empty data should return None");

        // 1 byte (len = 1) should return None (1 < 4)
        let result = decode_error(&[0x01]);
        assert!(result.is_none(), "1 byte should return None");

        // 2 bytes (len = 2) should return None (2 < 4)
        let result = decode_error(&[0x01, 0x02]);
        assert!(result.is_none(), "2 bytes should return None");

        // 3 bytes (len = 3) should return None (3 < 4)
        let result = decode_error(&[0x01, 0x02, 0x03]);
        assert!(result.is_none(), "3 bytes should return None");

        // 4 bytes with unknown selector returns None (selector not found)
        let result = decode_error(&[0x00, 0x00, 0x00, 0x00]);
        assert!(
            result.is_none(),
            "Unknown 4-byte selector should return None"
        );

        // 4 bytes with valid selector (exactly at boundary) should succeed
        let error = DataTokenError::insufficient_allowance();
        let encoded = error.abi_encode();
        let result = decode_error(&encoded);
        assert!(
            result.is_some(),
            "Valid error at 4+ bytes should return Some"
        );
    }

    #[test]
    fn test_into_precompile_result_revert() {
        let error = DataPrecompileError::DataToken(DataTokenError::insufficient_allowance());
        let result = error.into_precompile_result(0, 0);

        let output = result.expect("business-logic revert should be Ok");
        assert!(output.status.is_revert());
    }

    #[test]
    fn test_encode_precompile_result_trait_success() {
        let result: Result<u64> = Ok(42);
        let precompile_result = result.encode_precompile_result(0, 0, |val| {
            alloy::primitives::Bytes::from(val.to_be_bytes().to_vec())
        });

        let output = precompile_result.expect("success should be Ok");
        assert!(output.status.is_success());
    }

    #[test]
    fn test_decode_error_with_token_error() {
        // Use insufficient_allowance which has a unique selector (no collision with other errors)
        let error = DataTokenError::insufficient_allowance();
        let encoded = error.abi_encode();

        let result = decode_error(&encoded);
        assert!(result.is_some(), "Should decode DataToken errors");

        let decoded = result.unwrap();
        // Verify it's a DataToken error
        match decoded.error {
            DataPrecompileError::DataToken(_) => {}
            other => panic!("Expected DataToken error, got {other:?}"),
        }
    }
}
