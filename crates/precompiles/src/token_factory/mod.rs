//! [DataToken] token factory precompile — deploys new [DataToken] tokens at deterministic addresses.
//!
//! [DataToken]: <https://docs.data.xyz/protocol/token>

pub mod dispatch;

use data_precompiles_macros::contract;
pub use data_rollup_contracts::precompiles::{
    DataTokenFactoryError, DataTokenFactoryEvent, IDataTokenFactory, createTokenCall,
    createTokenWithLogoCall,
};

use crate::{
    DATA_TOKEN_FACTORY_ADDRESS,
    error::{DataPrecompileError, Result},
    token::{DATA_TOKEN_PREFIX_BYTES, DataToken, DataTokenError, is_data_token_prefix},
};
use alloy::{
    primitives::{Address, B256, keccak256},
    sol_types::SolValue,
};
use tracing::trace;

/// Number of reserved addresses (0 to RESERVED_SIZE-1) that cannot be deployed via factory
const RESERVED_SIZE: u64 = 1024;

/// Factory contract for deploying new DataToken tokens at deterministic addresses.
///
/// Tokens are deployed at `DataToken_PREFIX || keccak256(sender, salt)[..8]`.
/// The first 1024 addresses are reserved for protocol-deployed tokens.
///
/// The struct fields define the on-chain storage layout; the `#[contract]` macro generates the
/// storage handlers which provide an ergonomic way to interact with the EVM state.
#[contract(addr = DATA_TOKEN_FACTORY_ADDRESS)]
pub struct DataTokenFactory {}

/// Computes the deterministic DataToken address from sender and salt.
/// Returns the address and the lower bytes used for derivation.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn compute_token_address(sender: Address, salt: B256) -> (Address, u64) {
    let hash = keccak256((sender, salt).abi_encode());

    // Take first 8 bytes of hash as lower bytes
    let mut padded = [0u8; 8];
    padded.copy_from_slice(&hash[..8]);
    let lower_bytes = u64::from_be_bytes(padded);

    // Construct the address: DataToken prefix (12 bytes) || hash[..8] (8 bytes)
    let mut address_bytes = [0u8; 20];
    address_bytes[..12].copy_from_slice(&DATA_TOKEN_PREFIX_BYTES);
    address_bytes[12..].copy_from_slice(&hash[..8]);

    (Address::from(address_bytes), lower_bytes)
}

// Precompile functions
impl DataTokenFactory {
    /// Initializes the DataToken factory precompile.
    pub fn initialize(&mut self) -> Result<()> {
        self.__initialize()
    }

    /// Computes the deterministic address for a token given `sender` and `salt`. Reverts if the
    /// derived address falls within the reserved range (lower 8 bytes < `RESERVED_SIZE`).
    ///
    /// # Errors
    /// - `AddressReserved` — the derived address is in the reserved range
    pub fn get_token_address(
        &self,
        call: IDataTokenFactory::getTokenAddressCall,
    ) -> Result<Address> {
        let (address, lower_bytes) = compute_token_address(call.sender, call.salt);

        // Check if address would be in reserved range
        if lower_bytes < RESERVED_SIZE {
            return Err(DataPrecompileError::DataTokenFactory(
                DataTokenFactoryError::address_reserved(),
            ));
        }

        Ok(address)
    }

    /// Returns `true` if `token` has the correct DataToken prefix and has code deployed.
    pub fn is_token(&self, token: Address) -> Result<bool> {
        if !is_data_token_prefix(token) {
            return Ok(false);
        }
        // Check if the token has code deployed (non-empty code hash)
        self.storage
            .with_account_info(token, |info| Ok(!info.is_empty_code_hash()))
    }

    /// Deploys a new DataToken token at a deterministic address derived from `sender` and `salt`.
    ///
    /// Validates that the token does not already exist and the derived address is outside the
    /// reserved range. Initializes the token via [`DataToken::initialize`].
    ///
    /// # Errors
    /// - `TokenAlreadyExists` — a DataToken is already deployed at the derived address
    /// - `AddressReserved` — the derived address is in the reserved range
    pub fn create_token(&mut self, sender: Address, call: createTokenCall) -> Result<Address> {
        trace!(%sender, ?call, "Create token");

        // Compute the deterministic address from sender and salt
        let (token_address, lower_bytes) = compute_token_address(sender, call.salt);

        if self.is_token(token_address)? {
            return Err(DataPrecompileError::DataTokenFactory(
                DataTokenFactoryError::token_already_exists(token_address),
            ));
        }

        // Check if address is in reserved range
        if lower_bytes < RESERVED_SIZE {
            return Err(DataPrecompileError::DataTokenFactory(
                DataTokenFactoryError::address_reserved(),
            ));
        }

        DataToken::from_address(token_address)?.initialize(
            sender,
            &call.name,
            &call.symbol,
            &call.currency,
            call.admin,
        )?;

        self.emit_event(DataTokenFactoryEvent::token_created(
            token_address,
            call.name,
            call.symbol,
            call.currency,
            call.admin,
            call.salt,
        ))?;

        Ok(token_address)
    }

    /// Creates a token and atomically sets its `logoURI` (DATA-1026).
    ///
    /// Behaves identically to [`Self::create_token`] plus, when `logoURI` is
    /// non-empty, writes the URI to the new token's storage and emits
    /// `LogoURIUpdated` from the new token's address with `updater = sender`.
    ///
    /// # Errors
    /// - All errors from [`Self::create_token`]
    /// - `LogoURITooLong` — `bytes(logoURI).length > 256`
    /// - `InvalidLogoURI` — `logoURI` is non-empty and fails validation
    pub fn create_token_with_logo(
        &mut self,
        sender: Address,
        call: createTokenWithLogoCall,
    ) -> Result<Address> {
        // Validate the logo URI up-front so a bad URI does not leave a partially-created token.
        if !call.logoURI.is_empty() {
            crate::token::DataToken::validate_logo_uri(&call.logoURI)?;
        }

        let token_address = self.create_token(
            sender,
            createTokenCall {
                name: call.name,
                symbol: call.symbol,
                currency: call.currency,
                admin: call.admin,
                salt: call.salt,
            },
        )?;

        if !call.logoURI.is_empty() {
            DataToken::from_address(token_address)?.write_logo_uri(sender, call.logoURI)?;
        }

        Ok(token_address)
    }

    /// Deploys a DataToken token at a reserved address (lower 8 bytes < `RESERVED_SIZE`). Used
    /// during genesis to bootstrap protocol tokens like dataUSD.
    ///
    /// # Errors
    /// - `InvalidToken` — `address` does not have the DataToken prefix
    /// - `TokenAlreadyExists` — a DataToken is already deployed at `address`
    /// - `AddressNotReserved` — the address is outside the reserved range
    pub fn create_token_reserved_address(
        &mut self,
        address: Address,
        name: &str,
        symbol: &str,
        currency: &str,
        admin: Address,
    ) -> Result<Address> {
        // Validate that the address has a DataToken prefix
        if !is_data_token_prefix(address) {
            return Err(DataTokenError::invalid_token().into());
        }

        // Validate that the address is not already deployed
        if self.is_token(address)? {
            return Err(DataPrecompileError::DataTokenFactory(
                DataTokenFactoryError::token_already_exists(address),
            ));
        }

        // Validate that the address is within the reserved range
        // Reserved addresses have their last 8 bytes represent a value < RESERVED_SIZE
        let mut padded = [0u8; 8];
        padded.copy_from_slice(&address.as_slice()[12..]);
        let lower_bytes = u64::from_be_bytes(padded);
        if lower_bytes >= RESERVED_SIZE {
            return Err(DataPrecompileError::DataTokenFactory(
                DataTokenFactoryError::address_not_reserved(),
            ));
        }

        let mut token = DataToken::from_address(address)?;
        token.initialize(admin, name, symbol, currency, admin)?;

        self.emit_event(DataTokenFactoryEvent::token_created(
            address,
            name.into(),
            symbol.into(),
            currency.into(),
            admin,
            B256::ZERO,
        ))?;

        Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DATA_USD_ADDRESS,
        error::DataPrecompileError,
        storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::DataTokenSetup,
    };
    use alloy::primitives::{Address, address};

    #[test]
    fn test_is_initialized() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenFactory::new();

            // Factory should not be initialized before initialize() call
            assert!(!factory.is_initialized()?);

            // After initialize(), factory should be initialized
            factory.initialize()?;
            assert!(factory.is_initialized()?);

            // Creating a new handle should still see initialized state
            let factory2 = DataTokenFactory::new();
            assert!(factory2.is_initialized()?);

            Ok(())
        })
    }

    #[test]
    fn test_is_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            // Initialize dataUSD
            let _data_usd = DataTokenSetup::data_usd(sender).apply()?;

            let factory = DataTokenFactory::new();

            // DATA_USD should be valid (has code deployed)
            assert!(factory.is_token(DATA_USD_ADDRESS)?);

            // Address with DataToken prefix but no code should be invalid
            let no_code_token = address!("20C0000000000000000000000000000000000002");
            assert!(!factory.is_token(no_code_token)?);

            // Random address (wrong prefix) should be invalid
            assert!(!factory.is_token(Address::random())?);

            // Create a token via factory and verify it's valid
            let token = DataTokenSetup::create("Test", "TST", sender).apply()?;
            assert!(factory.is_token(token.address())?);

            Ok(())
        })
    }

    #[test]
    fn test_get_token_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);

        StorageCtx::enter(&mut storage, || {
            let factory = DataTokenFactory::new();
            let sender = Address::random();
            let salt = B256::random();

            // get_token_address should return same address as compute_token_address
            let call = IDataTokenFactory::getTokenAddressCall { sender, salt };
            let address = factory.get_token_address(call)?;
            let (expected, _) = compute_token_address(sender, salt);
            assert_eq!(address, expected);

            // Calling with same params should be deterministic
            let call2 = IDataTokenFactory::getTokenAddressCall { sender, salt };
            assert_eq!(factory.get_token_address(call2)?, address);

            Ok(())
        })
    }

    #[test]
    fn test_compute_token_address_deterministic() {
        let sender1 = Address::random();
        let sender2 = Address::random();
        let salt1 = B256::random();
        let salt2 = B256::random();

        let (addr0, lower0) = compute_token_address(sender1, salt1);
        let (addr1, lower1) = compute_token_address(sender1, salt1);
        assert_eq!(addr0, addr1);
        assert_eq!(lower0, lower1);

        // Same salt with different senders should produce different addresses
        let (addr2, lower2) = compute_token_address(sender1, salt1);
        let (addr3, lower3) = compute_token_address(sender2, salt1);
        assert_ne!(addr2, addr3);
        assert_ne!(lower2, lower3);

        // Same sender with different salts should produce different addresses
        let (addr4, lower4) = compute_token_address(sender1, salt1);
        let (addr5, lower5) = compute_token_address(sender1, salt2);
        assert_ne!(addr4, addr5);
        assert_ne!(lower4, lower5);

        // All addresses should have DataToken prefix
        assert!(is_data_token_prefix(addr1));
        assert!(is_data_token_prefix(addr2));
        assert!(is_data_token_prefix(addr3));
        assert!(is_data_token_prefix(addr4));
        assert!(is_data_token_prefix(addr5));
    }

    #[test]
    fn test_create_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenSetup::factory()?;
            factory.clear_emitted_events();

            let salt1 = B256::random();
            let salt2 = B256::random();
            let call1 = createTokenCall {
                name: "Test Token 1".to_string(),
                symbol: "TEST1".to_string(),
                currency: "USD".to_string(),
                admin: sender,
                salt: salt1,
            };
            let call2 = createTokenCall {
                name: "Test Token 2".to_string(),
                symbol: "TEST2".to_string(),
                currency: "USD".to_string(),
                admin: sender,
                salt: salt2,
            };

            let token_addr_1 = factory.create_token(sender, call1.clone())?;
            let token_addr_2 = factory.create_token(sender, call2.clone())?;

            // Verify addresses are different
            assert_ne!(token_addr_1, token_addr_2);

            // Verify addresses have DataToken prefix
            assert!(is_data_token_prefix(token_addr_1));
            assert!(is_data_token_prefix(token_addr_2));

            // Verify tokens are valid DataTokens
            assert!(factory.is_token(token_addr_1)?);
            assert!(factory.is_token(token_addr_2)?);

            // Verify event emission
            factory.assert_emitted_events(vec![
                DataTokenFactoryEvent::token_created(
                    token_addr_1,
                    call1.name,
                    call1.symbol,
                    call1.currency,
                    call1.admin,
                    call1.salt,
                ),
                DataTokenFactoryEvent::token_created(
                    token_addr_2,
                    call2.name,
                    call2.symbol,
                    call2.currency,
                    call2.admin,
                    call2.salt,
                ),
            ]);

            Ok(())
        })
    }

    #[test]
    fn test_create_token_selector_and_event_match_quote_free_abi() {
        use alloy::sol_types::{SolCall, SolEvent};

        assert_eq!(
            createTokenCall::SELECTOR,
            [0x44, 0x19, 0x10, 0x45],
            "createToken selector must match the quote-free ABI"
        );

        assert_eq!(
            IDataTokenFactory::TokenCreated::SIGNATURE_HASH,
            alloy::primitives::b256!(
                "e68205f911ff80d40e546636f962bb81c950a7ffcdf3452f741474f343dec94b"
            ),
            "TokenCreated topic0 must match the quote-free ABI"
        );
    }

    #[test]
    fn test_create_token_with_logo() -> eyre::Result<()> {
        use alloy::sol_types::SolEvent;
        use data_rollup_contracts::precompiles::IDataToken;

        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        // Use a distinct `admin` to lock in the spec-mandated
        // `updater = msg.sender` semantics for the deploy-time
        // `LogoURIUpdated` event (DATA-1026).
        let admin = Address::random();
        assert_ne!(sender, admin);

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenSetup::factory()?;
            factory.clear_emitted_events();

            let salt = B256::random();
            let logo_uri = "https://example.com/icon.svg".to_string();
            let call = createTokenWithLogoCall {
                name: "Logo Token".to_string(),
                symbol: "LOGO".to_string(),
                currency: "USD".to_string(),
                admin,
                salt,
                logoURI: logo_uri.clone(),
            };

            let token_addr = factory.create_token_with_logo(sender, call.clone())?;

            // Token deployed correctly
            assert!(is_data_token_prefix(token_addr));
            assert!(factory.is_token(token_addr)?);

            // logoURI is stored on the new token
            let token = DataToken::from_address(token_addr)?;
            assert_eq!(token.logo_uri()?, logo_uri);

            // The deploy-time LogoURIUpdated event uses `updater = msg.sender`
            // per DATA-1026.
            let logo_topic = IDataToken::LogoURIUpdated::SIGNATURE_HASH;
            let logo_event = token
                .emitted_events()
                .iter()
                .find(|e| e.topics().first() == Some(&logo_topic))
                .expect("LogoURIUpdated event missing")
                .clone();
            let decoded =
                IDataToken::LogoURIUpdated::decode_log_data(&logo_event).expect("decode log");
            assert_eq!(decoded.updater, sender);
            assert_eq!(decoded.newLogoURI, logo_uri);

            // Factory emits TokenCreated with the quote-free signature.
            factory.assert_emitted_events(vec![DataTokenFactoryEvent::TokenCreated(
                IDataTokenFactory::TokenCreated {
                    token: token_addr,
                    name: call.name,
                    symbol: call.symbol,
                    currency: call.currency,
                    admin: call.admin,
                    salt: call.salt,
                },
            )]);

            Ok(())
        })
    }

    #[test]
    fn test_create_token_with_logo_empty_uri_skips_event() -> eyre::Result<()> {
        use alloy::sol_types::SolEvent;
        use data_rollup_contracts::precompiles::IDataToken;

        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenSetup::factory()?;
            factory.clear_emitted_events();

            let token_addr = factory.create_token_with_logo(
                sender,
                createTokenWithLogoCall {
                    name: "Empty Logo".to_string(),
                    symbol: "EMPTY".to_string(),
                    currency: "USD".to_string(),
                    admin: sender,
                    salt: B256::random(),
                    logoURI: String::new(),
                },
            )?;

            // logoURI remains the default (empty)
            let token = DataToken::from_address(token_addr)?;
            assert_eq!(token.logo_uri()?, "");

            // No LogoURIUpdated event was emitted on the new token
            let logo_topic = IDataToken::LogoURIUpdated::SIGNATURE_HASH;
            assert!(
                !token
                    .emitted_events()
                    .iter()
                    .any(|e| e.topics().first() == Some(&logo_topic)),
                "LogoURIUpdated should not be emitted when logoURI is empty"
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_with_logo_rejects_atomically() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenSetup::factory()?;
            let salt = B256::random();

            let call = |logo_uri: &str| createTokenWithLogoCall {
                name: "Tok".to_string(),
                symbol: "TOK".to_string(),
                currency: "USD".to_string(),
                admin: sender,
                salt,
                logoURI: logo_uri.to_string(),
            };

            // (a1) Length cap: 257 bytes — one over the limit. Valid scheme
            // so we exercise the length check, not the URI/scheme check.
            let prefix = "https://example.com/";
            let too_long = format!("{prefix}{}", "a".repeat(257 - prefix.len()));
            assert_eq!(too_long.len(), 257);
            assert!(matches!(
                factory.create_token_with_logo(sender, call(&too_long)),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::LogoURITooLong(_)
                ))
            ));

            // (a2) Disallowed scheme — `javascript:` is the canonical example
            // from the spec's security considerations.
            assert!(matches!(
                factory.create_token_with_logo(sender, call("javascript:alert(1)")),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::InvalidLogoURI(_)
                ))
            ));

            // (b) Atomicity: the same salt is reusable with a valid URI,
            // proving no partial token was left behind by either rejection.
            let token =
                factory.create_token_with_logo(sender, call("https://example.com/icon.svg"))?;
            assert!(factory.is_token(token)?);

            Ok(())
        })
    }

    #[test]
    fn test_create_token_already_deployed() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenSetup::factory()?;
            DataTokenSetup::data_usd(sender).apply()?;

            let salt = B256::random();
            let create_token_call = createTokenCall {
                name: "Test Token".to_string(),
                symbol: "TEST".to_string(),
                currency: "USD".to_string(),
                admin: sender,
                salt,
            };

            let token = factory.create_token(sender, create_token_call.clone())?;
            let result = factory.create_token(sender, create_token_call);
            assert_eq!(
                result.unwrap_err(),
                DataPrecompileError::DataTokenFactory(DataTokenFactoryError::TokenAlreadyExists(
                    IDataTokenFactory::TokenAlreadyExists { token }
                ))
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_invalid_prefix() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenFactory::new();
            factory.initialize()?;

            let result = factory.create_token_reserved_address(
                Address::random(), // No DataToken prefix
                "Test",
                "TST",
                "USD",
                admin,
            );

            assert_eq!(
                result.unwrap_err(),
                DataPrecompileError::DataToken(DataTokenError::invalid_token())
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_already_deployed() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = DataTokenFactory::new();
            factory.initialize()?;

            factory.create_token_reserved_address(
                DATA_USD_ADDRESS,
                "dataUSD",
                "dataUSD",
                "USD",
                admin,
            )?;

            let result = factory.create_token_reserved_address(
                DATA_USD_ADDRESS,
                "dataUSD",
                "dataUSD",
                "USD",
                admin,
            );

            assert_eq!(
                result.unwrap_err(),
                DataPrecompileError::DataTokenFactory(DataTokenFactoryError::token_already_exists(
                    DATA_USD_ADDRESS
                ))
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_non_reserved_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let _data_usd = DataTokenSetup::data_usd(admin).apply()?;
            let mut factory = DataTokenFactory::new();

            // 0x9999 = 39321 > 1024 (RESERVED_SIZE)
            let non_reserved = address!("20C0000000000000000000000000000000009999");

            let result =
                factory.create_token_reserved_address(non_reserved, "Test", "TST", "USD", admin);

            assert_eq!(
                result.unwrap_err(),
                DataPrecompileError::DataTokenFactory(DataTokenFactoryError::address_not_reserved())
            );

            Ok(())
        })
    }

    #[test]
    fn test_compute_token_address_returns_non_default() {
        let sender = Address::random();
        let salt = B256::random();

        let (address, lower_bytes) = compute_token_address(sender, salt);

        // Address should NOT be default
        assert_ne!(address, Address::ZERO);

        // Address should have DataToken prefix
        assert!(is_data_token_prefix(address));

        // Same inputs should produce same outputs (deterministic)
        let (address2, lower_bytes2) = compute_token_address(sender, salt);
        assert_eq!(address, address2);
        assert_eq!(lower_bytes, lower_bytes2);

        // Different sender should produce different outputs
        let (address3, _) = compute_token_address(Address::random(), salt);
        assert_ne!(address, address3);

        // Different salt should produce different outputs
        let (address4, _) = compute_token_address(sender, B256::random());
        assert_ne!(address, address4);
    }

    #[test]
    fn test_get_token_address_returns_correct_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let factory = DataTokenFactory::new();

            // Use a salt that produces non-reserved address
            let salt = B256::repeat_byte(0xFF);

            let address = factory
                .get_token_address(IDataTokenFactory::getTokenAddressCall { sender, salt })?;

            // Address should NOT be default
            assert_ne!(address, Address::ZERO);

            // Should have DataToken prefix
            assert!(is_data_token_prefix(address));

            // Should be deterministic
            let address2 = factory
                .get_token_address(IDataTokenFactory::getTokenAddressCall { sender, salt })?;
            assert_eq!(address, address2);

            Ok(())
        })
    }

    #[test]
    fn test_is_token_returns_correct_boolean() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let factory = DataTokenFactory::new();

            // Non-DataToken address should return false
            let non_token = Address::random();
            assert!(
                !factory.is_token(non_token)?,
                "Non-DataToken address should return false"
            );

            // DATA_USD before deployment should return false (no code)
            assert!(
                !factory.is_token(DATA_USD_ADDRESS)?,
                "Undeployed DataToken should return false"
            );

            // Deploy dataUSD
            DataTokenSetup::data_usd(admin).apply()?;

            // Now DATA_USD should return true
            assert!(
                factory.is_token(DATA_USD_ADDRESS)?,
                "Deployed DataToken should return true"
            );

            Ok(())
        })
    }

    #[test]
    fn test_get_token_address_reserved_boundary() {
        let sender = Address::ZERO;
        let salt = B256::repeat_byte(0xAB);
        let (_, lower_bytes) = compute_token_address(sender, salt);
        assert!(
            lower_bytes >= RESERVED_SIZE,
            "compute_token_address should produce non-reserved addresses for typical salts"
        );
    }
}
