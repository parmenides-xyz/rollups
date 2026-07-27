//! [DataToken] token standard — Data's native fungible token implementation.
//!
//! Provides ERC-20-like balances, allowances, and transfers with Data extensions:
//! role-based access control, pausability, supply caps, and EIP-2612 permits.
//!
//! [DataToken]: <https://docs.data.xyz/protocol/token>

pub mod dispatch;
pub mod roles;

pub use data_rollup_contracts::precompiles::{
    DataTokenError, DataTokenEvent, IDataToken, IRolesAuth, RolesAuthError, RolesAuthEvent,
    USD_CURRENCY,
};

// Re-export the generated slots module for external access to storage slot constants
pub use slots as token_slots;

use crate::{
    ROLLUP_FEE_MANAGER_ADDRESS,
    error::{DataPrecompileError, Result},
    storage::{Handler, Mapping},
    token::roles::DEFAULT_ADMIN_ROLE,
};
use alloy::{
    primitives::{Address, B256, U256, keccak256, uint},
    sol_types::SolValue,
};
use data_precompiles_macros::contract;
use data_rollup_contracts::precompiles::DECIMALS as DataToken_DECIMALS;
use std::sync::LazyLock;
use tracing::trace;

/// u128::MAX as U256
pub const U128_MAX: U256 = uint!(0xffffffffffffffffffffffffffffffff_U256);

/// DataToken token address prefix (12 bytes): 0x20C000000000000000000000
pub const DATA_TOKEN_PREFIX_BYTES: [u8; 12] = [
    0x20, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Returns true if `address` carries the reserved DataToken prefix.
pub fn is_data_token_prefix(address: Address) -> bool {
    address.as_slice().starts_with(&DATA_TOKEN_PREFIX_BYTES)
}

/// Validates that the given token's currency is `"USD"`.
///
/// # Errors
/// - `InvalidToken` — address does not have the DataToken prefix
/// - `InvalidCurrency` — token currency is not `"USD"`
pub fn validate_usd_currency(token: Address) -> Result<()> {
    if DataToken::from_address(token)?.currency()? != USD_CURRENCY {
        return Err(DataTokenError::invalid_currency().into());
    }
    Ok(())
}

/// DataToken token contract — the native token standard on Data.
///
/// Implements ERC-20-like functionality (balances, allowances, transfers) with additional
/// features: role-based access control, pausability, and supply caps.
///
/// Each token lives at a deterministic address with the `0x20C0` prefix.
///
/// The struct fields define the on-chain storage layout; the `#[contract]` macro generates the
/// storage handlers which provide an ergonomic way to interact with the EVM state.
#[contract]
pub struct DataToken {
    // RolesAuth
    roles: Mapping<Address, Mapping<B256, bool>>,
    role_admins: Mapping<B256, B256>,

    // DataToken Metadata
    name: String,
    symbol: String,
    currency: String,
    // Token logo URI. Empty by default because unwritten storage decodes as
    // Solidity's empty short string.
    logo_uri: String,

    // DataToken Token
    total_supply: U256,
    balances: Mapping<Address, U256>,
    allowances: Mapping<Address, Mapping<Address, U256>>,
    permit_nonces: Mapping<Address, U256>,
    paused: bool,
    supply_cap: U256,
    // Unused slot, kept for storage layout compatibility
    _salts: Mapping<B256, bool>,
}

/// EIP-712 Permit typehash: keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")
pub static PERMIT_TYPEHASH: LazyLock<B256> = LazyLock::new(|| {
    keccak256(b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")
});

/// EIP-712 domain separator typehash
pub static EIP712_DOMAIN_TYPEHASH: LazyLock<B256> = LazyLock::new(|| {
    keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
});

/// EIP-712 version hash: keccak256("1")
pub static VERSION_HASH: LazyLock<B256> = LazyLock::new(|| keccak256(b"1"));

/// Role hash for pausing token transfers.
pub static PAUSE_ROLE: LazyLock<B256> = LazyLock::new(|| keccak256(b"PAUSE_ROLE"));
/// Role hash for unpausing token transfers.
pub static UNPAUSE_ROLE: LazyLock<B256> = LazyLock::new(|| keccak256(b"UNPAUSE_ROLE"));
/// Role hash for minting new tokens.
pub static ISSUER_ROLE: LazyLock<B256> = LazyLock::new(|| keccak256(b"ISSUER_ROLE"));

impl DataToken {
    /// Returns the token name.
    pub fn name(&self) -> Result<String> {
        self.name.read()
    }

    /// Returns the token symbol.
    pub fn symbol(&self) -> Result<String> {
        self.symbol.read()
    }

    /// Returns the token decimals (always 6 for DataToken).
    pub fn decimals(&self) -> Result<u8> {
        Ok(DataToken_DECIMALS)
    }

    /// Returns the token's currency denomination (e.g. `"USD"`).
    pub fn currency(&self) -> Result<String> {
        self.currency.read()
    }

    /// Returns the logo URI for this token (DATA-1026).
    ///
    /// Returns an empty string if not set.
    pub fn logo_uri(&self) -> Result<String> {
        self.logo_uri.read()
    }

    /// Returns the current total supply.
    pub fn total_supply(&self) -> Result<U256> {
        self.total_supply.read()
    }

    /// Returns the maximum mintable supply.
    pub fn supply_cap(&self) -> Result<U256> {
        self.supply_cap.read()
    }

    /// Returns whether the token is currently paused.
    pub fn paused(&self) -> Result<bool> {
        self.paused.read()
    }

    /// Returns the PAUSE_ROLE constant
    ///
    /// This role identifier grants permission to pause the token contract.
    /// The role is computed as `keccak256("PAUSE_ROLE")`.
    pub fn pause_role() -> B256 {
        *PAUSE_ROLE
    }

    /// Returns the UNPAUSE_ROLE constant
    ///
    /// This role identifier grants permission to unpause the token contract.
    /// The role is computed as `keccak256("UNPAUSE_ROLE")`.
    pub fn unpause_role() -> B256 {
        *UNPAUSE_ROLE
    }

    /// Returns the ISSUER_ROLE constant
    ///
    /// This role identifier grants permission to mint and burn tokens.
    /// The role is computed as `keccak256("ISSUER_ROLE")`.
    pub fn issuer_role() -> B256 {
        *ISSUER_ROLE
    }

    /// Returns the token balance of `account`.
    pub fn balance_of(&self, call: IDataToken::balanceOfCall) -> Result<U256> {
        self.balances[call.account].read()
    }

    /// Returns the remaining allowance that `spender` can transfer on behalf of `owner`.
    pub fn allowance(&self, call: IDataToken::allowanceCall) -> Result<U256> {
        self.allowances[call.owner][call.spender].read()
    }

    /// Sets a new supply cap. Must be ≥ current total supply and ≤ [`U128_MAX`].
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `DEFAULT_ADMIN_ROLE`
    /// - `InvalidSupplyCap` — new cap is below current total supply
    /// - `SupplyCapExceeded` — new cap exceeds [`U128_MAX`]
    pub fn set_supply_cap(
        &mut self,
        msg_sender: Address,
        call: IDataToken::setSupplyCapCall,
    ) -> Result<()> {
        self.check_role(msg_sender, DEFAULT_ADMIN_ROLE)?;
        if call.newSupplyCap < self.total_supply()? {
            return Err(DataTokenError::invalid_supply_cap().into());
        }

        if call.newSupplyCap > U128_MAX {
            return Err(DataTokenError::supply_cap_exceeded().into());
        }

        self.supply_cap.write(call.newSupplyCap)?;

        self.emit_event(DataTokenEvent::supply_cap_update(
            msg_sender,
            call.newSupplyCap,
        ))
    }

    // ========== DATA-1026: Logo URI ==========

    /// Maximum byte length of a token logo URI (DATA-1026).
    pub const MAX_LOGO_URI_BYTES: usize = 256;

    /// Allowlist of ASCII-case-insensitive URI schemes accepted for [`Self::set_logo_uri`].
    ///
    /// DATA-1026 guarantees that the protocol validates the scheme prefix to make integration easier
    /// and reject obviously dangerous values (e.g. `javascript:`). What the consumer does with the URI
    /// afterwards (rendering, fetching, etc.) is out of scope and remains the consumer's responsibility.
    pub const ALLOWED_LOGO_URI_SCHEMES: &'static [&'static str] =
        &["https", "http", "ipfs", "data"];

    /// Validates a logo URI against the DATA-1026 protocol rules:
    /// - length ≤ [`Self::MAX_LOGO_URI_BYTES`]
    /// - syntactically well-formed URI schemes in [`Self::ALLOWED_LOGO_URI_SCHEMES`].
    ///
    /// Empty strings are accepted unconditionally.
    pub(crate) fn validate_logo_uri(uri: &str) -> Result<()> {
        if uri.len() > Self::MAX_LOGO_URI_BYTES {
            return Err(DataTokenError::logo_uri_too_long().into());
        }
        if !uri.is_empty() && !Self::is_allowed_logo_uri(uri) {
            return Err(DataTokenError::invalid_logo_uri().into());
        }
        Ok(())
    }

    fn is_allowed_logo_uri(uri: &str) -> bool {
        let Some((scheme, _rest)) = uri.split_once(':') else {
            return false;
        };

        let mut bytes = scheme.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }

        Self::ALLOWED_LOGO_URI_SCHEMES
            .iter()
            .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    }

    /// Sets the logo URI for this token (DATA-1026). Empty strings are valid
    /// and clear the URI.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `DEFAULT_ADMIN_ROLE`
    /// - `LogoURITooLong` — `bytes(newLogoURI).length > 256`
    /// - `InvalidLogoURI` — `newLogoURI` is non-empty and either has no
    ///   parseable scheme (RFC 3986 §3.1) or its scheme is not in
    ///   [`Self::ALLOWED_LOGO_URI_SCHEMES`]
    pub fn set_logo_uri(
        &mut self,
        msg_sender: Address,
        call: IDataToken::setLogoURICall,
    ) -> Result<()> {
        self.check_role(msg_sender, DEFAULT_ADMIN_ROLE)?;
        self.write_logo_uri(msg_sender, call.newLogoURI)
    }

    /// Internal helper: runs [`Self::validate_logo_uri`] (length cap + scheme allowlist), stores the
    /// value, and emits `LogoURIUpdated`.
    ///
    /// **IMPORTANT:** this function performs NO role check. It is the caller's responsibility.
    pub(crate) fn write_logo_uri(&mut self, updater: Address, new_logo_uri: String) -> Result<()> {
        Self::validate_logo_uri(&new_logo_uri)?;

        self.logo_uri.write(new_logo_uri.clone())?;

        self.emit_event(DataTokenEvent::LogoURIUpdated(IDataToken::LogoURIUpdated {
            updater,
            newLogoURI: new_logo_uri,
        }))
    }

    // ========== End DATA-1026 ==========

    /// Pauses all token transfers.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `PAUSE_ROLE`
    pub fn pause(&mut self, msg_sender: Address, _call: IDataToken::pauseCall) -> Result<()> {
        self.check_role(msg_sender, *PAUSE_ROLE)?;
        self.paused.write(true)?;

        self.emit_event(DataTokenEvent::pause_state_update(msg_sender, true))
    }

    /// Unpauses token transfers.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `UNPAUSE_ROLE`
    pub fn unpause(&mut self, msg_sender: Address, _call: IDataToken::unpauseCall) -> Result<()> {
        self.check_role(msg_sender, *UNPAUSE_ROLE)?;
        self.paused.write(false)?;

        self.emit_event(DataTokenEvent::pause_state_update(msg_sender, false))
    }

    // Token operations

    /// Mints `amount` tokens to `to`:
    /// - Validates the recipient and supply cap
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold the `ISSUER_ROLE` role
    /// - `ContractPaused` — token is paused
    /// - `InvalidRecipient` — recipient is zero or a DataToken prefix address
    /// - `SupplyCapExceeded` — minting would push total supply above the cap
    pub fn mint(&mut self, msg_sender: Address, call: IDataToken::mintCall) -> Result<()> {
        let (total_supply, to) = self.validate_mint(msg_sender, call.to, call.amount)?;

        self._mint(&to, total_supply, call.amount)?;
        self.emit_event(DataTokenEvent::mint(call.to, call.amount))?;

        Ok(())
    }

    /// Like [`Self::mint`], but attaches a 32-byte memo.
    pub fn mint_with_memo(
        &mut self,
        msg_sender: Address,
        call: IDataToken::mintWithMemoCall,
    ) -> Result<()> {
        let (total_supply, to) = self.validate_mint(msg_sender, call.to, call.amount)?;

        self._mint(&to, total_supply, call.amount)?;
        self.emit_event(DataTokenEvent::transfer_with_memo(
            Address::ZERO,
            call.to,
            call.amount,
            call.memo,
        ))?;
        self.emit_event(DataTokenEvent::mint(call.to, call.amount))?;
        Ok(())
    }

    /// Internal helper to mint new tokens and update balances.
    pub(crate) fn _mint(&mut self, to: &Recipient, total_supply: U256, amount: U256) -> Result<()> {
        let new_supply = total_supply
            .checked_add(amount)
            .ok_or(DataPrecompileError::under_overflow())?;

        let supply_cap = self.supply_cap()?;
        if new_supply > supply_cap {
            return Err(DataTokenError::supply_cap_exceeded().into());
        }

        self.set_total_supply(new_supply)?;
        self.increment_balance(to.target, amount)?;

        self.emit_event(to.build_transfer_event(Address::ZERO, amount))
    }

    /// Burns `amount` from the caller's balance and reduces total supply.
    ///
    /// # Errors
    /// - `ContractPaused` — token is paused
    /// - `Unauthorized` — caller does not hold the `ISSUER_ROLE` role
    /// - `InsufficientBalance` — caller balance lower than burn amount
    pub fn burn(&mut self, msg_sender: Address, call: IDataToken::burnCall) -> Result<()> {
        self._burn(msg_sender, call.amount)?;
        self.emit_event(DataTokenEvent::burn(msg_sender, call.amount))
    }

    /// Like [`Self::burn`], but attaches a 32-byte memo.
    pub fn burn_with_memo(
        &mut self,
        msg_sender: Address,
        call: IDataToken::burnWithMemoCall,
    ) -> Result<()> {
        self._burn(msg_sender, call.amount)?;

        self.emit_event(DataTokenEvent::transfer_with_memo(
            msg_sender,
            Address::ZERO,
            call.amount,
            call.memo,
        ))?;
        self.emit_event(DataTokenEvent::burn(msg_sender, call.amount))
    }

    fn _burn(&mut self, msg_sender: Address, amount: U256) -> Result<()> {
        self.check_not_paused()?;
        self.check_role(msg_sender, *ISSUER_ROLE)?;

        self._transfer(msg_sender, &Recipient::direct(Address::ZERO), amount)?;

        let total_supply = self.total_supply()?;
        let new_supply =
            total_supply
                .checked_sub(amount)
                .ok_or(DataTokenError::insufficient_balance(
                    total_supply,
                    amount,
                    self.address,
                ))?;
        self.set_total_supply(new_supply)
    }

    /// Sets `spender`'s allowance to `amount` for the caller's tokens.
    pub fn approve(&mut self, msg_sender: Address, call: IDataToken::approveCall) -> Result<bool> {
        self.set_allowance(msg_sender, call.spender, call.amount)?;

        self.emit_event(DataTokenEvent::approval(
            msg_sender,
            call.spender,
            call.amount,
        ))?;

        Ok(true)
    }

    // EIP-2612 Permit

    /// Returns the current nonce for an address (EIP-2612)
    pub fn nonces(&self, call: IDataToken::noncesCall) -> Result<U256> {
        self.permit_nonces[call.owner].read()
    }

    /// Returns the EIP-712 domain separator, computed dynamically from the token name and chain ID.
    pub fn domain_separator(&self) -> Result<B256> {
        let name = self.name()?;
        let name_hash = self.storage.keccak256(name.as_bytes())?;
        let chain_id = U256::from(self.storage.chain_id());

        let encoded = (
            *EIP712_DOMAIN_TYPEHASH,
            name_hash,
            *VERSION_HASH,
            chain_id,
            self.address,
        )
            .abi_encode();

        self.storage.keccak256(&encoded)
    }

    /// Sets allowance via a signed [EIP-2612] permit. Validates the ECDSA signature, checks the
    /// deadline, and increments the nonce. Allowed even when the token is paused.
    ///
    /// [EIP-2612]: https://eips.ethereum.org/EIPS/eip-2612
    ///
    /// # Errors
    /// - `PermitExpired` — current timestamp exceeds permit deadline
    /// - `InvalidSignature` — ECDSA recovery failed or recovered signer ≠ owner
    pub fn permit(&mut self, call: IDataToken::permitCall) -> Result<()> {
        // 1. Check deadline
        if self.storage.timestamp() > call.deadline {
            return Err(DataTokenError::permit_expired().into());
        }

        // 2. Construct EIP-712 struct hash
        let nonce = self.permit_nonces[call.owner].read()?;
        let struct_hash = self.storage.keccak256(
            &(
                *PERMIT_TYPEHASH,
                call.owner,
                call.spender,
                call.value,
                nonce,
                call.deadline,
            )
                .abi_encode(),
        )?;

        // 3. Construct EIP-712 digest
        let domain_separator = self.domain_separator()?;
        let digest = self.storage.keccak256(
            &[
                &[0x19, 0x01],
                domain_separator.as_slice(),
                struct_hash.as_slice(),
            ]
            .concat(),
        )?;

        // 4. Validate ECDSA signature
        // Only v=27/28 is accepted; v=0/1 is intentionally NOT normalized (see DATA-1004 spec).
        let recovered = self
            .storage
            .recover_signer(digest, call.v, call.r, call.s)?
            .ok_or(DataTokenError::invalid_signature())?;
        if recovered != call.owner {
            return Err(DataTokenError::invalid_signature().into());
        }

        // 5. Increment nonce
        self.permit_nonces[call.owner].write(
            nonce
                .checked_add(U256::from(1))
                .ok_or(DataPrecompileError::under_overflow())?,
        )?;

        // 6. Set allowance
        self.set_allowance(call.owner, call.spender, call.value)?;

        // 7. Emit Approval event
        self.emit_event(DataTokenEvent::approval(
            call.owner,
            call.spender,
            call.value,
        ))
    }

    /// Transfers `amount` tokens from the caller to `to`.
    ///
    /// # Errors
    /// - `Paused` — token transfers are currently paused
    /// - `InvalidRecipient` — recipient address is zero
    /// - `InsufficientBalance` — sender balance lower than transfer amount
    pub fn transfer(
        &mut self,
        msg_sender: Address,
        call: IDataToken::transferCall,
    ) -> Result<bool> {
        trace!(%msg_sender, ?call, "transferring DataToken");
        let to = self.validate_transfer(None, msg_sender, call.to, call.amount)?;

        self._transfer(msg_sender, &to, call.amount)?;

        Ok(true)
    }

    /// Transfers `amount` on behalf of `from` using the caller's allowance.
    ///
    /// # Errors
    /// - `Paused` — token transfers are currently paused
    /// - `InvalidRecipient` — recipient address is zero
    /// - `InsufficientAllowance` — caller allowance lower than transfer amount
    /// - `InsufficientBalance` — `from` balance lower than transfer amount
    pub fn transfer_from(
        &mut self,
        msg_sender: Address,
        call: IDataToken::transferFromCall,
    ) -> Result<bool> {
        let to = self.validate_transfer(Some(msg_sender), call.from, call.to, call.amount)?;

        self._transfer(call.from, &to, call.amount)?;

        Ok(true)
    }

    /// Like [`Self::transfer_from`], but attaches a 32-byte memo.
    pub fn transfer_from_with_memo(
        &mut self,
        msg_sender: Address,
        call: IDataToken::transferFromWithMemoCall,
    ) -> Result<bool> {
        let to = self.validate_transfer(Some(msg_sender), call.from, call.to, call.amount)?;

        self._transfer(call.from, &to, call.amount)?;
        self.emit_event(DataTokenEvent::transfer_with_memo(
            call.from,
            call.to,
            call.amount,
            call.memo,
        ))?;
        Ok(true)
    }

    /// Transfers `amount` from `from` to `to` without checking allowances. For use by approved
    /// system precompiles only — not exposed via ABI.
    ///
    /// `caller` is the address of the precompile invoking this function. The call returns
    /// `Unauthorized` unless `caller` is the Rollup fee manager.
    ///
    /// Callers are also expected to pull only from the current `msg.sender`; this is a security
    /// guideline of DATA-1035 enforced at the call site, not by this function.
    ///
    /// # Errors
    /// - `Unauthorized` — `caller` is not the Rollup fee manager
    /// - `Paused` — token transfers are currently paused
    /// - `InvalidRecipient` — recipient address is zero
    /// - `InsufficientBalance` — `from` balance lower than transfer amount
    pub fn system_transfer_from(
        &mut self,
        caller: Address,
        from: Address,
        amount: U256,
    ) -> Result<bool> {
        if caller != ROLLUP_FEE_MANAGER_ADDRESS {
            return Err(DataTokenError::unauthorized().into());
        }

        let to = self.validate_transfer(None, from, caller, amount)?;

        self._transfer(from, &to, amount)?;

        Ok(true)
    }

    /// Debits `spender`'s allowance on `owner`. No-op when unlimited.
    fn consume_allowance(&mut self, owner: Address, spender: Address, amount: U256) -> Result<()> {
        let allowed = self.get_allowance(owner, spender)?;
        if amount > allowed {
            return Err(DataTokenError::insufficient_allowance().into());
        }

        if allowed != U256::MAX {
            let new_allowance = allowed
                .checked_sub(amount)
                .ok_or(DataTokenError::insufficient_allowance())?;
            self.set_allowance(owner, spender, new_allowance)?;
        }
        Ok(())
    }

    /// Like [`Self::transfer`], but attaches a 32-byte memo.
    pub fn transfer_with_memo(
        &mut self,
        msg_sender: Address,
        call: IDataToken::transferWithMemoCall,
    ) -> Result<()> {
        let to = self.validate_transfer(None, msg_sender, call.to, call.amount)?;

        self._transfer(msg_sender, &to, call.amount)?;
        self.emit_event(DataTokenEvent::transfer_with_memo(
            msg_sender,
            call.to,
            call.amount,
            call.memo,
        ))?;
        Ok(())
    }
}

// Utility functions
impl DataToken {
    /// Creates a `DataToken` handle from a raw address.
    ///
    /// # Errors
    /// - `InvalidToken` — address does not carry the `0x20C0` DataToken prefix
    pub fn from_address(address: Address) -> Result<Self> {
        if !is_data_token_prefix(address) {
            return Err(DataTokenError::invalid_token().into());
        }
        Ok(Self::__new(address))
    }

    /// Creates a DataToken without validating the prefix.
    ///
    /// # Safety
    /// Caller must ensure `is_data_token_prefix(address)` returns true.
    #[inline]
    pub fn from_address_unchecked(address: Address) -> Self {
        debug_assert!(
            is_data_token_prefix(address),
            "address must have DataToken prefix"
        );
        Self::__new(address)
    }

    /// Initializes the DataToken token precompile with metadata, supply cap, and default admin role.
    /// Called once by `DataTokenFactory` during token creation.
    pub fn initialize(
        &mut self,
        msg_sender: Address,
        name: &str,
        symbol: &str,
        currency: &str,
        admin: Address,
    ) -> Result<()> {
        trace!(%name, address=%self.address, "Initializing token");

        // must ensure the account is not empty, by setting some code
        self.__initialize()?;

        self.name.write(name.to_string())?;
        self.symbol.write(symbol.to_string())?;
        self.currency.write(currency.to_string())?;

        // Set default values
        self.supply_cap.write(U128_MAX)?;

        // Initialize roles system and grant admin role
        self.initialize_roles()?;
        self.grant_default_admin(msg_sender, admin)
    }

    #[cfg(test)]
    fn get_balance(&self, account: Address) -> Result<U256> {
        self.balances[account].read()
    }

    #[cfg(test)]
    fn set_balance(&mut self, account: Address, amount: U256) -> Result<()> {
        self.balances[account].write(amount)
    }

    pub fn increment_balance(&mut self, account: Address, amount: U256) -> Result<()> {
        self.balances[account].sinc(amount).map_err(|err| {
            if err == DataPrecompileError::under_overflow() {
                DataTokenError::supply_cap_exceeded().into()
            } else {
                err
            }
        })
    }

    pub fn decrement_balance(&mut self, account: Address, amount: U256) -> Result<()> {
        self.balances[account]
            .sdec(amount)
            .map_err(|err| match err {
                DataPrecompileError::StorageDeltaUnderflow(current) => {
                    DataTokenError::insufficient_balance(current, amount, self.address).into()
                }
                err => err,
            })
    }

    fn get_allowance(&self, owner: Address, spender: Address) -> Result<U256> {
        self.allowances[owner][spender].read()
    }

    fn set_allowance(&mut self, owner: Address, spender: Address, amount: U256) -> Result<()> {
        self.allowances[owner][spender].write(amount)
    }

    fn set_total_supply(&mut self, amount: U256) -> Result<()> {
        self.total_supply.write(amount)
    }

    pub fn check_not_paused(&self) -> Result<()> {
        if self.paused()? {
            return Err(DataTokenError::contract_paused().into());
        }
        Ok(())
    }

    /// Checks pause state and recipient validity, and consumes allowance for `transfer_from` style calls.
    fn validate_transfer(
        &mut self,
        spender: Option<Address>,
        from: Address,
        to: Address,
        amount: U256,
    ) -> Result<Recipient> {
        let to = Recipient::resolve(to)?;
        self.check_not_paused()?;
        to.validate()?;

        if let Some(spender) = spender {
            self.consume_allowance(from, spender, amount)?;
        }

        Ok(to)
    }

    /// Checks the issuer role, reads total supply, checks pause state, and validates the recipient.
    fn validate_mint(
        &mut self,
        msg_sender: Address,
        to: Address,
        _amount: U256,
    ) -> Result<(U256, Recipient)> {
        let to = Recipient::resolve(to)?;
        self.check_role(msg_sender, *ISSUER_ROLE)?;
        let total_supply = self.total_supply()?;

        self.check_not_paused()?;
        to.validate()?;

        Ok((total_supply, to))
    }

    /// Core transfer: debits `from`, credits `to.target`, emits `Transfer(from, to, amount)`.
    pub fn _transfer(&mut self, from: Address, to: &Recipient, amount: U256) -> Result<()> {
        self.decrement_balance(from, amount)?;

        if to.target != Address::ZERO {
            self.increment_balance(to.target, amount)?;
        }

        self.emit_event(to.build_transfer_event(from, amount))
    }

    /// Transfers fee tokens from `from` to the fee manager before transaction execution.
    /// Respects the token's pause state.
    ///
    /// # Errors
    /// - `Paused` — token transfers are currently paused
    /// - `InsufficientBalance` — sender balance lower than fee amount
    pub fn transfer_fee_pre_tx(&mut self, from: Address, amount: U256) -> Result<()> {
        // This function respects the token's pause state and will revert if the token is paused.
        // transfer_fee_post_tx is intentionally allowed to execute even when the token is paused.
        // This ensures that a transaction which pauses the token can still complete successfully and receive its fee refund.
        // Apart from this specific refund transfer, no other token transfers can occur after a pause event.
        self.check_not_paused()?;

        self.decrement_balance(from, amount)?;
        self.increment_balance(ROLLUP_FEE_MANAGER_ADDRESS, amount)?;

        Ok(())
    }

    /// Refunds unused fee tokens from the fee manager back to `to` and emits a transfer event for
    /// the actual gas spent. Intentionally allowed when paused so that a pause transaction can
    /// still receive its fee refund.
    pub fn transfer_fee_post_tx(
        &mut self,
        to: Address,
        refund: U256,
        actual_spending: U256,
    ) -> Result<()> {
        self.emit_event(DataTokenEvent::transfer(
            to,
            ROLLUP_FEE_MANAGER_ADDRESS,
            actual_spending,
        ))?;

        // Exit early if there is no refund
        if refund.is_zero() {
            return Ok(());
        }

        self.decrement_balance(ROLLUP_FEE_MANAGER_ADDRESS, refund)?;
        self.increment_balance(to, refund)?;

        Ok(())
    }
}

/// Transfer recipient.
#[derive(Debug, PartialEq)]
pub struct Recipient {
    /// The address where the balance is credited.
    pub(crate) target: Address,
}

impl Recipient {
    /// Creates a [`Recipient`].
    #[inline]
    pub fn direct(addr: Address) -> Self {
        Self { target: addr }
    }

    /// Resolves a recipient. This is intentionally identity-based.
    pub(crate) fn resolve(addr: Address) -> Result<Self> {
        Ok(Self::direct(addr))
    }

    /// Validates that the recipient is not:
    /// - the zero address (preventing accidental burns)
    /// - an address with the DataToken prefix (preventing transfers to token contracts)
    pub(crate) fn validate(&self) -> Result<()> {
        if self.target.is_zero() || is_data_token_prefix(self.target) {
            return Err(DataTokenError::invalid_recipient().into());
        }
        Ok(())
    }

    /// Builds the `Transfer(from, to, amount)` event.
    pub(crate) fn build_transfer_event(&self, from: Address, amount: U256) -> DataTokenEvent {
        DataTokenEvent::transfer(from, self.target, amount)
    }
}

#[cfg(test)]
mod recipient_tests {
    use super::*;
    use crate::DATA_USD_ADDRESS;
    use alloy::primitives::{Address, U256};

    #[test]
    fn test_resolve() -> eyre::Result<()> {
        let addr = Address::repeat_byte(0x11);
        assert_eq!(Recipient::direct(addr), Recipient { target: addr });
        assert_eq!(Recipient::resolve(addr)?, Recipient { target: addr });
        Ok(())
    }

    #[test]
    fn test_validate() {
        assert!(Recipient::direct(Address::ZERO).validate().is_err());
        assert!(Recipient::direct(DATA_USD_ADDRESS).validate().is_err());
        assert!(
            Recipient::direct(Address::repeat_byte(0x11))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn test_build_events() {
        let from = Address::repeat_byte(0x01);
        let target = Address::repeat_byte(0x02);
        let amount = U256::from(42);

        let direct = Recipient::direct(target);
        assert!(matches!(direct.build_transfer_event(from, amount),
            DataTokenEvent::Transfer(IDataToken::Transfer { to, .. }) if to == target));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        DATA_USD_ADDRESS,
        error::DataPrecompileError,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{DataTokenSetup, setup_storage},
        token_factory::DataTokenFactory,
    };
    use alloy::primitives::{Address, FixedBytes, IntoLogData, U256};
    use data_rollup_contracts::precompiles::createTokenCall;
    use rand_08::{Rng, distributions::Alphanumeric, thread_rng};

    #[test]
    fn test_mint_increases_balance_and_supply() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let addr = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .clear_events()
                .apply()?;

            token.mint(admin, IDataToken::mintCall { to: addr, amount })?;

            assert_eq!(token.get_balance(addr)?, amount);
            assert_eq!(token.total_supply()?, amount);

            token.assert_emitted_events(vec![
                DataTokenEvent::transfer(Address::ZERO, addr, amount),
                DataTokenEvent::mint(addr, amount),
            ]);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_moves_balance() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let from = Address::random();
        let to = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(from, amount)
                .clear_events()
                .apply()?;

            token.transfer(from, IDataToken::transferCall { to, amount })?;

            assert_eq!(token.get_balance(from)?, U256::ZERO);
            assert_eq!(token.get_balance(to)?, amount);
            assert_eq!(token.total_supply()?, amount); // Supply unchanged

            token.assert_emitted_events(vec![DataTokenEvent::transfer(from, to, amount)]);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_insufficient_balance_fails() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let from = Address::random();
        let to = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

            let result = token.transfer(from, IDataToken::transferCall { to, amount });
            assert!(matches!(
                result,
                Err(DataPrecompileError::DataToken(
                    DataTokenError::InsufficientBalance(_)
                ))
            ));

            Ok(())
        })
    }

    #[test]
    fn test_mint_with_memo() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);
        let to = Address::random();
        let memo = FixedBytes::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .clear_events()
                .apply()?;

            token.mint_with_memo(admin, IDataToken::mintWithMemoCall { to, amount, memo })?;

            // TransferWithMemo event should have Address::ZERO as from for mint
            token.assert_emitted_events(vec![
                DataTokenEvent::transfer(Address::ZERO, to, amount),
                DataTokenEvent::transfer_with_memo(Address::ZERO, to, amount, memo),
                DataTokenEvent::mint(to, amount),
            ]);

            Ok(())
        })
    }

    #[test]
    fn test_burn_with_memo() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);
        let memo = FixedBytes::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(admin, amount)
                .clear_events()
                .apply()?;

            token.burn_with_memo(admin, IDataToken::burnWithMemoCall { amount, memo })?;
            token.assert_emitted_events(vec![
                DataTokenEvent::transfer(admin, Address::ZERO, amount),
                DataTokenEvent::transfer_with_memo(admin, Address::ZERO, amount, memo),
                DataTokenEvent::burn(admin, amount),
            ]);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_from_with_memo_from_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let owner = Address::random();
        let spender = Address::random();
        let to = Address::random();
        let memo = FixedBytes::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(owner, amount)
                .with_approval(owner, spender, amount)
                .clear_events()
                .apply()?;

            token.transfer_from_with_memo(
                spender,
                IDataToken::transferFromWithMemoCall {
                    from: owner,
                    to,
                    amount,
                    memo,
                },
            )?;

            // TransferWithMemo event should have use call.from in transfer event
            token.assert_emitted_events(vec![
                DataTokenEvent::transfer(owner, to, amount),
                DataTokenEvent::transfer_with_memo(owner, to, amount, memo),
            ]);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_pre_tx() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let amount = U256::from(100);
        let fee_amount = amount / U256::from(2);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(user, amount)
                .apply()?;

            token.transfer_fee_pre_tx(user, fee_amount)?;

            assert_eq!(token.get_balance(user)?, fee_amount);
            assert_eq!(token.get_balance(ROLLUP_FEE_MANAGER_ADDRESS)?, fee_amount);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_pre_tx_insufficient_balance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let amount = U256::from(100);
        let fee_amount = amount / U256::from(2);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .apply()?;

            assert_eq!(
                token.transfer_fee_pre_tx(user, fee_amount),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::insufficient_balance(U256::ZERO, fee_amount, token.address)
                ))
            );
            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_pre_tx_fee_manager_overflow() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let fee_amount = U256::ONE;

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(user, fee_amount)
                .apply()?;
            token.set_balance(ROLLUP_FEE_MANAGER_ADDRESS, U256::MAX)?;

            assert_eq!(
                token.transfer_fee_pre_tx(user, fee_amount),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::supply_cap_exceeded()
                ))
            );
            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_pre_tx_paused() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let amount = U256::from(100);
        let fee_amount = amount / U256::from(2);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(admin, *PAUSE_ROLE)
                .with_mint(user, amount)
                .apply()?;

            // Pause the token
            token.pause(admin, IDataToken::pauseCall {})?;

            // transfer_fee_pre_tx should fail when paused
            assert_eq!(
                token.transfer_fee_pre_tx(user, fee_amount),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::contract_paused()
                ))
            );
            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_post_tx() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let initial_fee = U256::from(100);
        let refund_amount = U256::from(30);
        let gas_used = U256::from(10);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(ROLLUP_FEE_MANAGER_ADDRESS, initial_fee)
                .apply()?;

            token.transfer_fee_post_tx(user, refund_amount, gas_used)?;

            assert_eq!(token.get_balance(user)?, refund_amount);
            assert_eq!(
                token.get_balance(ROLLUP_FEE_MANAGER_ADDRESS)?,
                initial_fee - refund_amount
            );
            assert_eq!(
                token.emitted_events().last().unwrap(),
                &DataTokenEvent::transfer(user, ROLLUP_FEE_MANAGER_ADDRESS, gas_used)
                    .into_log_data()
            );

            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_post_tx_insufficient_fee_manager_balance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let initial_fee = U256::from(10);
        let refund_amount = U256::from(30);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(ROLLUP_FEE_MANAGER_ADDRESS, initial_fee)
                .apply()?;

            assert_eq!(
                token.transfer_fee_post_tx(user, refund_amount, U256::ZERO),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::insufficient_balance(initial_fee, refund_amount, token.address)
                ))
            );

            Ok(())
        })
    }

    #[test]
    fn test_transfer_fee_post_tx_recipient_overflow() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let refund_amount = U256::ONE;

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .apply()?;
            token.set_balance(ROLLUP_FEE_MANAGER_ADDRESS, refund_amount)?;
            token.set_balance(user, U256::MAX)?;

            assert_eq!(
                token.transfer_fee_post_tx(user, refund_amount, U256::ZERO),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::supply_cap_exceeded()
                ))
            );
            Ok(())
        })
    }

    #[test]
    fn test_transfer_from_insufficient_allowance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let from = Address::random();
        let spender = Address::random();
        let to = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(from, amount)
                .apply()?;

            assert!(matches!(
                token.transfer_from(spender, IDataToken::transferFromCall { from, to, amount }),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::InsufficientAllowance(_)
                ))
            ));

            Ok(())
        })
    }

    #[test]
    fn test_system_transfer_from() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let from = Address::random();
        let to = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(from, amount)
                .apply()?;

            assert_eq!(
                token.system_transfer_from(to, from, amount),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::unauthorized()
                ))
            );

            Ok(())
        })
    }

    #[test]
    fn test_system_transfer_from_fee_manager_authorized() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let from = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(from, amount)
                .apply()?;

            // Listed precompile is allowed to invoke `system_transfer_from`.
            assert!(
                token
                    .system_transfer_from(ROLLUP_FEE_MANAGER_ADDRESS, from, amount)
                    .is_ok()
            );

            Ok(())
        })
    }

    #[test]
    fn test_system_transfer_from_non_fee_manager_reverts() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let unlisted = Address::random();
        let from = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(from, amount)
                .apply()?;

            assert!(matches!(
                token.system_transfer_from(unlisted, from, amount),
                Err(DataPrecompileError::DataToken(
                    DataTokenError::Unauthorized(_)
                ))
            ));

            Ok(())
        })
    }

    #[test]
    fn test_arbitrary_currency() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            for _ in 0..50 {
                let currency: String = thread_rng()
                    .sample_iter(&Alphanumeric)
                    .take(31)
                    .map(char::from)
                    .collect();

                // Initialize token with the random currency
                let token = DataTokenSetup::create("Test", "TST", admin)
                    .currency(&currency)
                    .apply()?;

                // Verify the currency was stored and can be retrieved correctly
                let stored_currency = token.currency()?;
                assert_eq!(stored_currency, currency,);
            }

            Ok(())
        })
    }

    #[test]
    fn test_validate_logo_uri() {
        const MAX: usize = DataToken::MAX_LOGO_URI_BYTES;

        // Valid: empty, all allowlisted schemes (case-insensitive), and exactly at the 256-byte cap.
        let prefix = "https://example.com/";
        let at_cap = format!("{prefix}{}", "a".repeat(MAX - prefix.len()));
        assert_eq!(at_cap.len(), MAX);
        for ok in [
            "",
            "https://example.com/icon.svg",
            "http://example.com/icon.png",
            "ipfs://QmXfzKRvjZz3u5JRgC4v5mGVbm9ahrUiB4DgzHBsnWbTMM",
            "data:image/svg+xml;base64,PHN2Zy8+",
            "HTTPS://example.com/ICON.svg",
            "IPFS://Qm123",
            &at_cap,
        ] {
            assert!(
                DataToken::validate_logo_uri(ok).is_ok(),
                "expected Ok for {ok:?}"
            );
        }

        // 257 bytes — one over the limit. Use a syntactically valid URI so
        // we exercise the length check, not the URI/scheme check.
        let too_long = format!("{prefix}{}", "a".repeat(MAX + 1 - prefix.len()));
        assert_eq!(too_long.len(), MAX + 1);
        assert!(matches!(
            DataToken::validate_logo_uri(&too_long),
            Err(DataPrecompileError::DataToken(
                DataTokenError::LogoURITooLong(_)
            )),
        ));

        // Disallowed schemes and malformed URIs
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://x.test/icon.png",
            "no-scheme-here",
            "://missing-scheme.test",
            "1https://digit-leading.test",
            ":empty-scheme",
            " https://leading-space.test",
        ] {
            assert!(
                matches!(
                    DataToken::validate_logo_uri(bad),
                    Err(DataPrecompileError::DataToken(
                        DataTokenError::InvalidLogoURI(_)
                    )),
                ),
                "expected InvalidLogoURI for {bad:?}"
            );
        }
    }

    #[test]
    fn test_set_logo_uri_non_admin_reverts() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let non_admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

            let result = token.set_logo_uri(
                non_admin,
                IDataToken::setLogoURICall {
                    newLogoURI: "https://example.com/icon.svg".to_string(),
                },
            );

            assert!(matches!(
                result,
                Err(DataPrecompileError::RolesAuthError(
                    RolesAuthError::Unauthorized(_)
                ))
            ));

            // logoURI should remain unchanged (empty)
            assert_eq!(token.logo_uri()?, "");

            Ok(())
        })
    }

    #[test]
    fn test_set_logo_uri_too_long_reverts() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

            // 257 bytes — one over the limit. Use a syntactically valid URI
            // so we exercise the length check, not the URI/scheme check.
            let prefix = "https://example.com/";
            let too_long = format!("{prefix}{}", "a".repeat(257 - prefix.len()));
            assert_eq!(too_long.len(), 257);
            let result = token.set_logo_uri(
                admin,
                IDataToken::setLogoURICall {
                    newLogoURI: too_long,
                },
            );

            assert!(matches!(
                result,
                Err(DataPrecompileError::DataToken(
                    DataTokenError::LogoURITooLong(_)
                ))
            ));

            // 256 bytes — at the limit, should succeed
            let at_limit = format!("{prefix}{}", "a".repeat(256 - prefix.len()));
            assert_eq!(at_limit.len(), 256);
            token.set_logo_uri(
                admin,
                IDataToken::setLogoURICall {
                    newLogoURI: at_limit.clone(),
                },
            )?;
            assert_eq!(token.logo_uri()?, at_limit);

            Ok(())
        })
    }

    #[test]
    fn test_set_logo_uri_writes_and_emits() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .clear_events()
                .apply()?;

            // Default is empty for a freshly-created token.
            assert_eq!(token.logo_uri()?, "");

            let uri = "https://example.com/icon.svg".to_string();
            token.set_logo_uri(
                admin,
                IDataToken::setLogoURICall {
                    newLogoURI: uri.clone(),
                },
            )?;

            assert_eq!(token.logo_uri()?, uri);

            token.assert_emitted_events(vec![DataTokenEvent::LogoURIUpdated(
                IDataToken::LogoURIUpdated {
                    updater: admin,
                    newLogoURI: uri,
                },
            )]);

            Ok(())
        })
    }

    #[test]
    fn test_set_logo_uri_empty_clears() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

            token.set_logo_uri(
                admin,
                IDataToken::setLogoURICall {
                    newLogoURI: "https://example.com/icon.svg".to_string(),
                },
            )?;
            assert_eq!(token.logo_uri()?, "https://example.com/icon.svg");

            // Empty string is still valid (clears the URI per spec).
            token.set_logo_uri(
                admin,
                IDataToken::setLogoURICall {
                    newLogoURI: String::new(),
                },
            )?;
            assert_eq!(token.logo_uri()?, "");

            Ok(())
        })
    }

    #[test]
    fn test_from_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            // Test with factory-created token (hash-derived address)
            let token = DataTokenSetup::create("Test", "TST", admin).apply()?;
            let via_from_address = DataToken::from_address(token.address)?.address;

            assert_eq!(
                via_from_address, token.address,
                "from_address should use the provided address directly"
            );

            // Test with reserved token (dataUSD)
            let _data_usd = DataTokenSetup::data_usd(admin).apply()?;
            let via_from_address_reserved = DataToken::from_address(DATA_USD_ADDRESS)?.address;

            assert_eq!(
                via_from_address_reserved, DATA_USD_ADDRESS,
                "from_address should work for reserved addresses too"
            );

            Ok(())
        })
    }

    #[test]
    fn test_is_data_token_prefix() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let _data_usd = DataTokenSetup::data_usd(sender).apply()?;

            let created_token = DataTokenFactory::new().create_token(
                sender,
                createTokenCall {
                    name: "Test Token".to_string(),
                    symbol: "TEST".to_string(),
                    currency: "USD".to_string(),
                    admin: sender,
                    salt: B256::random(),
                },
            )?;
            let non_token = Address::random();

            assert!(is_data_token_prefix(DATA_USD_ADDRESS));
            assert!(is_data_token_prefix(created_token));
            assert!(!is_data_token_prefix(non_token));
            Ok(())
        })
    }

    #[test]
    fn test_initialize_supply_cap() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let token = DataTokenSetup::create("Token", "TKN", admin).apply()?;

            let supply_cap = token.supply_cap()?;
            assert_eq!(supply_cap, U256::from(u128::MAX));

            Ok(())
        })
    }

    #[test]
    fn test_initialize_usd_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            // USD token should succeed
            let _token = DataTokenSetup::create("TestToken", "TEST", admin).apply()?;

            // Non-USD token should succeed
            let eur_token = DataTokenSetup::create("EuroToken", "EUR", admin)
                .currency("EUR")
                .apply()?;
            assert_eq!(eur_token.currency()?, "EUR");

            Ok(())
        })
    }

    #[test]
    fn test_transfer_invalid_recipient() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let bob = Address::random();
        let amount = U256::random() % U256::from(u128::MAX);

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Token", "TKN", admin)
                .with_issuer(admin)
                .with_mint(admin, amount)
                .with_approval(admin, bob, amount)
                .apply()?;

            let result = token.transfer(
                admin,
                IDataToken::transferCall {
                    to: Address::ZERO,
                    amount,
                },
            );
            assert!(result.is_err_and(|err| err.to_string().contains("InvalidRecipient")));

            let result = token.transfer_from(
                bob,
                IDataToken::transferFromCall {
                    from: admin,
                    to: Address::ZERO,
                    amount,
                },
            );
            assert!(result.is_err_and(|err| err.to_string().contains("InvalidRecipient")));

            Ok(())
        })
    }

    // ═══════════════════════════════════════════════════════════
    //  EIP-2612 Permit Tests (DATA-1004)
    // ═══════════════════════════════════════════════════════════

    mod permit_tests {
        use super::*;
        use alloy::sol_types::SolValue;
        use alloy_signer::SignerSync;
        use alloy_signer_local::PrivateKeySigner;

        const CHAIN_ID: u64 = 42;

        fn setup_permit_storage() -> HashMapStorageProvider {
            HashMapStorageProvider::new(CHAIN_ID)
        }

        /// Helper to create a valid permit signature
        fn sign_permit(
            signer: &PrivateKeySigner,
            token_name: &str,
            token_address: Address,
            spender: Address,
            value: U256,
            nonce: U256,
            deadline: U256,
        ) -> (u8, B256, B256) {
            let domain_separator = compute_domain_separator(token_name, token_address);
            let struct_hash = keccak256(
                (
                    *PERMIT_TYPEHASH,
                    signer.address(),
                    spender,
                    value,
                    nonce,
                    deadline,
                )
                    .abi_encode(),
            );
            let digest = keccak256(
                [
                    &[0x19, 0x01],
                    domain_separator.as_slice(),
                    struct_hash.as_slice(),
                ]
                .concat(),
            );

            let sig = signer.sign_hash_sync(&digest).unwrap();
            let v = u8::from(sig.v()) + 27;
            let r: B256 = sig.r().into();
            let s: B256 = sig.s().into();
            (v, r, s)
        }

        fn compute_domain_separator(token_name: &str, token_address: Address) -> B256 {
            keccak256(
                (
                    *EIP712_DOMAIN_TYPEHASH,
                    keccak256(token_name.as_bytes()),
                    *VERSION_HASH,
                    U256::from(CHAIN_ID),
                    token_address,
                )
                    .abi_encode(),
            )
        }

        struct PermitFixture {
            storage: HashMapStorageProvider,
            admin: Address,
            signer: PrivateKeySigner,
            spender: Address,
        }

        impl PermitFixture {
            fn new() -> Self {
                Self {
                    storage: setup_permit_storage(),
                    admin: Address::random(),
                    signer: PrivateKeySigner::random(),
                    spender: Address::random(),
                }
            }
        }

        fn make_permit_call(
            signer: &PrivateKeySigner,
            spender: Address,
            token_address: Address,
            value: U256,
            nonce: U256,
            deadline: U256,
        ) -> IDataToken::permitCall {
            let (v, r, s) = sign_permit(
                signer,
                "Test",
                token_address,
                spender,
                value,
                nonce,
                deadline,
            );
            IDataToken::permitCall {
                owner: signer.address(),
                spender,
                value,
                deadline,
                v,
                r,
                s,
            }
        }

        #[test]
        fn test_permit_happy_path() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let owner = signer.address();
            let value = U256::from(1000);

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;
                let call =
                    make_permit_call(signer, spender, token.address, value, U256::ZERO, U256::MAX);
                token.permit(call)?;

                // Verify allowance was set
                let allowance = token.allowance(IDataToken::allowanceCall { owner, spender })?;
                assert_eq!(allowance, value);

                // Verify nonce was incremented
                let nonce = token.nonces(IDataToken::noncesCall { owner })?;
                assert_eq!(nonce, U256::from(1));

                Ok(())
            })
        }

        #[test]
        fn test_permit_expired() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let value = U256::from(1000);
            // Deadline in the past
            let deadline = U256::ZERO;

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;
                let call =
                    make_permit_call(signer, spender, token.address, value, U256::ZERO, deadline);

                let result = token.permit(call);

                assert!(matches!(
                    result,
                    Err(DataPrecompileError::DataToken(
                        DataTokenError::PermitExpired(_)
                    ))
                ));

                Ok(())
            })
        }

        #[test]
        fn test_permit_invalid_signature() -> eyre::Result<()> {
            let mut storage = setup_permit_storage();
            let admin = Address::random();
            let owner = Address::random();
            let spender = Address::random();
            let value = U256::from(1000);
            let deadline = U256::MAX;

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                // Use garbage signature bytes
                let result = token.permit(IDataToken::permitCall {
                    owner,
                    spender,
                    value,
                    deadline,
                    v: 27,
                    r: B256::ZERO,
                    s: B256::ZERO,
                });

                assert!(matches!(
                    result,
                    Err(DataPrecompileError::DataToken(
                        DataTokenError::InvalidSignature(_)
                    ))
                ));

                Ok(())
            })
        }

        #[test]
        fn test_permit_wrong_signer() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let wrong_owner = Address::random(); // Not the signer's address
            let value = U256::from(1000);
            let deadline = U256::MAX;

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                // Sign with signer but claim wrong_owner
                let (v, r, s) = sign_permit(
                    signer,
                    "Test",
                    token.address,
                    spender,
                    value,
                    U256::ZERO,
                    deadline,
                );

                let result = token.permit(IDataToken::permitCall {
                    owner: wrong_owner, // Different from signer
                    spender,
                    value,
                    deadline,
                    v,
                    r,
                    s,
                });

                assert!(matches!(
                    result,
                    Err(DataPrecompileError::DataToken(
                        DataTokenError::InvalidSignature(_)
                    ))
                ));

                Ok(())
            })
        }

        #[test]
        fn test_permit_replay_protection() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let value = U256::from(1000);

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;
                let call =
                    make_permit_call(signer, spender, token.address, value, U256::ZERO, U256::MAX);

                // First use should succeed
                token.permit(call.clone())?;

                // Second use of same signature should fail (nonce incremented)
                let result = token.permit(call);

                assert!(matches!(
                    result,
                    Err(DataPrecompileError::DataToken(
                        DataTokenError::InvalidSignature(_)
                    ))
                ));

                Ok(())
            })
        }

        #[test]
        fn test_permit_nonce_tracking() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let owner = signer.address();

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                // Initial nonce should be 0
                assert_eq!(token.nonces(IDataToken::noncesCall { owner })?, U256::ZERO);

                // Do 3 permits, each with correct nonce
                for i in 0u64..3 {
                    let nonce = U256::from(i);
                    let value = U256::from(100 * (i + 1));
                    let call =
                        make_permit_call(signer, spender, token.address, value, nonce, U256::MAX);
                    token.permit(call)?;

                    assert_eq!(
                        token.nonces(IDataToken::noncesCall { owner })?,
                        U256::from(i + 1)
                    );
                }

                Ok(())
            })
        }

        #[test]
        fn test_permit_works_when_paused() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let owner = signer.address();
            let value = U256::from(1000);

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin)
                    .with_role(admin, *PAUSE_ROLE)
                    .apply()?;

                // Pause the token
                token.pause(admin, IDataToken::pauseCall {})?;
                assert!(token.paused()?);

                let call =
                    make_permit_call(signer, spender, token.address, value, U256::ZERO, U256::MAX);

                // Permit should work even when paused
                token.permit(call)?;

                assert_eq!(
                    token.allowance(IDataToken::allowanceCall { owner, spender })?,
                    value
                );

                Ok(())
            })
        }

        #[test]
        fn test_permit_domain_separator() -> eyre::Result<()> {
            let PermitFixture {
                mut storage, admin, ..
            } = PermitFixture::new();

            StorageCtx::enter(&mut storage, || {
                let token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                let ds = token.domain_separator()?;
                let expected = compute_domain_separator("Test", token.address);
                assert_eq!(ds, expected);

                Ok(())
            })
        }

        #[test]
        fn test_permit_max_allowance() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let owner = signer.address();

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;
                let call = make_permit_call(
                    signer,
                    spender,
                    token.address,
                    U256::MAX,
                    U256::ZERO,
                    U256::MAX,
                );
                token.permit(call)?;

                assert_eq!(
                    token.allowance(IDataToken::allowanceCall { owner, spender })?,
                    U256::MAX
                );

                Ok(())
            })
        }

        #[test]
        fn test_permit_allowance_override() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                ref signer,
                spender,
            } = PermitFixture::new();
            let owner = signer.address();

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                // First permit: set allowance to 1000
                let call = make_permit_call(
                    signer,
                    spender,
                    token.address,
                    U256::from(1000),
                    U256::ZERO,
                    U256::MAX,
                );
                token.permit(call)?;
                assert_eq!(
                    token.allowance(IDataToken::allowanceCall { owner, spender })?,
                    U256::from(1000)
                );

                // Second permit: override to 0
                let call = make_permit_call(
                    signer,
                    spender,
                    token.address,
                    U256::ZERO,
                    U256::from(1),
                    U256::MAX,
                );
                token.permit(call)?;
                assert_eq!(
                    token.allowance(IDataToken::allowanceCall { owner, spender })?,
                    U256::ZERO
                );

                Ok(())
            })
        }

        #[test]
        fn test_permit_invalid_v_values() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                spender,
                ..
            } = PermitFixture::new();

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                for v in [0u8, 1] {
                    let result = token.permit(IDataToken::permitCall {
                        owner: admin,
                        spender,
                        value: U256::from(1000),
                        deadline: U256::MAX,
                        v,
                        r: B256::ZERO,
                        s: B256::ZERO,
                    });

                    assert!(
                        matches!(
                            result,
                            Err(DataPrecompileError::DataToken(
                                DataTokenError::InvalidSignature(_)
                            ))
                        ),
                        "v={v} should revert with InvalidSignature"
                    );
                }

                Ok(())
            })
        }

        #[test]
        fn test_permit_zero_address_recovery_reverts() -> eyre::Result<()> {
            let PermitFixture {
                mut storage,
                admin,
                spender,
                ..
            } = PermitFixture::new();

            StorageCtx::enter(&mut storage, || {
                let mut token = DataTokenSetup::create("Test", "TST", admin).apply()?;

                let result = token.permit(IDataToken::permitCall {
                    owner: Address::ZERO,
                    spender,
                    value: U256::from(1000),
                    deadline: U256::MAX,
                    v: 27,
                    r: B256::ZERO,
                    s: B256::ZERO,
                });

                assert!(matches!(
                    result,
                    Err(DataPrecompileError::DataToken(
                        DataTokenError::InvalidSignature(_)
                    ))
                ));

                Ok(())
            })
        }

        #[test]
        fn test_permit_domain_separator_changes_with_chain_id() -> eyre::Result<()> {
            let PermitFixture { admin, .. } = PermitFixture::new();

            let mut storage_a = setup_permit_storage();
            let mut storage_b = HashMapStorageProvider::new(CHAIN_ID + 1);

            let ds_a = StorageCtx::enter(&mut storage_a, || {
                DataTokenSetup::create("Test", "TST", admin)
                    .apply()?
                    .domain_separator()
            })?;

            let ds_b = StorageCtx::enter(&mut storage_b, || {
                DataTokenSetup::create("Test", "TST", admin)
                    .apply()?
                    .domain_separator()
            })?;

            assert_ne!(
                ds_a, ds_b,
                "domain separator must change when chainId changes"
            );

            Ok(())
        }
    }

    #[test]
    fn test_mint_rejects_when_paused() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let (admin, amount) = (Address::random(), U256::random());

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(admin, *PAUSE_ROLE)
                .apply()?;
            token.pause(admin, IDataToken::pauseCall {})?;

            token.storage.reset_counters();
            let result = token.mint(admin, IDataToken::mintCall { to: admin, amount });

            assert_eq!(
                result,
                Err(DataPrecompileError::DataToken(
                    DataTokenError::contract_paused()
                ))
            );
            assert_eq!(token.storage.counter_sload(), 3);

            Ok::<_, DataPrecompileError>(())
        })?;

        Ok(())
    }

    #[test]
    fn test_mint_and_memo_reject_when_paused() -> eyre::Result<()> {
        let to = Address::random();
        let amount = U256::from(1000);
        let memo = FixedBytes::random();
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(admin, *PAUSE_ROLE)
                .apply()?;

            token.pause(admin, IDataToken::pauseCall {})?;

            let mint_result = token.mint(admin, IDataToken::mintCall { to, amount });
            let mint_memo_result =
                token.mint_with_memo(admin, IDataToken::mintWithMemoCall { to, amount, memo });

            let expected = DataPrecompileError::DataToken(DataTokenError::contract_paused());
            assert_eq!(mint_result, Err(expected.clone()));
            assert_eq!(mint_memo_result, Err(expected));

            Ok::<_, DataPrecompileError>(())
        })?;
        Ok(())
    }

    #[test]
    fn test_burn_and_memo_reject_when_paused() -> eyre::Result<()> {
        let amount = U256::from(500);
        let memo = FixedBytes::random();
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = DataTokenSetup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(admin, *PAUSE_ROLE)
                .with_mint(admin, amount * U256::from(2))
                .apply()?;

            token.pause(admin, IDataToken::pauseCall {})?;

            let burn_result = token.burn(admin, IDataToken::burnCall { amount });
            let burn_memo_result =
                token.burn_with_memo(admin, IDataToken::burnWithMemoCall { amount, memo });

            let expected = DataPrecompileError::DataToken(DataTokenError::contract_paused());
            assert_eq!(burn_result, Err(expected.clone()));
            assert_eq!(burn_memo_result, Err(expected));

            Ok::<_, DataPrecompileError>(())
        })?;
        Ok(())
    }
}
