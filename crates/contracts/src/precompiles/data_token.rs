pub use IDataToken::{IDataTokenErrors as DataTokenError, IDataTokenEvents as DataTokenEvent};
pub use IRolesAuth::{IRolesAuthErrors as RolesAuthError, IRolesAuthEvents as RolesAuthEvent};
use alloy_primitives::Address;
use alloy_sol_types::{SolCall, SolType};

/// Decimal precision for all DataToken tokens.
pub const DECIMALS: u8 = 6;

/// USD currency string constant.
pub const USD_CURRENCY: &str = "USD";

/// Full list of ISO 4217 currency codes.
pub const ISO4217_CODES: &[&str] = &[
    "AED", "AFN", "ALL", "AMD", "ANG", "AOA", "ARS", "AUD", "AWG", "AZN", "BAM", "BBD", "BDT",
    "BGN", "BHD", "BIF", "BMD", "BND", "BOB", "BOV", "BRL", "BSD", "BTN", "BWP", "BYN", "BZD",
    "CAD", "CDF", "CHE", "CHF", "CHW", "CLP", "CLF", "CNY", "COP", "COU", "CRC", "CUP", "CVE",
    "CZK", "DJF", "DKK", "DOP", "DZD", "EGP", "ERN", "ETB", "EUR", "FJD", "FKP", "GBP", "GEL",
    "GHS", "GIP", "GMD", "GNF", "GTQ", "GYD", "HKD", "HNL", "HRK", "HTG", "HUF", "IDR", "ILS",
    "INR", "IQD", "IRR", "ISK", "JMD", "JOD", "JPY", "KES", "KGS", "KHR", "KMF", "KPW", "KRW",
    "KWD", "KYD", "KZT", "LAK", "LBP", "LKR", "LRD", "LSL", "LYD", "MAD", "MDL", "MGA", "MKD",
    "MMK", "MNT", "MOP", "MRU", "MUR", "MVR", "MWK", "MXN", "MXV", "MYR", "MZN", "NAD", "NGN",
    "NIO", "NOK", "NPR", "NZD", "OMR", "PAB", "PEN", "PGK", "PHP", "PKR", "PLN", "PYG", "QAR",
    "RON", "RSD", "RUB", "RWF", "SAR", "SBD", "SCR", "SDG", "SEK", "SGD", "SHP", "SLE", "SOS",
    "SRD", "SSP", "STN", "SVC", "SYP", "SZL", "THB", "TJS", "TMT", "TND", "TOP", "TRY", "TTD",
    "TWD", "TZS", "UAH", "UGX", "USD", "USN", "UYI", "UYU", "UYW", "UZS", "VED", "VES", "VND",
    "VUV", "WST", "XAF", "XAG", "XAU", "XBA", "XBB", "XBC", "XBD", "XCD", "XDR", "XOF", "XPD",
    "XPF", "XPT", "XSU", "XTS", "XUA", "XXX", "YER", "ZAR", "ZMW", "ZWL",
];

/// Returns `true` if the given code is a recognized ISO 4217 currency code.
pub fn is_iso4217_currency(code: &str) -> bool {
    ISO4217_CODES.binary_search(&code).is_ok()
}

crate::sol! {
    #[derive(Debug, PartialEq, Eq)]
    interface IRolesAuth {
        function hasRole(address account, bytes32 role) external view returns (bool);
        function getRoleAdmin(bytes32 role) external view returns (bytes32);
        function grantRole(bytes32 role, address account) external;
        function revokeRole(bytes32 role, address account) external;
        function renounceRole(bytes32 role) external;
        function setRoleAdmin(bytes32 role, bytes32 adminRole) external;

        event RoleMembershipUpdated(bytes32 indexed role, address indexed account, address indexed sender, bool hasRole);
        event RoleAdminUpdated(bytes32 indexed role, bytes32 indexed newAdminRole, address indexed sender);

        error Unauthorized();
    }
}

crate::sol! {
    /// DataToken token interface providing standard ERC20 functionality with Data-specific extensions.
    ///
    /// DataToken tokens extend the ERC20 standard with:
    /// - Currency denomination support for real-world asset backing
    /// - Supply caps for controlled token issuance
    /// - Pause/unpause functionality for emergency controls
    /// - Memo support for transaction context
    /// The interface supports both standard token operations and administrative functions
    /// for managing token behavior.
    #[derive(Debug, PartialEq, Eq)]
    #[allow(clippy::too_many_arguments)]
    interface IDataToken {
        // Standard token functions
        function name() external view returns (string memory);
        function symbol() external view returns (string memory);
        function decimals() external pure returns (uint8);
        function totalSupply() external view returns (uint256);
        function balanceOf(address account) external view returns (uint256);
        function transfer(address to, uint256 amount) external returns (bool);
        function approve(address spender, uint256 amount) external returns (bool);
        function allowance(address owner, address spender) external view returns (uint256);
        function transferFrom(address from, address to, uint256 amount) external returns (bool);
        function mint(address to, uint256 amount) external;
        function burn(uint256 amount) external;

        // DataToken Extension
        function currency() external view returns (string memory);
        function supplyCap() external view returns (uint256);
        function paused() external view returns (bool);
        function logoURI() external view returns (string memory);
        function setLogoURI(string calldata newLogoURI) external;
        function mintWithMemo(address to, uint256 amount, bytes32 memo) external;
        function burnWithMemo(uint256 amount, bytes32 memo) external;
        function transferWithMemo(address to, uint256 amount, bytes32 memo) external;
        function transferFromWithMemo(address from, address to, uint256 amount, bytes32 memo) external returns (bool);

        // Admin Functions
        function setSupplyCap(uint256 newSupplyCap) external;
        function pause() external;
        function unpause() external;

        /// @notice Returns the role identifier for pausing the contract
        /// @return The pause role identifier
        function PAUSE_ROLE() external view returns (bytes32);

        /// @notice Returns the role identifier for unpausing the contract
        /// @return The unpause role identifier
        function UNPAUSE_ROLE() external view returns (bytes32);

        /// @notice Returns the role identifier for issuing tokens
        /// @return The issuer role identifier
        function ISSUER_ROLE() external view returns (bytes32);

        // EIP-2612 Permit Functions
        function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
        function nonces(address owner) external view returns (uint256);
        function DOMAIN_SEPARATOR() external view returns (bytes32);

        // Events
        event Transfer(address indexed from, address indexed to, uint256 amount);
        event Approval(address indexed owner, address indexed spender, uint256 amount);
        event Mint(address indexed to, uint256 amount);
        event Burn(address indexed from, uint256 amount);
        event TransferWithMemo(address indexed from, address indexed to, uint256 amount, bytes32 indexed memo);
        event SupplyCapUpdate(address indexed updater, uint256 indexed newSupplyCap);
        event PauseStateUpdate(address indexed updater, bool isPaused);
        event LogoURIUpdated(address indexed updater, string newLogoURI);

        // Errors
        error InsufficientBalance(uint256 available, uint256 required, address token);
        error InsufficientAllowance();
        error SupplyCapExceeded();
        error InvalidSupplyCap();
        error InvalidPayload();
        error InvalidRecipient();
        error ContractPaused();
        error InvalidCurrency();
        error InvalidAmount();
        error Unauthorized();
        error InvalidToken();
        error Uninitialized();
        error PermitExpired();
        error InvalidSignature();
        error LogoURITooLong();
        error InvalidLogoURI();
    }
}

impl IDataToken::IDataTokenCalls {
    /// Returns the recipient address for the DataToken call, if one exists.
    pub fn to(&self) -> Option<Address> {
        Some(match self {
            Self::transfer(c) => c.to,
            Self::transferWithMemo(c) => c.to,
            Self::transferFrom(c) => c.to,
            Self::transferFromWithMemo(c) => c.to,
            Self::mint(c) => c.to,
            Self::mintWithMemo(c) => c.to,
            _ => return None,
        })
    }

    /// Returns `true` if `input` matches one of the recognized [DataToken payment] selectors:
    /// - `transfer` / `transferWithMemo`
    /// - `transferFrom` / `transferFromWithMemo`
    /// - `approve`
    /// - `mint` / `mintWithMemo`
    /// - `burn` / `burnWithMemo`
    ///
    /// # NOTES
    /// - Only validates calldata; the caller must check the DataToken address prefix on `to`.
    /// - Only selector and exact ABI-encoded length match, no decoding (better performance).
    ///
    /// [DataToken payment]: <https://docs.data.xyz/protocol/data-token/overview#get-predictable-payment-fees>
    pub fn is_payment(input: &[u8]) -> bool {
        fn is_call<C: SolCall>(input: &[u8]) -> bool {
            let Some(encoded_size) = <C::Parameters<'_> as SolType>::ENCODED_SIZE else {
                return false;
            };

            input.first_chunk::<4>() == Some(&C::SELECTOR) && input.len() == 4 + encoded_size
        }

        is_call::<IDataToken::transferCall>(input)
            || is_call::<IDataToken::transferWithMemoCall>(input)
            || is_call::<IDataToken::transferFromCall>(input)
            || is_call::<IDataToken::transferFromWithMemoCall>(input)
            || is_call::<IDataToken::approveCall>(input)
            || is_call::<IDataToken::mintCall>(input)
            || is_call::<IDataToken::mintWithMemoCall>(input)
            || is_call::<IDataToken::burnCall>(input)
            || is_call::<IDataToken::burnWithMemoCall>(input)
    }

    /// Returns addresses whose balance slots are accessed by this call.
    ///
    /// For transfers: `[to]` or `[from, to]`. For mints: `[to]`.
    /// For burns, approves, and view calls: empty.
    pub fn balance_addresses(&self) -> [Option<Address>; 2] {
        match self {
            Self::transfer(c) => [Some(c.to), None],
            Self::transferWithMemo(c) => [Some(c.to), None],
            Self::transferFrom(c) => [Some(c.from), Some(c.to)],
            Self::transferFromWithMemo(c) => [Some(c.from), Some(c.to)],
            Self::mint(c) => [Some(c.to), None],
            Self::mintWithMemo(c) => [Some(c.to), None],
            _ => [None, None],
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use alloc::vec::Vec;
    use alloy_primitives::{Address, B256, U256};

    #[rustfmt::skip]
    /// Returns valid ABI-encoded calldata for every recognized DataToken payment selector.
    fn payment_calldatas() -> [Vec<u8>; 9] {
        let (to, from, amount, memo) = (Address::random(), Address::random(), U256::random(), B256::random());

        [
            IDataToken::transferCall { to, amount }.abi_encode(),
            IDataToken::transferWithMemoCall { to, amount, memo }.abi_encode(),
            IDataToken::transferFromCall { from, to, amount }.abi_encode(),
            IDataToken::transferFromWithMemoCall { from, to, amount, memo }.abi_encode(),
            IDataToken::approveCall { spender: to, amount }.abi_encode(),
            IDataToken::mintCall { to, amount }.abi_encode(),
            IDataToken::mintWithMemoCall { to, amount, memo }.abi_encode(),
            IDataToken::burnCall { amount }.abi_encode(),
            IDataToken::burnWithMemoCall { amount, memo }.abi_encode(),
        ]
    }

    #[rustfmt::skip]
    /// Returns ABI-encoded calldata for DataToken selectors NOT recognized as payments.
    fn non_payment_calldatas() -> [Vec<u8>; 2] {
        let mut data = IDataToken::transferCall { to: Address::random(), amount: U256::random() }.abi_encode();
        data[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        [
            // non-payment DataToken calls with known selectors
            IDataToken::permitCall {
                owner: Address::random(), spender: Address::random(), value: U256::random(), deadline: U256::random(),
                v: u8::MAX, r: B256::random(), s: B256::random() }.abi_encode(),
            // non-payment DataToken calls with unknown selectors
            data,
        ]
    }

    #[test]
    fn test_is_payment() {
        for calldata in payment_calldatas() {
            assert!(IDataToken::IDataTokenCalls::is_payment(&calldata))
        }

        for calldata in non_payment_calldatas() {
            assert!(!IDataToken::IDataTokenCalls::is_payment(&calldata))
        }
    }
}
