//! Native `RollupFactory` precompile ABI.

use alloy_primitives::{Address, FixedBytes, address, fixed_bytes};

pub use RollupFactory::RollupInfo;

/// RollupFactory address.
pub const ROLLUP_FACTORY_ADDRESS: Address = address!("0x5aF2000000000000000000000000000000000000");
pub const ROLLUP_PORTAL_PREFIX: FixedBytes<12> = fixed_bytes!("5AD000000000000000000000");
pub const ROLLUP_PORTAL_IMPL_ADDRESS: Address =
    address!("0x5AD1000000000000000000000000000000000000");
pub const ROLLUP_VERIFIER_ADDRESS: Address = address!("0x5a56000000000000000000000000000000000000");
pub const ROLLUP_MESSENGER_ADDRESS: Address =
    address!("0x5A4d000000000000000000000000000000000000");

crate::sol! {
    #[derive(Debug)]
    contract RollupFactory {
        struct RollupInfo {
            uint32 rollupId;
            address portal;
            bool accessMode;
            bool gatewayMode;
            address admin;
            address[] sequencers;
            uint8 threshold;
            address verifier;
            string rpcUrl;
        }
        struct CreateRollupParams {
            address initialToken;
            bool accessMode;
            bool gatewayMode;
            address[] allowedAccounts;
            address[] rollupGateways;
            address admin;
            address[] sequencers;
            uint8 threshold;
            string rpcUrl;
        }
        event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
        event RollupCreated(
            uint32 indexed rollupId,
            address indexed portal,
            address initialToken,
            bool accessMode,
            bool gatewayMode,
            address admin,
            address[] sequencers,
            uint8 threshold,
            address verifier
        );
        error InvalidToken();
        error NotOwner();
        error InvalidAdmin();
        error InvalidSequencerSet();
        function owner() external view returns (address);
        function transferOwnership(address newOwner) external;
        function createRollup(CreateRollupParams calldata params) external returns (uint32 rollupId, address portal);
        function rollups(uint32 rollupId) external view returns (RollupInfo memory);
        function nextRollupId() external view returns (uint32);
        function isRollupPortal(address portal) external view returns (bool);
    }
}
