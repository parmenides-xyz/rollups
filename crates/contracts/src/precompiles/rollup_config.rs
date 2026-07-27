//! `RollupConfig` — Rollup system contract (0x1c00...0003).

crate::sol! {
    #[derive(Debug)]
    contract RollupConfig {
        function isAccessEnforced() external view returns (bool);
        function isGatewayOpen() external view returns (bool);
        function isAllowedAccount(address account) external view returns (bool);
        function isRollupGateway(address gateway) external view returns (bool);
        function isEnabledToken(address token) external view returns (bool);
        function maxDataGasRate() external view returns (uint128);
    }
}
