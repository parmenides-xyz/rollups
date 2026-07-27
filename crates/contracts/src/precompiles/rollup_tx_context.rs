//! `RollupTxContext` — Rollup precompile.

crate::sol! {
    #[derive(Debug)]
    contract RollupTxContext {
        function currentTxHash() external returns (bytes32);
    }
}
