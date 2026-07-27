//! `DataState` — Rollup predeploy (0x1c00...0000).

pub use DataState::{DataStateErrors as DataStateError, DataStateEvents as DataStateEvent};

crate::sol! {
    #[derive(Debug, PartialEq, Eq)]
    contract DataState {
        event DataBlockFinalized(bytes32 indexed blockHash, uint64 indexed blockNumber, bytes32 stateRoot);

        error InvalidParentHash();
        error InvalidBlockNumber();
        error InvalidRlpData();
        error OnlyRollupInbox();

        function dataBlockHash() external view returns (bytes32);
        function dataBlockNumber() external view returns (uint64);

        function finalizeData(bytes calldata header) external;
        function readDataStorageSlot(address account, bytes32 slot) external view returns (bytes32);
        function readDataStorageSlots(address account, bytes32[] calldata slots) external view returns (bytes32[] memory);
    }
}
