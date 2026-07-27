//! `IRollupInbox` — Rollup L2 system contract interface (0x1c00...0001).

pub use IRollupInbox::{
    ChaumPedersenProof, DecryptionData, Deposit, DepositType, EnabledToken,
    IRollupInboxErrors as RollupInboxError, IRollupInboxEvents as RollupInboxEvent, QueuedDeposit,
};

use alloy_primitives::{Address, B256};

crate::sol! {
    #[derive(Debug, PartialEq, Eq)]
    contract IRollupInbox {
        // -- Shared types --

        struct Deposit {
            address token;
            address sender;
            address to;
            uint128 amount;
            address dataRefundRecipient;
            bytes32 memo;
        }

        /// Token enabled on L1 for bridging to the rollup.
        struct EnabledToken {
            address token;
            string name;
            string symbol;
            string currency;
        }

        /// Deposit types for the unified deposit queue.
        enum DepositType {
            Regular,
            Encrypted,
        }

        /// A canonical deposit (regular or encrypted) passed to `advanceData`.
        struct QueuedDeposit {
            DepositType depositType;
            bytes depositData;
        }

        /// Chaum-Pedersen proof for ECDH shared secret derivation.
        struct ChaumPedersenProof {
            bytes32 s;
            bytes32 c;
        }

        /// Decryption data provided by the sequencer for encrypted deposits.
        struct DecryptionData {
            bytes32 sharedSecret;
            uint8 sharedSecretYParity;
            ChaumPedersenProof cpProof;
        }

        // -- Events --

        event DataAdvanced(
            bytes32 indexed dataBlockHash,
            uint64 indexed dataBlockNumber,
            uint256 depositsProcessed,
            bytes32 newProcessedDepositQueueHash,
            uint64 lastProcessedDepositNumber
        );

        event DepositProcessed(
            bytes32 indexed depositHash,
            address indexed sender,
            address indexed to,
            address token,
            uint128 amount,
            bytes32 memo
        );

        event EncryptedDepositProcessed(
            bytes32 indexed depositHash,
            address indexed sender,
            address indexed to,
            address token,
            uint128 amount,
            bytes32 memo
        );

        event EncryptedDepositFailed(
            bytes32 indexed depositHash,
            address indexed sender,
            address token,
            uint128 amount
        );

        event DepositFailed(
            bytes32 indexed depositHash,
            address indexed sender,
            address indexed to,
            address token,
            uint128 amount,
            address dataRefundRecipient
        );

        event WithdrawalBounceBackProcessed(address indexed rollupFallbackRecipient, address token, uint128 amount);

        event WithdrawalBounceBackPending(address indexed rollupFallbackRecipient, address token, uint128 amount);

        event RefundClaimed(address indexed recipient, address indexed token, uint128 amount);

        /// Emitted when a token is enabled on the rollup via advanceData.
        event TokenEnabled(address indexed token, string name, string symbol, string currency);

        error OnlySequencer();
        error InvalidDepositQueueHash();
        error MissingDecryptionData();
        error ExtraDecryptionData();
        error InvalidSharedSecretProof();

        function processedDepositQueueHash() external view returns (bytes32);
        function processedDepositNumber() external view returns (uint64);
        function dataPortal() external view returns (address);
        function dataState() external view returns (address);
        function config() external view returns (address);
        function refunds(address token, address owner) external view returns (uint128);
        function claimRefund(address token) external returns (uint128 amount);

        function advanceData(
            bytes calldata header,
            QueuedDeposit[] calldata deposits,
            DecryptionData[] calldata decryptions,
            EnabledToken[] calldata enabledTokens
        ) external;
    }
}

impl EnabledToken {
    /// Build the event emitted after enabling this token on the rollup.
    pub fn enabled_event(self) -> RollupInboxEvent {
        RollupInboxEvent::token_enabled(self.token, self.name, self.symbol, self.currency)
    }
}

impl Deposit {
    /// Build the event emitted after a successful regular deposit.
    pub fn processed_event(&self, deposit_hash: B256) -> RollupInboxEvent {
        RollupInboxEvent::deposit_processed(
            deposit_hash,
            self.sender,
            self.to,
            self.token,
            self.amount,
            self.memo,
        )
    }

    /// Build the event emitted after a failed regular deposit.
    pub fn failed_event(&self, deposit_hash: B256) -> RollupInboxEvent {
        RollupInboxEvent::deposit_failed(
            deposit_hash,
            self.sender,
            self.to,
            self.token,
            self.amount,
            self.dataRefundRecipient,
        )
    }

    /// Build the event emitted after processing a withdrawal bounce-back.
    pub fn withdrawal_bounce_back_processed_event(
        &self,
        fallback_recipient: Address,
    ) -> RollupInboxEvent {
        RollupInboxEvent::withdrawal_bounce_back_processed(
            fallback_recipient,
            self.token,
            self.amount,
        )
    }

    /// Build the event emitted after parking a failed withdrawal bounce-back.
    pub fn withdrawal_bounce_back_pending_event(
        &self,
        fallback_recipient: Address,
    ) -> RollupInboxEvent {
        RollupInboxEvent::withdrawal_bounce_back_pending(
            fallback_recipient,
            self.token,
            self.amount,
        )
    }
}
