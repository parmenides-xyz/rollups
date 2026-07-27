//! Native `RollupInbox` precompile.
//!
//! The Inbox advances the Rollup's finalized Data checkpoint and consumes the canonical L1 deposit
//! queue. The implementation shares one execution-local [`L1State`] with `DataState` and the
//! Rollup EVM database adapter: `finalizeData` selects the child anchor used by sequencer
//! admission and every subsequent deposit, policy, and portal read.
//!
//! Runtime execution processes a contiguous prefix of the portal deposit queue and reads its
//! canonical head at the selected child anchor. The batch proof, not this precompile, proves that
//! the post-state processed hash is an ancestor of that head by validating the unprocessed suffix.
//! Observing the head read in the execution witness is not sufficient without that explicit proof
//! constraint.

mod dispatch;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use alloy_evm::precompiles::DynPrecompile;
use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use data_precompiles::{
    error::DataPrecompileError,
    storage::{Handler, Mapping, Slot, StorageCtx},
    token::{DataToken, IDataToken, ISSUER_ROLE},
};
use data_precompiles_macros::contract;
use data_rollup_contracts::{
    DecryptionData, Deposit, DepositType, EnabledToken, EncryptedDeposit, IRollupInbox,
    IRollupOutbox, QueuedDeposit, RollupInboxError, RollupInboxEvent,
};
use rollup_primitives::constants::{
    PORTAL_CURRENT_DEPOSIT_QUEUE_HASH_SLOT, PORTAL_ENCRYPTION_KEYS_SLOT, ROLLUP_INBOX_ADDRESS,
    ROLLUP_OUTBOX_ADDRESS,
};

use crate::{
    AesGcmDecrypt, ChaumPedersenVerify, RollupPrecompileError, RollupResult,
    data_state::DataState,
    ecies::{ENCRYPTED_PAYLOAD_PLAINTEXT_SIZE, hkdf_info, hkdf_sha256},
    execution::NoCallRules,
    l1_storage::{L1State, L1StorageReader},
    outbox::RollupOutbox,
};

/// ABI selector for the block-opening `advanceData` system call.
pub const ADVANCE_DATA_SELECTOR: [u8; 4] = IRollupInbox::advanceDataCall::SELECTOR;

/// Rollup-side bridge Inbox state and deposit-processing logic.
#[contract(addr = ROLLUP_INBOX_ADDRESS)]
pub struct RollupInbox {
    /// Hash-chain head after the last processed L1 deposit.
    processed_deposit_queue_hash: B256,
    /// Monotonic number of deposits consumed from the L1 queue.
    processed_deposit_number: u64,
    /// Withdrawal bounce-back mints that failed and can be claimed later.
    withdrawal_bounce_backs: Mapping<Address, Mapping<Address, u128>>,
}

impl RollupInbox {
    /// Initialize the precompile account marker without changing protocol storage.
    pub fn initialize(&mut self) -> data_precompiles::Result<()> {
        self.__initialize()
    }

    /// Create the direct-call-only native Inbox precompile.
    pub fn create<P>(l1: L1State<P>, env: &crate::RollupPrecompileEnv) -> DynPrecompile
    where
        P: L1StorageReader,
    {
        crate::execution::create_precompile("RollupInbox", env, NoCallRules, move |data, caller| {
            Self::new().call(&l1, data, caller)
        })
    }

    fn advance_data<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        portal: Address,
        caller: Address,
        call: IRollupInbox::advanceDataCall,
    ) -> RollupResult<()> {
        if !caller.is_zero() {
            return Err(RollupInboxError::only_sequencer().into());
        }

        let deposit_count = u64::try_from(call.deposits.len())
            .map_err(|_| DataPrecompileError::under_overflow())?;
        let deposits = decode_deposits(call.deposits)?;

        let mut data_state = DataState::new();

        // Step 1: Advance Data state and select the child anchor used by all L1-backed reads.
        data_state.finalize_checkpoint(l1, call.header)?;
        let data_block_number = data_state.data_block_number()?;

        self.enable_tokens(call.enabledTokens)?;

        // Step 2: Process deposits and build hash chain
        let data_block_hash = data_state.data_block_hash()?;
        let mut current_hash = self.processed_deposit_queue_hash.read()?;
        let mut decryptions = call.decryptions.into_iter();
        let mut outbox = RollupOutbox::new();

        for queued in deposits {
            current_hash = queued.hash_with_tail(current_hash)?;

            match queued {
                DecodedQueuedDeposit::Regular(deposit) => {
                    self.process_deposit(&mut outbox, current_hash, deposit)
                }
                DecodedQueuedDeposit::Encrypted(deposit) => {
                    let Some(decryption) = decryptions.next() else {
                        return Err(RollupInboxError::missing_decryption_data().into());
                    };
                    let key = read_encryption_key(l1, portal, data_block_number, deposit.keyIndex)?;
                    self.process_deposit_encrypted(
                        &mut outbox,
                        portal,
                        current_hash,
                        deposit,
                        decryption,
                        key,
                    )
                }
            }?;
        }

        if decryptions.next().is_some() {
            return Err(RollupInboxError::extra_decryption_data().into());
        }

        // Step 3: Bind the canonical DATA queue head into the execution witness.
        //
        // `current_hash` may be an ancestor of this value when the sequencer processes only a
        // bounded prefix of pending deposits. The batch proof validates that hashing the
        // unprocessed suffix from `current_hash` reaches `data_current_hash`; requiring equality
        // here would incorrectly forbid partial processing.
        if !portal.is_zero() {
            let data_current_hash = l1.read_l1_storage(
                portal,
                PORTAL_CURRENT_DEPOSIT_QUEUE_HASH_SLOT,
                data_block_number,
            )?;
            if data_current_hash != current_hash {
                return Err(RollupInboxError::invalid_deposit_queue_hash().into());
            }
        }

        // Step 4: Update state
        self.processed_deposit_queue_hash.write(current_hash)?;
        let previous_number = self.processed_deposit_number.read()?;
        let processed_number = previous_number
            .checked_add(deposit_count)
            .ok_or_else(DataPrecompileError::under_overflow)?;
        self.processed_deposit_number.write(processed_number)?;

        self.emit_event(RollupInboxEvent::data_advanced(
            data_block_hash,
            data_block_number,
            U256::from(deposit_count),
            current_hash,
            processed_number,
        ))?;

        Ok(())
    }

    fn enable_tokens(&mut self, tokens: Vec<EnabledToken>) -> RollupResult<()> {
        for enabled in tokens {
            let mut token = DataToken::from_address(enabled.token)?;
            token.initialize(
                ROLLUP_INBOX_ADDRESS,
                &enabled.name,
                &enabled.symbol,
                &enabled.currency,
                ROLLUP_INBOX_ADDRESS,
            )?;
            token.grant_role_internal(ROLLUP_INBOX_ADDRESS, *ISSUER_ROLE)?;
            token.grant_role_internal(ROLLUP_OUTBOX_ADDRESS, *ISSUER_ROLE)?;

            self.emit_event(enabled.enabled_event())?;
        }
        Ok(())
    }

    fn process_deposit(
        &mut self,
        outbox: &mut RollupOutbox,
        current_hash: B256,
        deposit: Deposit,
    ) -> RollupResult<()> {
        // The user-facing `RollupPortal.deposit` entry point rejects a zero refund recipient, but
        // `RollupPortal._enqueueBounceBack` deliberately uses zero as the sentinel for an internal
        // withdrawal bounce-back and encodes its fallback nonce in `deposit.to`.
        if deposit.dataRefundRecipient.is_zero() {
            return self.process_withdrawal_bounce_back(outbox, deposit);
        }

        if self.try_mint(deposit.token, deposit.to, deposit.amount)? {
            self.emit_event(deposit.processed_event(current_hash))?;
        } else {
            outbox.enqueue_deposit_bounce_back(
                ROLLUP_INBOX_ADDRESS,
                IRollupOutbox::enqueueDepositBounceBackCall {
                    token: deposit.token,
                    amount: deposit.amount,
                    dataRefundRecipient: deposit.dataRefundRecipient,
                },
            )?;
            self.emit_event(deposit.failed_event(current_hash))?;
        }
        Ok(())
    }

    fn process_deposit_encrypted(
        &mut self,
        outbox: &mut RollupOutbox,
        portal: Address,
        current_hash: B256,
        deposit: EncryptedDeposit,
        decryption: DecryptionData,
        key: (B256, u8),
    ) -> RollupResult<()> {
        let Some((to, memo)) = recover_encrypted_payload(portal, &deposit, &decryption, key)?
        else {
            return self.fail_encrypted_deposit(outbox, current_hash, deposit);
        };

        if self.try_mint(deposit.token, to, deposit.amount)? {
            self.emit_event(deposit.processed_event(current_hash, to, memo))?;
        } else {
            self.fail_encrypted_deposit(outbox, current_hash, deposit)?;
        }
        Ok(())
    }

    fn fail_encrypted_deposit(
        &mut self,
        outbox: &mut RollupOutbox,
        current_hash: B256,
        deposit: EncryptedDeposit,
    ) -> RollupResult<()> {
        outbox.enqueue_deposit_bounce_back(
            ROLLUP_INBOX_ADDRESS,
            IRollupOutbox::enqueueDepositBounceBackCall {
                token: deposit.token,
                amount: deposit.amount,
                dataRefundRecipient: deposit.dataRefundRecipient,
            },
        )?;
        self.emit_event(deposit.failed_event(current_hash))?;
        Ok(())
    }

    fn process_withdrawal_bounce_back(
        &mut self,
        outbox: &mut RollupOutbox,
        deposit: Deposit,
    ) -> RollupResult<()> {
        let fallback_nonce = u64::from_be_bytes(
            deposit.to.as_slice()[12..]
                .try_into()
                .expect("address suffix is eight bytes"),
        );
        let recipient = outbox.consume_fallback_recipient(ROLLUP_INBOX_ADDRESS, fallback_nonce)?;
        if self.try_mint(deposit.token, recipient, deposit.amount)? {
            self.emit_event(deposit.withdrawal_bounce_back_processed_event(recipient))?;
        } else {
            let slot = self.withdrawal_bounce_backs[deposit.token][recipient].slot();
            Slot::<U256>::new(slot, self.address).sinc(U256::from(deposit.amount))?;
            self.emit_event(deposit.withdrawal_bounce_back_pending_event(recipient))?;
        }
        Ok(())
    }

    /// Mint with Solidity `try/catch` semantics: ordinary reverts are caught while fatal and
    /// out-of-gas failures abort the outer Inbox call.
    fn try_mint(&mut self, token: Address, to: Address, amount: u128) -> RollupResult<bool> {
        let checkpoint = self.storage.checkpoint();
        let result = DataToken::from_address(token).and_then(|mut token| {
            token.mint(
                ROLLUP_INBOX_ADDRESS,
                IDataToken::mintCall {
                    to,
                    amount: U256::from(amount),
                },
            )
        });
        match result {
            Ok(()) => {
                checkpoint.commit();
                Ok(true)
            }
            Err(error @ (DataPrecompileError::Fatal(_) | DataPrecompileError::OutOfGas)) => {
                Err(error.into())
            }
            Err(_) => Ok(false),
        }
    }

    fn claim_refund(&mut self, caller: Address, token: Address) -> RollupResult<u128> {
        let amount = self.withdrawal_bounce_backs[token][caller].read()?;
        self.withdrawal_bounce_backs[token][caller].delete()?;
        DataToken::from_address(token)?.mint(
            ROLLUP_INBOX_ADDRESS,
            IDataToken::mintCall {
                to: caller,
                amount: U256::from(amount),
            },
        )?;
        self.emit_event(RollupInboxEvent::refund_claimed(caller, token, amount))?;
        Ok(amount)
    }
}

/// A queue entry whose nested ABI payload has been validated before execution begins.
enum DecodedQueuedDeposit {
    Regular(Deposit),
    Encrypted(EncryptedDeposit),
}

impl DecodedQueuedDeposit {
    fn hash_with_tail(&self, tail: B256) -> data_precompiles::Result<B256> {
        let encoded = match self {
            Self::Regular(deposit) => {
                (DepositType::Regular, deposit.clone(), tail).abi_encode_params()
            }
            Self::Encrypted(deposit) => {
                (DepositType::Encrypted, deposit.clone(), tail).abi_encode_params()
            }
        };
        StorageCtx::default().keccak256(&encoded)
    }
}

impl TryFrom<QueuedDeposit> for DecodedQueuedDeposit {
    type Error = RollupPrecompileError;

    fn try_from(queued: QueuedDeposit) -> Result<Self, Self::Error> {
        match queued.depositType {
            DepositType::Regular => Deposit::abi_decode(&queued.depositData).map(Self::Regular),
            DepositType::Encrypted => {
                EncryptedDeposit::abi_decode(&queued.depositData).map(Self::Encrypted)
            }
            _ => return Err(RollupPrecompileError::MalformedCalldata),
        }
        .map_err(|_| RollupPrecompileError::MalformedCalldata)
    }
}

fn decode_deposits(deposits: Vec<QueuedDeposit>) -> RollupResult<Vec<DecodedQueuedDeposit>> {
    deposits.into_iter().map(TryInto::try_into).collect()
}

fn recover_encrypted_payload(
    portal: Address,
    deposit: &EncryptedDeposit,
    decryption: &DecryptionData,
    (key_x, key_y_parity): (B256, u8),
) -> RollupResult<Option<(Address, B256)>> {
    ChaumPedersenVerify::verify_chaum_pedersen_gas()?;
    if !ChaumPedersenVerify::verify(
        &deposit.encrypted.ephemeralPubkeyX.0,
        deposit.encrypted.ephemeralPubkeyYParity,
        &decryption.sharedSecret.0,
        decryption.sharedSecretYParity,
        &key_x.0,
        key_y_parity,
        &decryption.cpProof.s.0,
        &decryption.cpProof.c.0,
    ) {
        return Ok(None);
    }

    let info = hkdf_info(
        &portal,
        &deposit.keyIndex,
        &deposit.encrypted.ephemeralPubkeyX,
    );
    let key = hkdf_sha256(&decryption.sharedSecret.0, b"ecies-aes-key", &info);
    AesGcmDecrypt::charge_gas(deposit.encrypted.ciphertext.len(), 0)?;
    let (plaintext, valid) = AesGcmDecrypt::decrypt(
        &key,
        &deposit.encrypted.nonce.0,
        &deposit.encrypted.ciphertext,
        &[],
        &deposit.encrypted.tag.0,
    );
    if !valid || plaintext.len() != ENCRYPTED_PAYLOAD_PLAINTEXT_SIZE {
        return Ok(None);
    }

    Ok(Some((
        Address::from_slice(&plaintext[..20]),
        B256::from_slice(&plaintext[20..52]),
    )))
}

fn read_encryption_key<P: L1StorageReader>(
    l1: &L1State<P>,
    portal: Address,
    data_block_number: u64,
    key_index: U256,
) -> RollupResult<(B256, u8)> {
    let read_l1_portal_slot =
        |slot: U256| l1.read_l1_storage(portal, slot.into(), data_block_number);

    let base: U256 = keccak256(PORTAL_ENCRYPTION_KEYS_SLOT.as_slice()).into();
    let slot_x = key_index
        .checked_mul(U256::from(2))
        .and_then(|offset| base.checked_add(offset))
        .ok_or_else(DataPrecompileError::under_overflow)?;

    let x = read_l1_portal_slot(slot_x)?;
    if x.is_zero() {
        return Err(RollupInboxError::invalid_shared_secret_proof().into());
    }
    let meta = read_l1_portal_slot(
        slot_x
            .checked_add(U256::ONE)
            .ok_or_else(DataPrecompileError::under_overflow)?,
    )?;
    Ok((x, meta.as_slice()[31]))
}
