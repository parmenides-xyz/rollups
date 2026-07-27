pub mod common;
pub mod data_state;
pub mod data_token;
pub mod data_token_factory;
pub mod outbox;
pub mod rollup_config;
pub mod rollup_factory;
pub mod rollup_inbox;
pub mod rollup_portal;
pub mod rollup_tx_context;
pub mod swap_and_deposit_router;

pub use common::*;
pub use data_state::*;
pub use data_token::*;
pub use data_token_factory::*;
pub use outbox::*;
pub use rollup_config::*;
pub use rollup_factory::*;
pub use rollup_inbox::*;
pub use rollup_portal::*;
pub use rollup_tx_context::*;
pub use swap_and_deposit_router::*;

// Address and protocol constants the bindings build on. These live in `rollup-primitives` and are
// re-exported here so callers can reach them through the contracts crate.
pub use rollup_primitives::constants::{
    DATA_STATE_ADDRESS, EMPTY_SENTINEL, MAX_WITHDRAWAL_GAS_LIMIT, NO_QUEUE_INDEX,
    PORTAL_ACCESS_MODE_SLOT, PORTAL_ADMIN_SLOT, PORTAL_ENFORCEMENT_MODES_SLOT,
    PORTAL_GATEWAY_MODE_SLOT, PORTAL_IS_SEQUENCER_SLOT, PORTAL_MAX_DATA_GAS_RATE_SLOT,
    PORTAL_ROLE_SLOT, PORTAL_TOKEN_CONFIGS_SLOT, ROLLUP_CONFIG_ADDRESS, ROLLUP_FEE_MANAGER_ADDRESS,
    ROLLUP_INBOX_ADDRESS, ROLLUP_OUTBOX_ADDRESS, ROLLUP_TOKEN_ADDRESS, ROLLUP_TX_CONTEXT_ADDRESS,
};

use alloy_primitives::{Address, address};

pub const DATA_USD_ADDRESS: Address = ROLLUP_TOKEN_ADDRESS;
pub const DEFAULT_FEE_TOKEN: Address = DATA_USD_ADDRESS;
pub const DATA_TOKEN_FACTORY_ADDRESS: Address =
    address!("0x20FC000000000000000000000000000000000000");
