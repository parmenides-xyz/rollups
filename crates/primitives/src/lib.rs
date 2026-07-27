//! Primitive types used by the rollup.
//!
//! This crate is `no_std` compatible so it can be used inside proving guests,
//! TEE enclaves, and host-side tooling.

#![cfg_attr(not(feature = "std"), no_std)]

pub mod constants;
