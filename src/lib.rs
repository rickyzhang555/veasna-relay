//! `veasna-relay`: a small, access-controlled [iroh](https://github.com/n0-computer/iroh) relay.
//!
//! The relay forwards end-to-end encrypted iroh traffic between endpoints that cannot reach each
//! other directly. It never sees message contents. Access is decided per iroh endpoint ID.

pub mod access;
pub mod admin;
pub mod cert;
pub mod config;
pub mod endpoint;
pub mod files;
pub mod front;
pub mod health;
pub mod presence_mesh;
pub mod reload;
pub mod rendezvous;
pub mod reputation;
pub mod server;
pub mod shake;
pub mod stats;
pub mod stickers;
pub mod trace;

pub use access::{AccessMode, RelayAccess};
pub use config::Config;
pub use server::{RunningRelay, start};
