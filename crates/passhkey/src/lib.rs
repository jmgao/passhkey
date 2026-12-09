//! Cross-platform Passhkey SSH agent daemon, pairing coordinator, and dual-path transport engine.

#[cfg(not(any(feature = "bluetooth", feature = "relay")))]
compile_error!(
    "passhkey requires at least one transport: enable the `bluetooth` or `relay` feature"
);

#[cfg(feature = "bluetooth")]
pub mod bluetooth;
pub mod config;
pub mod control_ipc;
#[path = "import_key/hardware_attestation.rs"]
pub mod hardware_attestation;
pub mod ipc_security;
pub mod pairing_flow;
#[cfg(feature = "relay")]
pub mod relay;
pub mod ssh_agent;
pub mod start_server;
pub mod state;
pub mod transport;
pub mod util;
