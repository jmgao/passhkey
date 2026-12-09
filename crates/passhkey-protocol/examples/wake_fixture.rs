//! Generate disposable, Rust-signed requests for the Worker interoperability tests.
//! These deterministic test identities are public. Never use them for real pairings.
//!
//! Usage:
//!   wake_fixture <id> <broker_url> register <now> <token> [min_epoch]
//!   wake_fixture <id> <broker_url> confirm <challenge> <token>
//!   wake_fixture <id> <broker_url> wake <now> [epoch] [min_epoch]
//!   wake_fixture <id> <broker_url> advance_epoch <min_epoch>
use anyhow::{Context, Result, bail};
use passhkey_crypto::identity::DeviceIdentityKeyPair;
use passhkey_protocol::wake::{
    Confirmation, Credentials, Invite, Registration, Revocation, Target, base_url, service_id,
    token_hash,
};
use serde_json::json;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let id: u8 = args.next().context("missing phone id")?.parse()?;
    let broker_raw = args.next().context("missing broker_url")?;
    let broker = service_id(&base_url(&broker_raw)?);
    let phone = DeviceIdentityKeyPair::from_seeds([id; 32], [id; 48])?;
    let phone_pk = phone.public_key()?;
    let operation = args.next().context("missing operation")?;
    match operation.as_str() {
        "confirm" => {
            let challenge = args.next().context("missing challenge")?;
            let token = args.next().context("missing token")?;
            let confirmation = Confirmation::new(&phone, broker, token_hash(&token), challenge)?;
            println!("{}", serde_json::to_string(&confirmation)?);
        }
        "register" => {
            let now: u64 = args.next().context("missing timestamp")?.parse()?;
            let token = args.next().context("missing token")?;
            let min_epoch: u64 = args.next().map_or(Ok(0), |s| s.parse())?;
            let path = format!(
                "/ready/{}/{}",
                hex::encode(phone_pk.sha256_hash()),
                hex::encode(token_hash(&token))
            );
            let registration = Registration::new(&phone, broker, token, min_epoch, now)?;
            println!("{}", json!({"path": path, "registration": registration}));
        }
        "wake" => {
            let now: u64 = args.next().context("missing timestamp")?.parse()?;
            let epoch: u64 = args.next().map_or(Ok(0), |s| s.parse())?;
            let min_epoch: u64 = args.next().map_or(Ok(0), |s| s.parse())?;
            let desktop = DeviceIdentityKeyPair::from_seeds([101; 32], [101; 48])?;
            let invite = Invite {
                broker,
                target: Target {
                    channel: [43; 32],
                    key: [44; 32],
                },
            };
            let credentials =
                Credentials::issue(&phone, &desktop.public_key()?, &invite, epoch, now)?;
            let requests = (0..7)
                .map(|n| credentials.wake(&phone_pk, &desktop, n == 0, now))
                .collect::<Result<Vec<_>>>()?;
            let revoke = credentials.revoke(&phone, min_epoch)?;
            println!("{}", json!({"requests": requests, "revoke": revoke}));
        }
        "advance_epoch" => {
            let min_epoch: u64 = args.next().context("missing min_epoch")?.parse()?;
            let revoke = Revocation::advance_min_epoch(&phone, broker, min_epoch)?;
            println!("{}", serde_json::to_string(&revoke)?);
        }
        other => bail!("unknown operation: {other}"),
    }
    Ok(())
}
