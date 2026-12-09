use super::*;

const BROKER: [u8; 32] = [1; 32];
const OTHER_BROKER: [u8; 32] = [9; 32];

fn invite() -> Invite {
    Invite {
        broker: BROKER,
        target: Target {
            channel: [2; 32],
            key: [3; 32],
        },
    }
}

#[test]
fn wake_requires_both_identities_broker_and_signs_priority_and_freshness() -> Result<()> {
    let phone = Identity::generate()?;
    let desktop = Identity::generate()?;
    let other = Identity::generate()?;
    let now = 1_000;
    let public = phone.public_key()?;
    let credentials = Credentials::issue(&phone, &desktop.public_key()?, &invite(), 3, now)?;
    assert_eq!(credentials.epoch(), 3);
    assert_eq!(credentials.issued_at(), now);
    assert_eq!(credentials.expires(), now + MAX_GRANT_LIFETIME_SECS);

    let req = credentials.wake(&public, &desktop, true, now)?;
    assert_eq!(req.broker(), BROKER);
    assert_eq!(req.grant_epoch(), 3);
    assert_eq!(req.phone(), &public);
    let (nonce, expiry) = req.verify(&public, &BROKER, now)?;
    assert_eq!(req.verify_self_contained(&BROKER, now)?, (nonce, expiry));
    assert_eq!(req.nonce(), nonce);
    assert_eq!(req.expires(), expiry);
    assert_eq!(expiry, now + TTL);
    assert!(req.verify_self_contained(&OTHER_BROKER, now).is_err());
    assert!(req.verify(&public, &OTHER_BROKER, now).is_err());

    assert_ne!(
        credentials
            .wake(&public, &desktop, true, now)?
            .verify(&public, &BROKER, now)?
            .0,
        nonce
    );
    assert!(req.verify(&public, &BROKER, expiry).is_err());
    assert!(req.verify(&public, &BROKER, now - 6).is_err());
    assert!(req.verify(&other.public_key()?, &BROKER, now).is_err());
    assert!(credentials.wake(&public, &other, true, now).is_err());
    assert!(
        credentials
            .wake(&other.public_key()?, &desktop, true, now)
            .is_err()
    );
    assert!(
        credentials
            .wake(&public, &desktop, true, credentials.expires())
            .is_err()
    );

    // Tampered embedded phone key or grant signature fails verify_self_contained.
    let mut tampered = req.clone();
    tampered.phone = other.public_key()?;
    assert!(tampered.verify_self_contained(&BROKER, now).is_err());
    tampered = req.clone();
    tampered.grant.signature = B64.encode(other.sign(&tampered.grant.digest())?);
    assert!(tampered.verify_self_contained(&BROKER, now).is_err());
    tampered = req.clone();
    tampered.grant.epoch = 4;
    assert!(tampered.verify_self_contained(&BROKER, now).is_err());

    tampered = req.clone();
    tampered.interactive = false;
    assert!(tampered.verify(&public, &BROKER, now).is_err());
    tampered = req.clone();
    tampered.nonce[0] ^= 1;
    assert!(tampered.verify(&public, &BROKER, now).is_err());
    tampered = req.clone();
    tampered.expires += 1;
    assert!(tampered.verify(&public, &BROKER, now).is_err());
    tampered = req;
    tampered.signature = B64.encode(other.sign(&tampered.digest())?);
    assert!(tampered.verify(&public, &BROKER, now).is_err());
    tampered.desktop = other.public_key()?;
    assert!(tampered.verify(&public, &BROKER, now).is_err());
    Ok(())
}

#[test]
fn grant_lifetime_bounds_are_enforced_even_when_signed() -> Result<()> {
    let phone = Identity::generate()?;
    let public = phone.public_key()?;
    let desktop = Identity::generate()?;
    let desktop_pk = desktop.public_key()?;
    let inv = invite();
    let now = 10_000;

    let make = |issued_at: u64, expires: u64| -> Result<Credentials> {
        let mut grant = Grant {
            id: [7; 16],
            broker: inv.broker,
            phone: public.sha256_hash(),
            desktop: desktop_pk.sha256_hash(),
            invite: inv.hash(),
            epoch: 1,
            issued_at,
            expires,
            signature: String::new(),
        };
        grant.signature = B64.encode(phone.sign(&grant.digest())?);
        Ok(Credentials {
            broker: inv.broker,
            grant,
        })
    };

    // Allowed within +MAX_CLOCK_SKEW_SECS.
    let skewed = make(
        now + MAX_CLOCK_SKEW_SECS,
        now + MAX_CLOCK_SKEW_SECS + MAX_GRANT_LIFETIME_SECS,
    )?;
    skewed.validate(&public, &desktop_pk, &inv, now)?;

    // Reject issued_at too far in future, expires <= issued_at, and lifetime > 365d.
    for (iat, exp) in [
        (now + MAX_CLOCK_SKEW_SECS + 1, now + 1000),
        (now, now),
        (now, now - 1),
        (now, now + MAX_GRANT_LIFETIME_SECS + 1),
        (now - 100, now - 100 + MAX_GRANT_LIFETIME_SECS + 1),
    ] {
        let bad = make(iat, exp)?;
        assert!(bad.validate(&public, &desktop_pk, &inv, now).is_err());
        assert!(bad.grant.verify(&public, &BROKER, now).is_err());
        let mut req = WakeRequest {
            grant: bad.grant.clone(),
            phone: public.clone(),
            desktop: desktop_pk.clone(),
            interactive: true,
            nonce: [0; 12],
            expires: now + TTL,
            signature: String::new(),
        };
        req.signature = B64.encode(desktop.sign(&req.digest())?);
        assert!(req.verify_self_contained(&BROKER, now).is_err());
    }
    Ok(())
}

#[test]
fn registration_confirmation_and_revocation_bind_broker_token_and_epoch() -> Result<()> {
    let phone = Identity::generate()?;
    let desktop = Identity::generate()?.public_key()?;
    let now = 5_000;

    let reg = Registration::new(&phone, BROKER, "fcm-token-1".into(), 4, now)?;
    reg.verify(&BROKER, now)?;
    assert!(reg.verify(&OTHER_BROKER, now).is_err());
    let mut bad_reg = reg.clone();
    bad_reg.min_epoch = 5;
    assert!(bad_reg.verify(&BROKER, now).is_err());

    let challenge = "a".repeat(64);
    let th = token_hash("fcm-token-1");
    let conf = Confirmation::new(&phone, BROKER, th, challenge)?;
    conf.verify(&BROKER)?;
    assert!(conf.verify(&OTHER_BROKER).is_err());
    let mut bad_conf = conf.clone();
    bad_conf.token_hash = token_hash("fcm-token-2");
    assert!(bad_conf.verify(&BROKER).is_err());

    let creds = Credentials::issue(&phone, &desktop, &invite(), 2, now)?;
    let rev = creds.revoke(&phone, 5)?;
    assert_eq!(rev.grant_id, Some(creds.grant_id()));
    assert_eq!(rev.grant_epoch, 2);
    assert_eq!(rev.min_epoch, 5);
    rev.verify(&BROKER)?;
    assert!(rev.verify(&OTHER_BROKER).is_err());
    let mut bad_rev = rev.clone();
    bad_rev.min_epoch = 6;
    assert!(bad_rev.verify(&BROKER).is_err());
    let mut bad_rev = rev.clone();
    bad_rev.grant_epoch = 3;
    assert!(bad_rev.verify(&BROKER).is_err());

    let floor = Revocation::advance_min_epoch(&phone, BROKER, 10)?;
    assert_eq!(floor.grant_id, None);
    assert_eq!(floor.min_epoch, 10);
    floor.verify(&BROKER)?;
    assert!(floor.verify(&OTHER_BROKER).is_err());

    let mut invalid_floor = floor;
    invalid_floor.expires = now + 10;
    invalid_floor.signature = B64.encode(phone.sign(&invalid_floor.digest())?);
    assert!(invalid_floor.verify(&BROKER).is_err());
    Ok(())
}

#[test]
fn serialized_credentials_contain_only_broker_and_signed_grant() -> Result<()> {
    let phone = Identity::generate()?;
    let public = phone.public_key()?;
    let desktop = Identity::generate()?.public_key()?;
    let now = 1_000;
    let invite = invite();
    let credentials = Credentials::issue(&phone, &desktop, &invite, 0, now)?;
    let json = serde_json::to_value(&credentials)?;
    assert_eq!(
        json,
        serde_json::json!({"broker": invite.broker, "grant": credentials.grant})
    );
    let restored: Credentials = serde_json::from_value(json)?;
    assert_eq!(credentials, restored);
    restored.validate(&public, &desktop, &invite, now)?;

    let mut tampered = restored;
    tampered.broker[0] ^= 1;
    assert!(tampered.validate(&public, &desktop, &invite, now).is_err());
    Ok(())
}

#[test]
fn bearers_use_fixed_width_encoding_and_redact_debug() -> Result<()> {
    let desktop = DesktopBearer::from_bytes([0xff; 32]);
    let phone = desktop.phone_bearer();
    assert_eq!(phone.0, <[u8; 32]>::from(Sha256::digest([0xff; 32])));
    assert_eq!(format!("{desktop:?}"), "DesktopBearer(REDACTED)");
    assert_eq!(format!("{phone:?}"), "PhoneBearer(REDACTED)");

    // Human-readable (JSON) encodes as fixed-width 43-char base64url string.
    let low = serde_json::to_string(&PhoneBearer::from_bytes([0x00; 32]))?;
    let high = serde_json::to_string(&PhoneBearer::from_bytes([0xff; 32]))?;
    assert_eq!(low.len(), high.len());
    assert_eq!(low.len(), 45); // 43 chars + quotes
    assert_eq!(
        serde_json::from_str::<PhoneBearer>(&high)?,
        PhoneBearer::from_bytes([0xff; 32])
    );
    // Legacy integer-array JSON is rejected.
    assert!(serde_json::from_str::<PhoneBearer>(&serde_json::to_string(&[0u8; 32])?).is_err());

    // Non-human-readable serializers receive `serialize_bytes` (not a tuple/seq).
    struct ExpectBytes;
    #[derive(Debug, thiserror::Error)]
    #[error("unexpected")]
    struct Err_;
    impl serde::ser::Error for Err_ {
        fn custom<T: std::fmt::Display>(_: T) -> Self {
            Err_
        }
    }
    macro_rules! reject {
        ($($name:ident($($ty:ty),*)),* $(,)?) => {
            $(fn $name(self, $(_: $ty),*) -> std::result::Result<Vec<u8>, Err_> { Err(Err_) })*
        };
    }
    impl serde::Serializer for ExpectBytes {
        type Ok = Vec<u8>;
        type Error = Err_;
        type SerializeSeq = serde::ser::Impossible<Vec<u8>, Err_>;
        type SerializeTuple = serde::ser::Impossible<Vec<u8>, Err_>;
        type SerializeTupleStruct = serde::ser::Impossible<Vec<u8>, Err_>;
        type SerializeTupleVariant = serde::ser::Impossible<Vec<u8>, Err_>;
        type SerializeMap = serde::ser::Impossible<Vec<u8>, Err_>;
        type SerializeStruct = serde::ser::Impossible<Vec<u8>, Err_>;
        type SerializeStructVariant = serde::ser::Impossible<Vec<u8>, Err_>;
        fn is_human_readable(&self) -> bool {
            false
        }
        fn serialize_bytes(self, v: &[u8]) -> std::result::Result<Vec<u8>, Err_> {
            Ok(v.to_vec())
        }
        fn serialize_some<T: ?Sized + Serialize>(
            self,
            _: &T,
        ) -> std::result::Result<Vec<u8>, Err_> {
            Err(Err_)
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: &T,
        ) -> std::result::Result<Vec<u8>, Err_> {
            Err(Err_)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> std::result::Result<Vec<u8>, Err_> {
            Err(Err_)
        }
        fn serialize_seq(self, _: Option<usize>) -> std::result::Result<Self::SerializeSeq, Err_> {
            Err(Err_)
        }
        fn serialize_tuple(self, _: usize) -> std::result::Result<Self::SerializeTuple, Err_> {
            Err(Err_)
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeTupleStruct, Err_> {
            Err(Err_)
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeTupleVariant, Err_> {
            Err(Err_)
        }
        fn serialize_map(self, _: Option<usize>) -> std::result::Result<Self::SerializeMap, Err_> {
            Err(Err_)
        }
        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeStruct, Err_> {
            Err(Err_)
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeStructVariant, Err_> {
            Err(Err_)
        }
        reject!(
            serialize_bool(bool),
            serialize_i8(i8),
            serialize_i16(i16),
            serialize_i32(i32),
            serialize_i64(i64),
            serialize_u8(u8),
            serialize_u16(u16),
            serialize_u32(u32),
            serialize_u64(u64),
            serialize_f32(f32),
            serialize_f64(f64),
            serialize_char(char),
            serialize_str(&str),
            serialize_none(),
            serialize_unit(),
            serialize_unit_struct(&'static str),
            serialize_unit_variant(&'static str, u32, &'static str),
        );
    }
    assert_eq!(phone.serialize(ExpectBytes).unwrap(), phone.0.to_vec());
    assert_eq!(desktop.serialize(ExpectBytes).unwrap(), desktop.0.to_vec());
    Ok(())
}
