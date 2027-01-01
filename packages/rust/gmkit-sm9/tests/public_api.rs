//! External caller tests. Only the SDK's public API is in scope.
#![cfg(not(all(target_family = "wasm", target_os = "unknown")))]
#![forbid(unsafe_code)]

use gmkit_sm9::{
    DecryptOptions, EncMaster, EncryptOptions, Error, KexSession, Result, SignContext, SignMaster,
    kem_from_der, kem_to_der,
};

const ALICE: &[u8] = b"alice\0team";
const BOB: &[u8] = b"bob\xff";

#[test]
fn public_verifier_accepts_a_chunked_signature_for_the_exact_identity() -> Result<()> {
    let authority = SignMaster::generate()?;
    let alice = authority.extract(ALICE)?;
    let public = SignMaster::from_public_pem(&authority.to_public_pem_compressed()?)?;
    assert!(matches!(public.extract(ALICE), Err(Error::InvalidKey)));

    let mut signing = SignContext::new();
    signing.update(b"hello ")?;
    signing.update(b"world")?;
    let signature = signing.sign_compressed(&alice)?;
    for (id, expected) in [(ALICE, true), (b"alice".as_slice(), false)] {
        let mut verifying = SignContext::new();
        verifying.update(b"hello world")?;
        assert_eq!(verifying.verify(&public, id, &signature)?, expected);
    }
    Ok(())
}

#[test]
fn kem_transport_requires_explicit_der_conversion() -> Result<()> {
    let authority = EncMaster::generate()?;
    let bob = authority.extract(BOB)?;
    let sender = EncMaster::from_public_pem(&authority.to_public_pem_compressed()?)?;
    assert!(matches!(sender.extract(BOB), Err(Error::InvalidKey)));

    for (compressed, size) in [(false, 65), (true, 33)] {
        let sealed = sender.encapsulate(BOB, 32, compressed)?;
        assert_eq!(sealed.ciphertext.len(), size);
        let der = kem_to_der(&sealed.ciphertext)?;
        assert!(bob.decapsulate(BOB, &der, 32).is_err());
        let raw = kem_from_der(&der)?;
        assert_eq!(raw, sealed.ciphertext);
        assert!(bob.decapsulate(BOB, &raw, 32)? == sealed.secret);
    }
    Ok(())
}

#[test]
fn confirmed_exchange_releases_each_key_only_after_its_peer_is_verified() -> Result<()> {
    let authority = EncMaster::generate()?;
    let mut alice = KexSession::new(&authority.extract(ALICE)?, ALICE, BOB, true, 32, true)?;
    let mut bob = KexSession::new(&authority.extract(BOB)?, BOB, ALICE, false, 32, true)?;
    let s1 = bob.receive(&alice.public_compressed()?)?;
    assert!(alice.receive(&bob.public_compressed()?)?.is_empty());
    assert!(matches!(alice.key(), Err(Error::State)));

    let s2 = alice.confirm(&s1)?;
    let alice_key = alice.key()?;
    assert!(matches!(bob.key(), Err(Error::State)));
    assert!(bob.confirm(&s2)?.is_empty());
    assert!(bob.key()? == alice_key);
    Ok(())
}

#[test]
fn ibe_binds_the_recipient_and_honors_the_receivers_encoding_policy() -> Result<()> {
    let authority = EncMaster::generate()?;
    let bob = authority.extract(BOB)?;
    let public = EncMaster::from_public_pem(&authority.to_public_pem()?)?;
    let send = EncryptOptions {
        compressed: true,
        ..Default::default()
    };
    let ciphertext = public.encrypt(BOB, b"payload", send)?;
    let receive = DecryptOptions::default();
    assert_eq!(bob.decrypt(BOB, &ciphertext, receive)?, b"payload");
    let uncompressed_only = DecryptOptions {
        compressed: false,
        ..receive
    };
    for (id, options) in [(ALICE, receive), (BOB, uncompressed_only)] {
        assert!(matches!(
            bob.decrypt(id, &ciphertext, options),
            Err(Error::Authentication)
        ));
    }
    Ok(())
}
