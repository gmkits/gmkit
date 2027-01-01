#![cfg(feature = "sm2")]

use gmkit::sm2::{DEFAULT_USER_ID, PrivateKey, PublicKey, exchange::Exchange};
use gmkit::{Error, Result};

fn private(n: u8) -> PrivateKey {
    let mut bytes = [0; 32];
    bytes[31] = n;
    PrivateKey::from_bytes(&bytes).unwrap()
}

#[test]
fn fresh_ephemerals_default_id_and_multiple_kdf_blocks() -> Result<()> {
    let alice = PrivateKey::generate()?;
    let bob = PrivateKey::generate()?;
    let pa = alice.public_key();
    let pb = bob.public_key();
    for len in [1, 16, 32, 33, 65] {
        let a = Exchange::new(&alice, b"", &pb, b"Bob", len)?;
        let b = Exchange::new(&bob, b"Bob", &pa, DEFAULT_USER_ID, len)?;
        let ra = PublicKey::from_sec1(&a.ephemeral_public_key().to_sec1(true))?;
        let rb = PublicKey::from_sec1(&b.ephemeral_public_key().to_sec1(false))?;
        let pending = b.respond(&ra)?;
        let confirmed = a.initiate(&rb, &pending.s1())?;
        let key = pending.confirm(&confirmed.s2)?;
        assert_eq!(key.as_bytes().len(), len);
        assert_eq!(key.as_bytes(), confirmed.key.as_bytes());
    }
    Ok(())
}

#[test]
fn confirmation_rejects_changed_peer_and_truncated_or_wrong_tags() -> Result<()> {
    let alice = private(1);
    let bob = private(3);
    let pa = alice.public_key();
    let pb = bob.public_key();
    let start_a =
        |peer_id: &[u8]| Exchange::with_ephemeral(&alice, b"A", &pb, peer_id, 16, private(2));
    let start_b = || Exchange::with_ephemeral(&bob, b"B", &pa, b"A", 16, private(4));
    let ra = start_a(b"B")?.ephemeral_public_key();
    let rb = start_b()?.ephemeral_public_key();
    let pending = start_b()?.respond(&ra)?;
    let s1 = pending.s1();
    let s2 = start_a(b"B")?.initiate(&rb, &s1)?.s2;
    assert!(matches!(
        start_a(b"C")?.initiate(&rb, &s1),
        Err(Error::AuthenticationFailed)
    ));
    assert!(matches!(
        start_a(b"B")?.initiate(&private(5).public_key(), &s1),
        Err(Error::AuthenticationFailed)
    ));
    assert!(matches!(
        pending.confirm(&s1),
        Err(Error::AuthenticationFailed)
    ));
    for bad in [&s1[..0], &s1[..31], &s2[..], &[0u8; 33][..]] {
        assert!(matches!(
            start_a(b"B")?.initiate(&rb, bad),
            Err(Error::AuthenticationFailed)
        ));
    }
    for bad in [&s2[..0], &s2[..31], &[0u8; 32][..], &[0u8; 33][..]] {
        assert!(matches!(
            start_b()?.respond(&ra)?.confirm(bad),
            Err(Error::AuthenticationFailed)
        ));
    }
    Ok(())
}

#[test]
fn reject_unbounded_output_and_identity_lengths() {
    let alice = private(1);
    let bob = private(3).public_key();
    for bad in [0, 16 * 1024 * 1024 + 1, usize::MAX] {
        assert!(matches!(
            Exchange::new(&alice, b"A", &bob, b"B", bad),
            Err(Error::InvalidLength)
        ));
    }
    let invalid = [b'a'; 8192];
    assert!(Exchange::new(&alice, &invalid, &bob, b"B", 16).is_err());
    assert!(Exchange::new(&alice, b"A", &bob, &invalid, 16).is_err());
}

#[test]
fn bc_187_binary_ids_and_520_bit_key() -> Result<()> {
    // Independent fixture from BC 1.87 SM2KeyExchange.calculateKeyWithConfirmation
    // on sm2p256v1, kLen = 520 bits. Non-UTF-8 IDs, including embedded NULs.
    use hex_literal::hex;
    let alice = private(17);
    let bob = private(51);
    let alice_id = &hex!("ff0041");
    let bob_id = &hex!("800042");
    let a = Exchange::with_ephemeral(&alice, alice_id, &bob.public_key(), bob_id, 65, private(34))?;
    let b = Exchange::with_ephemeral(&bob, bob_id, &alice.public_key(), alice_id, 65, private(68))?;
    let rb = b.ephemeral_public_key();
    let pending = b.respond(&a.ephemeral_public_key())?;
    assert_eq!(
        pending.s1(),
        hex!("2dba20c363b3ca97104c10dec8eebb4dc50cc251ee282f5418fed5239f8132d1")
    );
    let confirmed = a.initiate(&rb, &pending.s1())?;
    assert_eq!(
        confirmed.s2,
        hex!("b5bef7be647d76291b201cce95a7b8ed5a442e4f0cc10cbdb6bf07db095db702")
    );
    let expected = hex!(
        "bad90eb48ba257252f1396015b44864a340bd7961c72712b5171eab29042a386"
        "1da764aeaa6384791a9500ab69b1d6e41d185476e2f53e07e021ced5fd594fd528"
    );
    assert_eq!(confirmed.key.as_bytes(), expected);
    assert_eq!(pending.confirm(&confirmed.s2)?.as_bytes(), expected);
    Ok(())
}
