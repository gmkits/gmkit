//! SM2 key exchange on sm2p256v1 (GB/T 32918.3).
//!
//! Each party creates a fresh [`Exchange`] and sends its ephemeral public key.
//! The responder sends S1, the initiator verifies S1 and sends S2, and only
//! then can the responder verify S2 and retrieve the shared key. The methods
//! consume their state even on failure. Authenticate the peer's static public
//! key independently and agree on the key length out of band.
//!
//! The order of identities and ephemeral coordinates matches BC's
//! [SM2KeyExchange](https://github.com/bcgit/bc-java/blob/r1rv87/core/src/main/java/org/bouncycastle/crypto/agreement/SM2KeyExchange.java).
//! The public point combination follows [GmSSL](https://github.com/guanzhi/GmSSL/blob/master/src/sm2_exch.c).
//!
//! ```
//! use gmkit::sm2::{PrivateKey, exchange::Exchange};
//!
//! # fn main() -> gmkit::Result<()> {
//! let alice = PrivateKey::generate()?;
//! let bob = PrivateKey::generate()?;
//! let a = Exchange::new(&alice, b"Alice", &bob.public_key(), b"Bob", 16)?;
//! let b = Exchange::new(&bob, b"Bob", &alice.public_key(), b"Alice", 16)?;
//! let rb = b.ephemeral_public_key();
//! let pending = b.respond(&a.ephemeral_public_key())?;
//! let confirmed = a.initiate(&rb, &pending.s1())?;
//! let bob_key = pending.confirm(&confirmed.s2)?;
//! assert_eq!(bob_key.as_bytes(), confirmed.key.as_bytes());
//! # Ok(())
//! # }
//! ```

use super::{PrivateKey, PublicKey};
use crate::{Error, Result, sm3};
use ::sm2::{
    Scalar,
    elliptic_curve::{Group, point::AffineCoordinates},
};
use ::sm3::{Digest, Sm3};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Participant order for [`Exchange::derive_unconfirmed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// A, the initiator.
    Initiator,
    /// B, the responder.
    Responder,
}

/// Derived bytes. The backing allocation is wiped on drop.
pub struct SharedKey(Zeroizing<Vec<u8>>);

impl SharedKey {
    /// Borrow the agreed key. The caller is responsible for any copies.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// An initiator that has verified the responder's S1.
pub struct ConfirmedInitiator {
    /// Locally derived key.
    pub key: SharedKey,
    /// Send this confirmation tag to the responder.
    pub s2: [u8; 32],
}

/// A responder waiting for the peer's confirmation. No key accessor is exposed.
#[must_use]
pub struct PendingResponder {
    material: KeyMaterial,
    s1: [u8; 32],
    expected_s2: Zeroizing<[u8; 32]>,
}

impl PendingResponder {
    /// Send this confirmation tag to the initiator.
    pub fn s1(&self) -> [u8; 32] {
        self.s1
    }

    /// Verify S2 and release the key. A failed confirmation consumes this session.
    pub fn confirm(self, s2: &[u8]) -> Result<SharedKey> {
        verify_tag(&self.expected_s2, s2)?;
        self.material.derive()
    }
}

/// One exchange, bound to both static public keys and identities.
#[must_use]
pub struct Exchange<'a> {
    local: &'a PrivateKey,
    peer: PublicKey,
    local_z: [u8; 32],
    peer_z: [u8; 32],
    ephemeral: PrivateKey,
    public: PublicKey,
    key_length_bytes: usize,
}

impl<'a> Exchange<'a> {
    /// Generate a fresh ephemeral key. Lengths are in bytes, in the range
    /// 1 through 16 MiB. For Java's default 128-bit key pass 16. An empty
    /// identity selects the same default identity as the Java API.
    pub fn new(
        local: &'a PrivateKey,
        local_id: &[u8],
        peer: &PublicKey,
        peer_id: &[u8],
        key_length_bytes: usize,
    ) -> Result<Self> {
        Self::start(
            local,
            local_id,
            peer,
            peer_id,
            key_length_bytes,
            None,
            false,
        )
    }

    /// Generate a fresh ephemeral key using the exact supplied user IDs,
    /// preserving a zero-length ID (`ENTL = 0`) instead of substituting [`super::DEFAULT_USER_ID`].
    pub fn new_exact(
        local: &'a PrivateKey,
        local_id: &[u8],
        peer: &PublicKey,
        peer_id: &[u8],
        key_length_bytes: usize,
    ) -> Result<Self> {
        Self::start(local, local_id, peer, peer_id, key_length_bytes, None, true)
    }

    /// Use an externally generated, single-use ephemeral private key.
    /// Prefer [`Self::new`] unless the caller already manages fresh ephemeral keys.
    /// Lengths and IDs follow the same rules as [`Self::new`].
    pub fn with_ephemeral(
        local: &'a PrivateKey,
        local_id: &[u8],
        peer: &PublicKey,
        peer_id: &[u8],
        key_length_bytes: usize,
        ephemeral: PrivateKey,
    ) -> Result<Self> {
        Self::start(
            local,
            local_id,
            peer,
            peer_id,
            key_length_bytes,
            Some(ephemeral),
            false,
        )
    }

    /// Use an externally generated, single-use ephemeral private key with exact user IDs
    /// (preserving a zero-length ID instead of substituting [`super::DEFAULT_USER_ID`]).
    pub fn with_ephemeral_exact(
        local: &'a PrivateKey,
        local_id: &[u8],
        peer: &PublicKey,
        peer_id: &[u8],
        key_length_bytes: usize,
        ephemeral: PrivateKey,
    ) -> Result<Self> {
        Self::start(
            local,
            local_id,
            peer,
            peer_id,
            key_length_bytes,
            Some(ephemeral),
            true,
        )
    }

    fn start(
        local: &'a PrivateKey,
        local_id: &[u8],
        peer: &PublicKey,
        peer_id: &[u8],
        key_length_bytes: usize,
        ephemeral: Option<PrivateKey>,
        exact_ids: bool,
    ) -> Result<Self> {
        if !(1..=sm3::MAX_KDF_BYTES).contains(&key_length_bytes) {
            return Err(Error::InvalidLength);
        }
        let local_z = if exact_ids {
            local.public_key().compute_z_exact(local_id)?
        } else {
            local.public_key().compute_z(local_id)?
        };
        let peer_z = if exact_ids {
            peer.compute_z_exact(peer_id)?
        } else {
            peer.compute_z(peer_id)?
        };
        let ephemeral = match ephemeral {
            Some(key) => key,
            None => PrivateKey::generate()?,
        };
        Ok(Self {
            local,
            peer: *peer,
            local_z,
            peer_z,
            public: ephemeral.public_key(),
            ephemeral,
            key_length_bytes,
        })
    }

    /// The public ephemeral point to send to the other party.
    pub fn ephemeral_public_key(&self) -> PublicKey {
        self.public
    }

    /// B computes S1 from A's ephemeral public key and waits for S2.
    pub fn respond(self, peer_ephemeral: &PublicKey) -> Result<PendingResponder> {
        let material = self.material(Role::Responder, peer_ephemeral)?;
        let inner = material.inner_hash(peer_ephemeral, &self.public);
        Ok(PendingResponder {
            s1: material.tag(0x02, &inner),
            expected_s2: Zeroizing::new(material.tag(0x03, &inner)),
            material,
        })
    }

    /// A verifies B's S1 before deriving the key and returning S2.
    pub fn initiate(self, peer_ephemeral: &PublicKey, s1: &[u8]) -> Result<ConfirmedInitiator> {
        if s1.len() != 32 {
            return Err(Error::AuthenticationFailed);
        }
        let material = self.material(Role::Initiator, peer_ephemeral)?;
        let inner = material.inner_hash(&self.public, peer_ephemeral);
        let expected_s1 = Zeroizing::new(material.tag(0x02, &inner));
        verify_tag(&expected_s1, s1)?;
        Ok(ConfirmedInitiator {
            s2: material.tag(0x03, &inner),
            key: material.derive()?,
        })
    }

    /// For protocols that explicitly omit confirmation, equivalent to Java's
    /// `SM2.keyExchange`. This does not check that the peer derived the same key.
    pub fn derive_unconfirmed(self, role: Role, peer_ephemeral: &PublicKey) -> Result<SharedKey> {
        self.material(role, peer_ephemeral)?.derive()
    }

    fn material(&self, role: Role, peer_ephemeral: &PublicKey) -> Result<KeyMaterial> {
        // sm2p256v1 has cofactor 1. Both peer inputs are validated public keys.
        let combined =
            self.peer.0.to_projective() + peer_ephemeral.0.to_projective() * x_bar(peer_ephemeral);
        if bool::from(combined.is_identity()) {
            return Err(Error::InvalidPoint);
        }
        let d = Zeroizing::new(self.local.0.to_nonzero_scalar());
        let r = Zeroizing::new(self.ephemeral.0.to_nonzero_scalar());
        let t = Zeroizing::new(**d + x_bar(&self.public) * **r);
        let shared = Zeroizing::new(combined.mul(&t));
        if bool::from(shared.is_identity()) {
            return Err(Error::InvalidPoint);
        }
        let affine = Zeroizing::new(shared.to_affine());
        let (za, zb) = match role {
            Role::Initiator => (self.local_z, self.peer_z),
            Role::Responder => (self.peer_z, self.local_z),
        };
        Ok(KeyMaterial {
            x: Zeroizing::new(affine.x().into()),
            y: Zeroizing::new(affine.y().into()),
            za,
            zb,
            key_length_bytes: self.key_length_bytes,
        })
    }
}

// On the 256-bit SM2 curve w = 127. Keep the low 127 bits and set bit 127.
fn x_bar(key: &PublicKey) -> Scalar {
    let x = key.0.as_affine().x();
    let mut low = [0u8; 16];
    low.copy_from_slice(&x[16..]);
    low[0] |= 0x80;
    Scalar::from(u128::from_be_bytes(low))
}

fn verify_tag(expected: &[u8; 32], received: &[u8]) -> Result<()> {
    if bool::from(expected.as_slice().ct_eq(received)) {
        Ok(())
    } else {
        Err(Error::AuthenticationFailed)
    }
}

struct KeyMaterial {
    x: Zeroizing<[u8; 32]>,
    y: Zeroizing<[u8; 32]>,
    za: [u8; 32],
    zb: [u8; 32],
    key_length_bytes: usize,
}

impl KeyMaterial {
    fn derive(self) -> Result<SharedKey> {
        sm3::kdf(
            &[self.x.as_slice(), self.y.as_slice(), &self.za, &self.zb],
            self.key_length_bytes,
        )
        .map(SharedKey)
    }

    fn inner_hash(&self, ra: &PublicKey, rb: &PublicKey) -> Zeroizing<[u8; 32]> {
        let mut hash = Sm3::new();
        hash.update(self.x.as_slice());
        hash.update(self.za);
        hash.update(self.zb);
        for r in [ra, rb] {
            hash.update(r.0.as_affine().x());
            hash.update(r.0.as_affine().y());
        }
        Zeroizing::new(hash.finalize().into())
    }

    fn tag(&self, prefix: u8, inner: &[u8; 32]) -> [u8; 32] {
        Sm3::new()
            .chain_update([prefix])
            .chain_update(self.y.as_slice())
            .chain_update(inner)
            .finalize()
            .into()
    }
}
