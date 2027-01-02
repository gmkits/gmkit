use crate::keys::{HID_ENC, h1, random_scalar, scalar};
use crate::math::{Fr, G1, G2, Gt, pairing};
use crate::protocol::kem::{check_length, kdf};
use crate::secret::guard;
use crate::{EncUser, Error, Result, points};
use sm3::{Digest, Sm3};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

struct Pending {
    r: Zeroizing<[u8; 32]>,
    private: Zeroizing<G2>,
    base: Gt,
    own_id: Vec<u8>,
    peer_id: Vec<u8>,
    len: usize,
    confirm: bool,
}
enum State {
    Pending(Box<Pending>),
    Confirm {
        key: Zeroizing<Vec<u8>>,
        expected: Zeroizing<[u8; 32]>,
        response: Zeroizing<Vec<u8>>,
    },
    Ready(Zeroizing<Vec<u8>>),
    Failed,
}

/// Single exchange under the encryption master (hid = 0x03). With confirmation,
/// the candidate key is not released until the other party's tag is verified.
pub struct KexSession {
    initiator: bool,
    public: G1,
    state: State,
}

impl KexSession {
    /// Start a single-use SM9 key-exchange session for `own_id` and `peer_id`.
    pub fn new(
        user: &EncUser,
        own_id: &[u8],
        peer_id: &[u8],
        initiator: bool,
        length: usize,
        confirm: bool,
    ) -> Result<Self> {
        Self::start(
            user,
            own_id,
            peer_id,
            initiator,
            length,
            confirm,
            (HID_ENC, random_scalar()?),
        )
    }

    fn start(
        user: &EncUser,
        own_id: &[u8],
        peer_id: &[u8],
        initiator: bool,
        len: usize,
        confirm: bool,
        (hid, r): (u8, Fr),
    ) -> Result<Self> {
        let r = guard(r);
        check_length(len)?;
        if own_id.is_empty() {
            return Err(Error::InvalidInput);
        }
        let q = G1::generator_mul(h1(peer_id, hid)?) + user.public;
        if q.is_zero() {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            initiator,
            public: q * r.value,
            state: State::Pending(Box::new(Pending {
                r: Zeroizing::new(r.value.to_slice()),
                private: user.private.clone(),
                base: user.public_pairing(),
                own_id: own_id.to_vec(),
                peer_id: peer_id.to_vec(),
                len,
                confirm,
            })),
        })
    }

    /// Return the local ephemeral G1 point in 65-byte uncompressed form.
    pub fn public(&self) -> Result<Vec<u8>> {
        self.encode(false)
    }
    /// Return the local ephemeral G1 point in 33-byte compressed form.
    pub fn public_compressed(&self) -> Result<Vec<u8>> {
        self.encode(true)
    }
    fn encode(&self, compressed: bool) -> Result<Vec<u8>> {
        match self.state {
            State::Failed => Err(Error::State),
            _ => Ok(points::encode_g1(self.public, compressed)),
        }
    }

    /// The responder returns S1 when confirmation is enabled. The initiator
    /// must feed that tag to confirm() before it can obtain its key and S2.
    pub fn receive(&mut self, peer_public: &[u8]) -> Result<Vec<u8>> {
        // On any early return we drop the pending secrets and stay closed.
        let State::Pending(p) = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::State);
        };
        let peer = points::g1(peer_public)?;
        let r = guard(scalar(p.r.as_ref())?);
        let a = Zeroizing::new(guard(p.base.pow(r.value)).value.to_slice());
        let pair = guard(pairing(peer, *p.private));
        let b = Zeroizing::new(pair.value.to_slice());
        let g3 = Zeroizing::new(guard(pair.value.pow(r.value)).value.to_slice());
        let (ida, idb, ra, rb, g1, g2) = if self.initiator {
            (
                &p.own_id,
                &p.peer_id,
                self.public.to_slice(),
                peer.to_slice(),
                a,
                b,
            )
        } else {
            (
                &p.peer_id,
                &p.own_id,
                peer.to_slice(),
                self.public.to_slice(),
                b,
                a,
            )
        };
        let key = kdf(
            &[ida, idb, &ra, &rb, g1.as_ref(), g2.as_ref(), g3.as_ref()],
            p.len,
        )?;
        if !p.confirm {
            self.state = State::Ready(key);
            return Ok(Vec::new());
        }
        let inner = Zeroizing::new(<[u8; 32]>::from(
            Sm3::new()
                .chain_update(g2.as_slice())
                .chain_update(g3.as_slice())
                .chain_update(ida)
                .chain_update(idb)
                .chain_update(ra)
                .chain_update(rb)
                .finalize(),
        ));
        let tag = |prefix: u8| -> [u8; 32] {
            Sm3::new()
                .chain_update([prefix])
                .chain_update(g1.as_slice())
                .chain_update(inner.as_ref())
                .finalize()
                .into()
        };
        let s1 = Zeroizing::new(tag(0x82));
        let s2 = Zeroizing::new(tag(0x83));
        let (send, expected, response) = if self.initiator {
            (Vec::new(), s1, s2.to_vec())
        } else {
            (s1.to_vec(), s2, Vec::new())
        };
        self.state = State::Confirm {
            key,
            expected,
            response: Zeroizing::new(response),
        };
        Ok(send)
    }

    /// Verify the peer tag. Returns S2 for the initiator. Failure is terminal.
    pub fn confirm(&mut self, peer_tag: &[u8]) -> Result<Vec<u8>> {
        let State::Confirm {
            key,
            expected,
            response,
        } = std::mem::replace(&mut self.state, State::Failed)
        else {
            return Err(Error::State);
        };
        if !bool::from(expected.ct_eq(peer_tag)) {
            return Err(Error::Authentication);
        }
        self.state = State::Ready(key);
        Ok(response.to_vec())
    }

    /// Retrieve the agreed session key once exchange (and optional confirmation) has completed.
    pub fn key(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.state {
            State::Ready(k) => Ok(k.clone()),
            _ => Err(Error::State),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EncMaster;
    use hex_literal::hex;

    fn example(hid: u8, s1: &[u8], s2: &[u8], sk: &[u8]) -> Result<()> {
        let m = EncMaster::from_scalar(scalar(&hex!(
            "0002E65B0762D042F51F0D23542B13ED8CFA2E9A0E7206361E013A283905E31F"
        ))?);
        let ra = scalar(&hex!(
            "00005879DD1D51E175946F23B1B41E93BA31C584AE59A426EC1046A4D03B06C8"
        ))?;
        let rb = scalar(&hex!(
            "00018B98C44BEF9F8537FB7D071B2C928B3BC65BD3D69E1EEE213564905634FE"
        ))?;
        let mut a = KexSession::start(
            &m.extract_for(b"Alice", hid)?,
            b"Alice",
            b"Bob",
            true,
            16,
            true,
            (hid, ra),
        )?;
        let mut b = KexSession::start(
            &m.extract_for(b"Bob", hid)?,
            b"Bob",
            b"Alice",
            false,
            16,
            true,
            (hid, rb),
        )?;
        let first = b.receive(&a.public_compressed()?)?;
        assert!(a.receive(&b.public()?)?.is_empty());
        assert!(a.key().is_err() && b.key().is_err());
        let second = a.confirm(&first)?;
        assert!(b.confirm(&second)?.is_empty());
        assert_eq!(a.key()?.as_slice(), sk);
        assert_eq!(b.key()?.as_slice(), sk);
        assert_eq!(first, s1);
        assert_eq!(second, s2);
        let id = if hid == 3 {
            "fixed-exchange"
        } else {
            "fixed-historical-exchange"
        };
        crate::observed(id, "pass", &[&[hid], b"Alice", b"Bob", sk, s1, s2]);
        Ok(())
    }

    // GB/T 38635.2-2020 A.3 uses the encryption master (hid=03).
    #[test]
    fn confirmed_exchange() -> Result<()> {
        example(
            HID_ENC,
            &hex!("E122B3BFA8965562AA0A4A92B671A193352F28328A129BFF45C4DD262EBCB9EE"),
            &hex!("6CD5231217E73D80548A1A65DED178493F4282E6E471FE3EF62271EA758470E6"),
            &hex!("68B20D3077EA6E2B825315836FDBC633"),
        )
    }

    // GM/T 0044.5-2016 B.2, only for historical regression.
    #[test]
    fn historical_hid02() -> Result<()> {
        example(
            2,
            &hex!("3BB4BCEE8139C960B4D6566DB1E0D5F0B2767680E5E1BF934103E6C66E40FFEE"),
            &hex!("195D1B7256BA7E0E67C71202A25F8C94FF8241702C2F55D613AE1C6B98215172"),
            &hex!("C5C13A8F59A97CDEAE64F16A2272A9E7"),
        )
    }

    #[test]
    fn failed_confirmation_closes_session() -> Result<()> {
        let m = EncMaster::generate()?;
        let a = m.extract(b"Alice")?;
        let b = m.extract(b"Bob")?;
        for size in [0, 1025, usize::MAX] {
            assert!(KexSession::new(&a, b"Alice", b"Bob", true, size, true).is_err());
        }
        for size in [1, 32, 1024] {
            for confirm in [true, false] {
                let mut alice = KexSession::new(&a, b"Alice", b"Bob", true, size, confirm)?;
                let mut bob = KexSession::new(&b, b"Bob", b"Alice", false, size, confirm)?;
                let s1 = bob.receive(&alice.public()?)?;
                alice.receive(&bob.public_compressed()?)?;
                if confirm {
                    assert!(alice.confirm(&[0; 32]).is_err());
                    assert!(alice.confirm(&s1).is_err());
                    assert!(bob.confirm(&s1).is_err());
                    assert!(alice.key().is_err() && bob.key().is_err());
                } else {
                    assert_eq!(alice.key()?.len(), size);
                    assert_eq!(alice.key()?, bob.key()?);
                }
            }
        }
        Ok(())
    }
}
