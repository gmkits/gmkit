//! Run after compiling the three Java modules. Exchange length-prefixed binary
//! fields over a pipe so the disposable test keys never need files or argv.
use gmkit::{
    sm2::PrivateKey,
    sm9::{EncMaster, KexSession, SignMaster},
};
use gmkit_message::{agreement::AgreementInfo, envelope::*, signed::*, *};
use std::{
    env,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

// Synthetic opaque sequences exercise transport, not a certificate chain.
const CREDENTIALS: &[u8] = b"\xa0\x05\x30\x03\x02\x01\x01";
const REVOCATIONS: &[u8] = b"\xa1\x05\x30\x03\x02\x01\x02";
const MESSAGE: &[u8] = b"Rust/Java\0\xff";
const TIME: &str = "20260101000000Z";
const KEY: &[u8] = b"test-only-sm4key";
const AAD: &[u8] = b"\x31\x0c\x30\x0a\x06\x02\x2a\x03\x31\x04\x04\x02hi";

#[derive(Default)]
struct Pipe {
    request: Zeroizing<Vec<u8>>,
    response: Vec<u8>,
}
impl Pipe {
    fn push(&mut self, bytes: &[u8]) {
        self.request
            .extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.request.extend_from_slice(bytes);
    }
    fn java(&mut self) {
        let classes = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../java");
        let bc = env::var_os("BCPROV_JAR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env::var_os("HOME").unwrap()).join(
                    ".m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar",
                )
            });
        let cp = env::join_paths(
            ["gmkit", "gmkit-sm9", "gmkit-message"]
                .map(|m| classes.join(m).join("target/classes"))
                .into_iter()
                .chain([bc]),
        )
        .unwrap();
        let mut child = Command::new("java")
            .arg("-cp")
            .arg(cp)
            .arg("tests/MessagePeer.java")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // A dedicated writer also works on platforms with small pipe buffers.
        let mut stdin = child.stdin.take().unwrap();
        let output = std::thread::scope(|s| {
            let data = &self.request;
            let writer = s.spawn(move || stdin.write_all(data));
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            writer.join().unwrap().unwrap();
            output
        });
        self.response = output.stdout;
    }
    fn send(
        &mut self,
        f: Family,
        s: Signer<'_>,
        r: Recipient<'_>,
        agreement: &AgreementInfo<'_>,
    ) -> Result<()> {
        self.push(MESSAGE);
        self.push(KEY);
        self.push(AAD);
        self.push(&data(f, MESSAGE)?);
        for detached in [false, true] {
            self.push(&digest(f, MESSAGE, detached)?);
            for attrs in [false, true] {
                self.push(&sign(&[s], MESSAGE, detached, attrs)?);
            }
        }
        let signed = sign(&[s], MESSAGE, false, true)?;
        self.push(&with_materials(
            &signed,
            Some(CREDENTIALS),
            Some(REVOCATIONS),
        )?);
        self.push(&encrypt(f, KEY, MESSAGE)?);
        self.push(&seal(f, &[r], MESSAGE)?);
        for opts in [AuthOptions::default(), ccm()] {
            self.push(&seal_auth_with(f, &[r], MESSAGE, opts)?);
        }
        for version in 1..=if f == Family::Sm2 { 1 } else { 2 } {
            let envelope = sign_and_seal(&[s], &[r], version, MESSAGE, true)?;
            self.push(&envelope);
            self.push(&with_materials(
                &envelope,
                Some(CREDENTIALS),
                Some(REVOCATIONS),
            )?);
        }
        self.push(&agreement.encode()?);
        Ok(())
    }
}
fn ccm() -> AuthOptions<'static> {
    AuthOptions {
        mode: AuthMode::Ccm,
        tag_len: 16,
        auth_attrs: Some(AAD),
    }
}
fn field<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let mut header = [0; 4];
    bytes.read_exact(&mut header).unwrap();
    let (head, tail) = bytes.split_at(u32::from_be_bytes(header) as usize);
    *bytes = tail;
    head
}
fn receive(
    input: &mut &[u8],
    f: Family,
    v: Verifier<'_>,
    r: Receiver<'_>,
    agreement: &AgreementInfo<'_>,
) -> Result<()> {
    assert_eq!(read_data(field(input))?, (f, MESSAGE));
    for detached in [false, true] {
        let external = detached.then_some(MESSAGE);
        assert_eq!(verified_digest(f, field(input), external)?, MESSAGE);
        for _ in [false, true] {
            assert_eq!(verify(&[v], field(input), external)?, MESSAGE);
        }
    }
    let decision = verify_with_policy(&[v], field(input), None, |signed| {
        assert_eq!(signed.credentials, Some(CREDENTIALS));
        assert_eq!(signed.revocations, Some(REVOCATIONS));
        assert_eq!(signed.content, Some(MESSAGE));
        false
    })?;
    assert_eq!(decision, VerificationResult::Untrusted);
    assert_eq!(decrypt(field(input), KEY)?.as_slice(), MESSAGE);
    assert_eq!(open(field(input), r)?.as_slice(), MESSAGE);
    for opts in [AuthOptions::default(), ccm()] {
        assert_eq!(open_auth_with(field(input), r, opts)?.as_slice(), MESSAGE);
    }
    for version in 1..=if f == Family::Sm2 { 1 } else { 2 } {
        let original = field(input);
        let augmented = field(input);
        let envelope = SignedEnvelopeInfo::parse(augmented)?;
        assert_eq!(envelope.credentials, Some(CREDENTIALS));
        assert_eq!(envelope.revocations, Some(REVOCATIONS));
        assert_eq!(with_materials(augmented, None, None)?, original);
        for wire in [original, augmented] {
            assert_eq!(open_signed(&[v], r, version, wire)?.as_slice(), MESSAGE);
        }
    }
    assert_eq!(AgreementInfo::parse(field(input))?, *agreement);
    Ok(())
}

#[test]
#[ignore = "requires JDK 17+ and compiled Java modules"]
fn all_message_types_both_directions() -> Result<()> {
    let mut pipe = Pipe::default();
    let sk = PrivateKey::generate()?;
    let ek = PrivateKey::generate()?;
    let pk = sk.public_key();
    let ep = ek.public_key();
    let alice = identity::sm2(b"\x30\x00", 1)?;
    let bob = identity::sm2(b"\x30\x00", 128)?;
    let point = PrivateKey::generate()?.public_key().to_sec1(false);
    let cert = include_bytes!("../../../../vectors/messages/sm2-cert.der");
    pipe.push(sk.to_bytes().as_slice());
    pipe.push(&pk.to_sec1(false));
    pipe.push(ek.to_bytes().as_slice());
    pipe.push(&ep.to_sec1(false));
    pipe.push(&point);
    pipe.push(cert);
    let ag2 = AgreementInfo::Sm2 {
        point: &point,
        certificate: cert,
        user_id: &[1, 2],
    };
    pipe.send(
        Family::Sm2,
        Signer::Sm2 {
            key: &sk,
            id: b"user",
            identifier: &alice,
        },
        Recipient::Sm2 {
            identifier: &bob,
            public: &ep,
        },
        &ag2,
    )?;
    for id in [&b""[..], &[0, 128, 255]] {
        pipe.push(MESSAGE);
        pipe.push(&sign(
            &[Signer::Sm2Exact {
                key: &sk,
                identifier: &alice,
                id,
            }],
            MESSAGE,
            false,
            true,
        )?);
    }
    let a = identity::sm9(b"A\0\xff", TIME)?;
    let b = identity::sm9(b"B\0\x80", TIME)?;
    let sign = SignMaster::generate()?;
    let enc = EncMaster::generate()?;
    let user = sign.extract(identity::sm9_id(&a)?)?;
    let dec = enc.extract(identity::sm9_id(&b)?)?;
    let temp = KexSession::new(
        &dec,
        identity::sm9_id(&b)?,
        identity::sm9_id(&a)?,
        false,
        16,
        true,
    )?
    .public()?;
    let ag9 = AgreementInfo::Sm9 {
        point: &temp,
        initiator: &a,
        responder: &b,
        hid: 3,
    };
    pipe.push(&sign.to_pem(b"test-only")?);
    pipe.push(&enc.to_pem(b"test-only")?);
    pipe.push(&temp);
    pipe.send(
        Family::Sm9,
        Signer::Sm9 {
            key: &user,
            identifier: &a,
        },
        Recipient::Sm9Ibe {
            identifier: &b,
            master: &enc,
        },
        &ag9,
    )?;
    pipe.push(MESSAGE);
    pipe.push(&seal_auth(
        Family::Sm9,
        &[Recipient::Sm9Kem {
            identifier: &b,
            master: &enc,
        }],
        MESSAGE,
    )?);
    pipe.push(&encrypt_sm9(&enc, &b, MESSAGE)?);
    pipe.java();
    let input = &mut pipe.response.as_slice();
    receive(
        input,
        Family::Sm2,
        Verifier::Sm2 {
            key: &pk,
            id: b"user",
            identifier: &alice,
        },
        Receiver::Sm2 {
            identifier: &bob,
            private: &ek,
        },
        &ag2,
    )?;
    for id in [&b""[..], &[0, 128, 255]] {
        assert_eq!(
            verify(
                &[Verifier::Sm2Exact {
                    key: &pk,
                    identifier: &alice,
                    id
                }],
                field(input),
                None
            )?,
            MESSAGE
        );
    }
    let receiver = Receiver::Sm9 {
        identifier: &b,
        user: &dec,
    };
    receive(
        input,
        Family::Sm9,
        Verifier::Sm9 {
            key: &sign,
            identifier: &a,
        },
        receiver,
        &ag9,
    )?;
    assert_eq!(open_auth(field(input), receiver)?.as_slice(), MESSAGE);
    assert_eq!(decrypt_sm9(&dec, &b, field(input))?.as_slice(), MESSAGE);
    assert!(input.is_empty());
    Ok(())
}
