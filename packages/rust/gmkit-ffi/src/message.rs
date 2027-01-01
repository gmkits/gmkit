//! GB/T 35275-2026 and GB/T 47471-2026 byte adapters. Message validation,
//! DER, and cryptographic policy live in gmkit-message.
use super::{
    Bytes, Error, PrivateKey, PublicKey, enc_user, invoke, sign_user, sm9, sm9_error, verified,
};
use gmkit_message::{
    self as message, Family, Kind,
    agreement::AgreementInfo,
    envelope::{self, Receiver, Recipient},
    identity,
    signed::{self, Signer, Verifier},
};
use zeroize::Zeroizing;

fn status(error: message::Error) -> Error {
    match error {
        message::Error::Random => Error::RandomUnavailable,
        message::Error::Authentication => Error::AuthenticationFailed,
        _ => Error::InvalidInput,
    }
}

fn encoded(result: message::Result<Vec<u8>>) -> gmkit::Result<Bytes> {
    result.map(Zeroizing::new).map_err(status)
}

fn family(value: u32) -> gmkit::Result<Family> {
    match value {
        2 => Ok(Family::Sm2),
        9 => Ok(Family::Sm9),
        _ => Err(Error::InvalidInput),
    }
}

fn flag(value: u32) -> gmkit::Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidInput),
    }
}

// An explicitly detached empty message is distinct from no external content.
fn external(detached: u32, bytes: &[u8]) -> gmkit::Result<Option<&[u8]>> {
    match detached {
        0 if bytes.is_empty() => Ok(None),
        1 => Ok(Some(bytes)),
        _ => Err(Error::InvalidInput),
    }
}

fn checked(check: message::Result<()>) -> gmkit::Result<Bytes> {
    check.map_err(status)?;
    verified(true)
}

fn copy_content(content: message::Result<&[u8]>) -> gmkit::Result<Bytes> {
    Ok(Zeroizing::new(content.map_err(status)?.to_vec()))
}

export!(gmkit_v1_message_info() [der:n] {
    let (family, kind, version) = message::inspect(der).map_err(status)?;
    let code = match family {
        Family::Sm2 => 2,
        Family::Sm9 => 9,
    };
    // These are ABI kind codes, never the last arc of a content type OID.
    Ok(Zeroizing::new(vec![code, kind as u8, version.unwrap_or(0)]))
});

export!(gmkit_v1_message_data(profile) [data:n] {
    encoded(message::data(family(profile)?, data))
});
export!(gmkit_v1_message_read_data(profile) [der:n] {
    let (actual, data) = message::read_data(der).map_err(status)?;
    if actual != family(profile)? {
        return Err(Error::InvalidInput);
    }
    Ok(Zeroizing::new(data.to_vec()))
});

export!(gmkit_v1_message_digest(profile,detached) [data:n] {
    encoded(message::digest(family(profile)?, data, flag(detached)?))
});

export!(gmkit_v1_message_digest_verify(profile,detached) [der:n,data:d] {
    checked(message::verified_digest(family(profile)?, der, external(detached, data)?).map(|_| ()))
});
export!(gmkit_v1_message_read_digest(profile) [der:n] {
    copy_content(message::verified_digest(family(profile)?, der, None))
});

export!(gmkit_v1_message_sm2_identifier() [issuer:i,serial:s] {
    encoded(identity::sm2_bytes(issuer, serial))
});
export!(gmkit_v1_message_sm2_cert_identifier() [certificate:c] {
    encoded(identity::issuer_and_serial(certificate))
});
export!(gmkit_v1_message_sm9_identifier() [id:i,valid_start:s] {
    let time = std::str::from_utf8(valid_start).map_err(|_| Error::InvalidInput)?;
    encoded(identity::sm9(id, time))
});

export!(gmkit_v1_message_sm2_agreement() [point:p,certificate:c,user_id:i] {
    encoded(AgreementInfo::Sm2 { point, certificate, user_id }.encode())
});
export!(gmkit_v1_message_sm9_agreement(hid) [point:p,initiator:a,responder:b] {
    let hid = hid.try_into().map_err(|_| Error::InvalidInput)?;
    encoded(AgreementInfo::Sm9 { point, initiator, responder, hid }.encode())
});
export!(gmkit_v1_message_agreement_field(profile,field) [der:n] {
    let info = AgreementInfo::parse(der).map_err(status)?;
    let bytes = match (family(profile)?, info) {
        (Family::Sm2, AgreementInfo::Sm2 { point, certificate, user_id }) => match field {
            1 => point,
            2 => certificate,
            3 => user_id,
            _ => return Err(Error::InvalidInput),
        },
        (Family::Sm9, AgreementInfo::Sm9 { point, initiator, responder, hid }) => match field {
            1 => point,
            4 => initiator,
            5 => responder,
            6 => return Ok(Zeroizing::new(vec![hid])),
            _ => return Err(Error::InvalidInput),
        },
        _ => return Err(Error::InvalidInput),
    };
    Ok(Zeroizing::new(bytes.to_vec()))
});

export!(gmkit_v1_message_sm2_sign(detached,attrs) [sk:k,id:i,identifier:j,data:n] {
    let key = PrivateKey::from_bytes(sk)?;
    encoded(signed::sign_sm2(&key, id, identifier, data, flag(detached)?, flag(attrs)?))
});
export!(gmkit_v1_message_sm2_verify(detached) [pk:k,id:i,identifier:j,der:n,data:d] {
    let key = PublicKey::from_sec1(pk)?;
    checked(signed::verify_sm2(&key, id, identifier, der, external(detached, data)?))
});
export!(gmkit_v1_message_sm2_read_signed() [pk:k,id:i,identifier:j,der:n] {
    let key = PublicKey::from_sec1(pk)?;
    let verifier = Verifier::Sm2 { key: &key, id, identifier };
    copy_content(signed::verify(&[verifier], der, None))
});

export!(gmkit_v1_message_sm9_sign(detached,attrs) [pem:p,password:w,identifier:j,data:n] {
    let detached = flag(detached)?;
    let attrs = flag(attrs)?;
    let key = sign_user(pem, password)?;
    encoded(signed::sign_sm9(&key, identifier, data, detached, attrs))
});
export!(gmkit_v1_message_sm9_verify(detached) [pem:p,identifier:j,der:n,data:d] {
    let master = sm9::SignMaster::from_public_pem(pem).map_err(sm9_error)?;
    checked(signed::verify_sm9(&master, identifier, der, external(detached, data)?))
});
export!(gmkit_v1_message_sm9_read_signed() [pem:p,identifier:j,der:n] {
    let master = sm9::SignMaster::from_public_pem(pem).map_err(sm9_error)?;
    let verifier = Verifier::Sm9 { key: &master, identifier };
    copy_content(signed::verify(&[verifier], der, None))
});

export!(gmkit_v1_message_encrypt_cbc(profile) [key:k,data:n] {
    encoded(envelope::encrypt(family(profile)?, key, data))
});
export!(gmkit_v1_message_decrypt_cbc(profile) [key:k,der:n] {
    let expected = family(profile)?;
    if message::ContentInfo::parse(der).map_err(status)?.family != expected {
        return Err(Error::InvalidInput);
    }
    envelope::decrypt(der, key).map_err(status)
});
export!(gmkit_v1_message_sm9_encrypt() [pem:p,identifier:j,data:n] {
    let master = sm9::EncMaster::from_public_pem(pem).map_err(sm9_error)?;
    encoded(envelope::encrypt_sm9(&master, identifier, data))
});
export!(gmkit_v1_message_sm9_decrypt() [pem:p,password:w,identifier:j,der:n] {
    let user = enc_user(pem, password)?;
    envelope::decrypt_sm9(&user, identifier, der).map_err(status)
});

const AUTH_ENVELOPED: u32 = Kind::AuthEnvelopedData as u32;
const ENVELOPED: u32 = Kind::EnvelopedData as u32;

fn seal(kind: u32, f: Family, recipient: Recipient<'_>, data: &[u8]) -> gmkit::Result<Bytes> {
    encoded(match kind {
        AUTH_ENVELOPED => envelope::seal_auth(f, &[recipient], data),
        ENVELOPED => envelope::seal(f, &[recipient], data),
        _ => return Err(Error::InvalidInput),
    })
}

// Require the exact profile selected by the caller. Never retry unauthenticated
// decryption after a failed MAC or dispatch based on an untrusted wire OID.
fn open(kind: u32, receiver: Receiver<'_>, der: &[u8]) -> gmkit::Result<Bytes> {
    match kind {
        AUTH_ENVELOPED => envelope::open_auth(der, receiver),
        ENVELOPED => envelope::open(der, receiver),
        _ => return Err(Error::InvalidInput),
    }
    .map_err(status)
}

export!(gmkit_v1_message_sm2_seal(kind) [pk:k,identifier:j,data:n] {
    let public = PublicKey::from_sec1(pk)?;
    let recipient = Recipient::Sm2 { identifier, public: &public };
    seal(kind, Family::Sm2, recipient, data)
});
export!(gmkit_v1_message_sm2_open(kind) [sk:k,identifier:j,der:n] {
    let private = PrivateKey::from_bytes(sk)?;
    open(kind, Receiver::Sm2 { identifier, private: &private }, der)
});
export!(gmkit_v1_message_sm9_seal(kind) [pem:p,identifier:j,data:n] {
    let master = sm9::EncMaster::from_public_pem(pem).map_err(sm9_error)?;
    let recipient = Recipient::Sm9Kem { identifier, master: &master };
    seal(kind, Family::Sm9, recipient, data)
});
export!(gmkit_v1_message_sm9_open(kind) [pem:p,password:w,identifier:j,der:n] {
    let user = enc_user(pem, password)?;
    open(kind, Receiver::Sm9 { identifier, user: &user }, der)
});

fn sm9_version(version: u32) -> gmkit::Result<u8> {
    match version {
        1 | 2 => Ok(version as u8),
        _ => Err(Error::InvalidInput),
    }
}

export!(gmkit_v1_message_sm2_sign_and_seal(attrs)
    [sk:k,id:i,signer:s,pk:p,recipient:r,data:n] {
    let key = PrivateKey::from_bytes(sk)?;
    let public = PublicKey::from_sec1(pk)?;
    let signer = Signer::Sm2 { key: &key, id, identifier: signer };
    let recipient = Recipient::Sm2 { identifier: recipient, public: &public };
    encoded(signed::sign_and_seal(&[signer], &[recipient], 1, data, flag(attrs)?))
});
export!(gmkit_v1_message_sm2_open_signed()
    [pk:p,id:i,signer:s,sk:k,recipient:r,der:n] {
    let key = PublicKey::from_sec1(pk)?;
    let private = PrivateKey::from_bytes(sk)?;
    let verifier = Verifier::Sm2 { key: &key, id, identifier: signer };
    let receiver = Receiver::Sm2 { identifier: recipient, private: &private };
    signed::open_signed(&[verifier], receiver, 1, der).map_err(status)
});
export!(gmkit_v1_message_sm9_sign_and_seal(version,attrs)
    [user_pem:u,password:w,signer:s,master_pem:m,recipient:r,data:n] {
    let version = sm9_version(version)?;
    let attrs = flag(attrs)?;
    let master = sm9::EncMaster::from_public_pem(master_pem).map_err(sm9_error)?;
    let key = sign_user(user_pem, password)?;
    let signer = Signer::Sm9 { key: &key, identifier: signer };
    let recipient = Recipient::Sm9Kem { identifier: recipient, master: &master };
    encoded(signed::sign_and_seal(&[signer], &[recipient], version, data, attrs))
});
export!(gmkit_v1_message_sm9_open_signed(version)
    [master_pem:m,signer:s,user_pem:u,password:w,recipient:r,der:n] {
    let version = sm9_version(version)?;
    let key = sm9::SignMaster::from_public_pem(master_pem).map_err(sm9_error)?;
    let user = enc_user(user_pem, password)?;
    let verifier = Verifier::Sm9 { key: &key, identifier: signer };
    let receiver = Receiver::Sm9 { identifier: recipient, user: &user };
    signed::open_signed(&[verifier], receiver, version, der).map_err(status)
});
