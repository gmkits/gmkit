//! Complete DER OID TLVs. Values follow GB/T 33560-2026 A.1 and the two content type tables.

/// 1.2.156.10197.6.1.4.2.1
pub const SM2_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x01";
/// 1.2.156.10197.6.1.4.2.2
pub const SM2_SIGNED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x02";
/// 1.2.156.10197.6.1.4.2.3
pub const SM2_ENVELOPED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x03";
/// 1.2.156.10197.6.1.4.2.4
pub const SM2_SIGNED_AND_ENVELOPED_DATA: &[u8] =
    b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x04";
/// 1.2.156.10197.6.1.4.2.5
pub const SM2_ENCRYPTED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x05";
/// 1.2.156.10197.6.1.4.2.6
pub const SM2_KEY_AGREEMENT_INFO: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x06";
/// 1.2.156.10197.6.1.4.2.10
pub const SM2_DIGESTED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x0a";
/// 1.2.156.10197.6.1.4.2.11
pub const SM2_AUTH_ENVELOPED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x02\x0b";
/// 1.2.156.10197.6.1.4.4.1
pub const SM9_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x01";
/// 1.2.156.10197.6.1.4.4.2
pub const SM9_SIGNED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x02";
/// 1.2.156.10197.6.1.4.4.3
pub const SM9_ENVELOPED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x03";
/// 1.2.156.10197.6.1.4.4.4
pub const SM9_SIGNED_AND_ENVELOPED_DATA: &[u8] =
    b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x04";
/// 1.2.156.10197.6.1.4.4.5
pub const SM9_ENCRYPTED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x05";
/// 1.2.156.10197.6.1.4.4.6
pub const SM9_KEY_AGREEMENT_INFO: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x06";
/// 1.2.156.10197.6.1.4.4.7
pub const SM9_DIGESTED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x07";
/// 1.2.156.10197.6.1.4.4.8
pub const SM9_AUTH_ENVELOPED_DATA: &[u8] = b"\x06\x0a\x2a\x81\x1c\xcf\x55\x06\x01\x04\x04\x08";
/// 1.2.156.10197.1.104.1
pub const SM4_ECB: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x01";
/// 1.2.156.10197.1.104.2
pub const SM4_CBC: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x02";
/// 1.2.156.10197.1.104.3
pub const SM4_CFB: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x03";
/// 1.2.156.10197.1.104.4
pub const SM4_OFB: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x04";
/// 1.2.156.10197.1.104.5
pub const SM4_MAC: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x05";
/// 1.2.156.10197.1.104.6
pub const SM4_CTR: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x06";
/// 1.2.156.10197.1.104.7
pub const SM4_BC: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x07";
/// 1.2.156.10197.1.104.8
pub const SM4_OFBNLF: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x08";
/// 1.2.156.10197.1.104.9
pub const SM4_XTS: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x09";
/// 1.2.156.10197.1.104.10
pub const SM4_GCM: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x0a";
/// 1.2.156.10197.1.104.11
pub const SM4_CCM: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x0b";
/// 1.2.156.10197.1.104.12
pub const SM4_EAX: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x68\x0c";
/// 1.2.156.10197.1.301
pub const SM2: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x82\x2d";
/// 1.2.156.10197.1.301.1
pub const SM2_SIGNATURE: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2d\x01";
/// 1.2.156.10197.1.301.2
pub const SM2_EXCHANGE: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2d\x02";
/// 1.2.156.10197.1.301.3
pub const SM2_ENCRYPTION: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2d\x03";
/// 1.2.156.10197.1.302
pub const SM9: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x82\x2e";
/// 1.2.156.10197.1.302.1
pub const SM9_SIGNATURE: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2e\x01";
/// 1.2.156.10197.1.302.2
pub const SM9_EXCHANGE: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2e\x02";
/// 1.2.156.10197.1.302.3
pub const SM9_ENCRYPTION: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2e\x03";
/// 1.2.156.10197.1.302.4
pub const SM9_KEM: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x82\x2e\x04";
/// 1.2.156.10197.1.401
pub const SM3: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x83\x11";
/// 1.2.156.10197.1.401.1
pub const SM3_256: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x11\x01";
/// 1.2.156.10197.1.401.2
pub const HMAC_SM3: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x11\x02";
/// 1.2.156.10197.1.501
pub const SM2_WITH_SM3: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x83\x75";
/// 1.2.156.10197.1.502
pub const SM9_WITH_SM3: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x83\x76";
/// 1.2.156.10197.1.503
pub const SM9_COMBINED_ENCRYPTION: &[u8] = b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x83\x77";
/// 1.2.156.10197.1.503.0
pub const SM9_XOR: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x77\x00";
/// 1.2.156.10197.1.503.1
pub const SM9_SM4_ECB: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x77\x01";
/// 1.2.156.10197.1.503.2
pub const SM9_SM4_CBC: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x77\x02";
/// 1.2.156.10197.1.503.3
pub const SM9_SM4_CFB: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x77\x03";
/// 1.2.156.10197.1.503.4
pub const SM9_SM4_OFB: &[u8] = b"\x06\x09\x2a\x81\x1c\xcf\x55\x01\x83\x77\x04";
/// Table order matches the project’s cross-language OID vectors.
pub const REGISTRY: [&[u8]; 48] = [
    SM2_DATA,
    SM2_SIGNED_DATA,
    SM2_ENVELOPED_DATA,
    SM2_SIGNED_AND_ENVELOPED_DATA,
    SM2_ENCRYPTED_DATA,
    SM2_KEY_AGREEMENT_INFO,
    SM2_DIGESTED_DATA,
    SM2_AUTH_ENVELOPED_DATA,
    SM9_DATA,
    SM9_SIGNED_DATA,
    SM9_ENVELOPED_DATA,
    SM9_SIGNED_AND_ENVELOPED_DATA,
    SM9_ENCRYPTED_DATA,
    SM9_KEY_AGREEMENT_INFO,
    SM9_DIGESTED_DATA,
    SM9_AUTH_ENVELOPED_DATA,
    SM4_ECB,
    SM4_CBC,
    SM4_CFB,
    SM4_OFB,
    SM4_MAC,
    SM4_CTR,
    SM4_BC,
    SM4_OFBNLF,
    SM4_XTS,
    SM4_GCM,
    SM4_CCM,
    SM4_EAX,
    SM2,
    SM2_SIGNATURE,
    SM2_EXCHANGE,
    SM2_ENCRYPTION,
    SM9,
    SM9_SIGNATURE,
    SM9_EXCHANGE,
    SM9_ENCRYPTION,
    SM9_KEM,
    SM3,
    SM3_256,
    HMAC_SM3,
    SM2_WITH_SM3,
    SM9_WITH_SM3,
    SM9_COMBINED_ENCRYPTION,
    SM9_XOR,
    SM9_SM4_ECB,
    SM9_SM4_CBC,
    SM9_SM4_CFB,
    SM9_SM4_OFB,
];
