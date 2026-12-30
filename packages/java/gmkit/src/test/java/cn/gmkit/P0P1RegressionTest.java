package cn.gmkit;

import cn.gmkit.core.Base64Codec;
import cn.gmkit.core.BcProviders;
import cn.gmkit.core.ByteEncodings;
import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.core.SM2SignatureFormat;
import cn.gmkit.core.SM2SignatureInputFormat;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.core.Texts;
import cn.gmkit.integration.SM2Sm4Hybrid;
import cn.gmkit.integration.SM2Sm4HybridPayload;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2Ciphertext;
import cn.gmkit.sm2.SM2Ciphertexts;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm2.SM2Signatures;
import cn.gmkit.sm4.SM4Options;
import org.bouncycastle.crypto.signers.StandardDSAEncoding;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class P0P1RegressionTest {

    @Test
    void hybridRejectsUnauthenticatedModeDowngradeAndTruncatedGcmTags() {
        SM2 sm2 = new SM2();
        SM2KeyPair kp = sm2.generateKeyPair();
        SM2Sm4Hybrid hybrid = new SM2Sm4Hybrid();
        SM2Sm4HybridPayload valid = hybrid.encrypt(kp.publicKey(), "salary=100000");

        // 1. 攻击者尝试将 GCM 载荷降级为 CTR 并移除认证标签
        byte[] ctrIv = new byte[16];
        System.arraycopy(valid.iv(), 0, ctrIv, 0, 12);
        ctrIv[15] = 2;
        byte[] forgedCiphertext = valid.ciphertext();
        forgedCiphertext[forgedCiphertext.length - 1] ^= 0x01;
        SM2Sm4HybridPayload downgradedCtr = new SM2Sm4HybridPayload(
            valid.encryptedKey(),
            forgedCiphertext,
            ctrIv,
            null,
            null,
            SM4CipherMode.CTR,
            SM4Padding.NONE);
        assertThrows(GmkitException.class, () -> hybrid.decrypt(kp.privateKey(), downgradedCtr));

        // 2. 攻击者尝试将 16 字节 GCM 标签截断为 12 字节
        byte[] truncatedTag = Arrays.copyOf(valid.tag(), 12);
        SM2Sm4HybridPayload truncatedPayload = new SM2Sm4HybridPayload(
            valid.encryptedKey(),
            valid.ciphertext(),
            valid.iv(),
            valid.aad(),
            truncatedTag,
            SM4CipherMode.GCM,
            SM4Padding.NONE);
        assertThrows(GmkitException.class, () -> hybrid.decrypt(kp.privateKey(), truncatedPayload));

        // 3. 加密侧同样拒绝显式指定 CBC/CTR 等未认证模式
        SM4Options cbcOptions = SM4Options.builder().mode(SM4CipherMode.CBC).padding(SM4Padding.PKCS7).build();
        assertThrows(GmkitException.class, () -> hybrid.encrypt(kp.publicKey(), Texts.utf8("msg"), cbcOptions));
    }

    @Test
    void sm2DerEncodingAlwaysFollowsStandardHashThenCiphertextOrderAcrossModes() {
        SM2 sm2 = new SM2();
        SM2KeyPair kp = sm2.generateKeyPair();
        byte[] plain = Texts.utf8("gm-t-0009-der-order-check-payload-longer-than-32-bytes!!");

        byte[] rawC1C3C2 = sm2.encrypt(kp.publicKey(), plain, SM2CipherMode.C1C3C2);
        SM2Ciphertext parsed = SM2Ciphertexts.parse(rawC1C3C2, SM2CipherMode.C1C3C2);
        byte[] rawC1C2C3 = Bytes.concat(parsed.c1(), parsed.c2(), parsed.c3());

        byte[] derFromC1C3C2 = SM2Ciphertexts.encodeDer(rawC1C3C2, SM2CipherMode.C1C3C2);
        byte[] derFromC1C2C3 = SM2Ciphertexts.encodeDer(rawC1C2C3, SM2CipherMode.C1C2C3);

        // 无论输入原始拼接顺序是 C1C3C2 还是 C1C2C3，ASN.1 DER 序列均应一致：SEQUENCE { x, y, C3, C2 }
        assertArrayEquals(derFromC1C3C2, derFromC1C2C3);
        assertArrayEquals(rawC1C3C2, SM2Ciphertexts.decodeDer(derFromC1C2C3, SM2CipherMode.C1C3C2));
        assertArrayEquals(rawC1C2C3, SM2Ciphertexts.decodeDer(derFromC1C3C2, SM2CipherMode.C1C2C3));
        assertArrayEquals(plain, sm2.decrypt(kp.privateKey(), derFromC1C2C3, SM2CipherMode.C1C2C3));
    }

    @Test
    void byteEncodingsAutoDecodesBase64StartingWith0xPrefix() {
        byte[] sample = new byte[]{(byte) 0xd3, 0x14, 0x7b, 0x11, 0x22, 0x33};
        String base64 = Base64Codec.encode(sample);
        assertTrue(base64.startsWith("0x"));
        assertArrayEquals(sample, ByteEncodings.decodeAuto(base64, "signature"));
    }

    @Test
    void sm2SignaturesRejectZeroRawAndSupport64ByteCanonicalDerInAutoMode() throws Exception {
        assertThrows(GmkitException.class, () -> SM2Signatures.rawToDer(new byte[64]));
        assertThrows(GmkitException.class, () -> SM2Signatures.normalizeToDer(new byte[]{0x30, 0x01, 0x00}, SM2SignatureInputFormat.DER));
        assertThrows(GmkitException.class, () -> SM2Signatures.normalizeToRequested(new byte[]{0x30, 0x01, 0x00}, SM2SignatureFormat.DER));

        BigInteger n = new BigInteger("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123", 16);
        byte[] r29 = new byte[29];
        byte[] s29 = new byte[29];
        Arrays.fill(r29, (byte) 0x01);
        Arrays.fill(s29, (byte) 0x02);
        byte[] der64 = StandardDSAEncoding.INSTANCE.encode(n, new BigInteger(1, r29), new BigInteger(1, s29));
        assertEquals(64, der64.length);
        assertArrayEquals(der64, SM2Signatures.normalizeToDer(der64, SM2SignatureInputFormat.AUTO));

        // 8-byte minimal valid DER signature: SEQUENCE { INTEGER 1, INTEGER 1 }
        byte[] der8 = StandardDSAEncoding.INSTANCE.encode(n, BigInteger.ONE, BigInteger.ONE);
        assertEquals(8, der8.length);
        assertArrayEquals(der8, SM2Signatures.normalizeToDer(der8, SM2SignatureInputFormat.AUTO));
    }

    @Test
    void bcProvidersRejectsNullProviderWithGmkitException() {
        assertThrows(GmkitException.class, () -> BcProviders.registerIfNeeded(null));
    }
}
