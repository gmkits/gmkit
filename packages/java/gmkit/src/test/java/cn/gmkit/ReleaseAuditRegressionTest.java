package cn.gmkit;

import cn.gmkit.core.GmkitException;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2KeyExchangeOptions;
import cn.gmkit.sm2.SM2KeyExchangeResult;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm4.SM4;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm4.SM4Options;
import cn.gmkit.sm4.SM4Util;
import cn.gmkit.zuc.ZUC;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ReleaseAuditRegressionTest {

    private static final String KEY_HEX = "0123456789abcdeffedcba9876543210";
    private static final String IV_16_HEX = "fedcba98765432100123456789abcdef";

    @Test
    void zucAndSm4EmptyCiphertextStringsRoundTripWhileBlankAndNullStillFail() {
        String zucHex = ZUC.encryptHex(KEY_HEX, IV_16_HEX, "");
        assertEquals("", zucHex);
        assertEquals("", ZUC.decryptHexToUtf8(KEY_HEX, IV_16_HEX, zucHex));

        String zucB64 = ZUC.encryptBase64(KEY_HEX, IV_16_HEX, "");
        assertEquals("", zucB64);
        assertEquals("", ZUC.decryptBase64ToUtf8(KEY_HEX, IV_16_HEX, zucB64));

        assertThrows(GmkitException.class, () -> ZUC.decryptHexToUtf8(KEY_HEX, IV_16_HEX, null));
        assertThrows(GmkitException.class, () -> ZUC.decryptHexToUtf8(KEY_HEX, IV_16_HEX, "   "));
        assertThrows(GmkitException.class, () -> ZUC.decryptBase64ToUtf8(KEY_HEX, IV_16_HEX, null));
        assertThrows(GmkitException.class, () -> ZUC.decryptBase64ToUtf8(KEY_HEX, IV_16_HEX, "   "));

        SM4 sm4 = new SM4();
        byte[] iv16 = new byte[16];
        SM4Options ctr = SM4Options.builder().mode(SM4CipherMode.CTR).padding(SM4Padding.NONE).iv(iv16).build();
        SM4CipherResult ctrEmpty = sm4.encryptHex(KEY_HEX, "", ctr);
        assertEquals("", ctrEmpty.ciphertextHex());
        assertEquals(0, sm4.decryptHex(KEY_HEX, ctrEmpty.ciphertextHex(), ctr).length);
        assertEquals(0, SM4Util.decryptHex(KEY_HEX, ctrEmpty.ciphertextHex(), ctr).length);

        byte[] iv12 = new byte[12];
        SM4Options gcmEnc = SM4Options.builder().mode(SM4CipherMode.GCM).padding(SM4Padding.NONE).iv(iv12).build();
        SM4CipherResult gcmEmpty = sm4.encryptHex(KEY_HEX, "", gcmEnc);
        SM4Options gcmDec = SM4Options.builder()
            .mode(SM4CipherMode.GCM)
            .padding(SM4Padding.NONE)
            .iv(iv12)
            .tag(gcmEmpty.tag())
            .build();
        assertEquals(0, sm4.decryptHex(KEY_HEX, gcmEmpty.ciphertextHex(), gcmDec).length);

        SM4Options cbc = SM4Options.builder().mode(SM4CipherMode.CBC).padding(SM4Padding.PKCS7).iv(iv16).build();
        assertThrows(GmkitException.class, () -> sm4.decryptHex(KEY_HEX, "", cbc));
        assertThrows(GmkitException.class, () -> sm4.decryptHex(KEY_HEX, null, ctr));
        assertThrows(GmkitException.class, () -> sm4.decryptHex(KEY_HEX, "  ", ctr));
    }

    @Test
    void sm4CcmEnforcesRfc3610PayloadLimitAndWrapsWithGmkitException() {
        SM4 sm4 = new SM4();
        byte[] key = new byte[16];
        byte[] nonce13 = new byte[13]; // q = 15 - 13 = 2 -> max 65535 bytes
        SM4Options encOpts = SM4Options.builder()
            .mode(SM4CipherMode.CCM)
            .padding(SM4Padding.NONE)
            .iv(nonce13)
            .tagLength(16)
            .build();

        byte[] maxOk = new byte[65_535];
        SM4CipherResult okRes = sm4.encrypt(key, maxOk, encOpts);
        assertArrayEquals(maxOk, sm4.decrypt(key, okRes, encOpts));

        byte[] tooLarge = new byte[65_536];
        assertThrows(GmkitException.class, () -> sm4.encrypt(key, tooLarge, encOpts));

        SM4Options decOpts = SM4Options.builder()
            .mode(SM4CipherMode.CCM)
            .padding(SM4Padding.NONE)
            .iv(nonce13)
            .tag(new byte[16])
            .tagLength(16)
            .build();
        assertThrows(GmkitException.class, () -> sm4.decrypt(key, tooLarge, decOpts));
    }

    @Test
    void sm2KeyExchangeSupportsExplicitEmptyAndBinaryUserIdsWhilePreservingStringFallback() {
        SM2 sm2 = new SM2();
        SM2KeyPair aliceStatic = sm2.generateKeyPair();
        SM2KeyPair aliceEph = sm2.generateKeyPair();
        SM2KeyPair bobStatic = sm2.generateKeyPair();
        SM2KeyPair bobEph = sm2.generateKeyPair();

        byte[] emptyId = new byte[0];
        byte[] binaryId = new byte[]{(byte) 0x80, (byte) 0xff, 0x00, 0x7f};

        SM2KeyExchangeOptions bobOpts = SM2KeyExchangeOptions.builder()
            .initiator(false)
            .keyBits(128)
            .selfIdBytes(binaryId)
            .peerIdBytes(emptyId)
            .build();
        SM2KeyExchangeResult bobRes = sm2.keyExchangeWithConfirmation(
            bobStatic.privateKey(),
            bobEph.privateKey(),
            aliceStatic.publicKey(),
            aliceEph.publicKey(),
            bobOpts);

        SM2KeyExchangeOptions aliceOpts = SM2KeyExchangeOptions.builder()
            .initiator(true)
            .keyBits(128)
            .selfIdBytes(emptyId)
            .peerIdBytes(binaryId)
            .confirmationTag(bobRes.s1())
            .build();
        SM2KeyExchangeResult aliceRes = sm2.keyExchangeWithConfirmation(
            aliceStatic.privateKey(),
            aliceEph.privateKey(),
            bobStatic.publicKey(),
            bobEph.publicKey(),
            aliceOpts);

        assertArrayEquals(bobRes.key(), aliceRes.key());
        assertArrayEquals(bobRes.s2(), aliceRes.s2());
        assertEquals(0, aliceOpts.selfIdBytes().length);
        assertArrayEquals(binaryId, aliceOpts.peerIdBytes());
        assertNull(aliceOpts.selfId());
        assertNull(aliceOpts.peerId());
        assertNull(bobOpts.selfId());
        assertNull(bobOpts.peerId());

        assertEquals(8191, SM2KeyExchangeOptions.builder().selfIdBytes(new byte[8191]).build().selfIdBytes().length);
        assertThrows(GmkitException.class, () -> SM2KeyExchangeOptions.builder().selfIdBytes(new byte[8192]));
        assertThrows(GmkitException.class, () -> SM2KeyExchangeOptions.builder().peerIdBytes(new byte[8192]));
        assertThrows(GmkitException.class, () -> SM2KeyExchangeOptions.builder().selfIdBytes(null));

        SM2KeyExchangeOptions legacyFallback = SM2KeyExchangeOptions.builder().selfId("").peerId(null).build();
        assertEquals(SM2.DEFAULT_USER_ID, legacyFallback.selfId());
        assertEquals(SM2.DEFAULT_USER_ID, legacyFallback.peerId());
    }
}
