package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * 通过公开 API 校验固定输入。可在 JDK 8 编译，main 运行时无需 JUnit 或测试专用后端。
 * 这里的 PEM 仅封装公开标准样本，不可用于业务。
 */
public final class SM9PublicVectorsTest {
    // GB/T 38635.2-2020 A.2，Ppub-s。
    private static final String SIGN_PUBLIC =
        "-----BEGIN SM9 SIGN MASTER PUBLIC KEY-----\n"
        + "MIGFA4GCAASfZAgLMIT3M+SK/0tBtWUBHOBxHF45LPsKsbZ5G5TECCnboRYVLR94\n"
        + "bOhD7SSjtXNBTSF3OGqS3Y8U1laW6l4yaYUJOKvqARK1cyn0R+Ogy60+L9sad/M1\n"
        + "6J4UCNDvHCVB4ApT3aUy2hp84Ce3pG90EAboX1zf8HMOdcBftOMhbQ==\n"
        + "-----END SM9 SIGN MASTER PUBLIC KEY-----\n";

    // A.4 的 deB 与 Ppub-e。使用 OpenSSL 将标准数据封装为 PBES2 加密的 PKCS#8。
    // PBKDF2-HMAC-SM3 65536 次，salt 为 00..0F，SM4-CBC 的 IV 为 10..1F。
    private static final String BOB_PRIVATE =
        "-----BEGIN ENCRYPTED SM9 ENC PRIVATE KEY-----\n"
        + "MIIBVjBhBgkqhkiG9w0BBQ0wVDA0BgkqhkiG9w0BBQwwJwQQAAECAwQFBgcICQoL\n"
        + "DA0ODwIDAQAAAgEQMAsGCSqBHM9VAYMRAjAcBggqgRzPVQFoAgQQEBESExQVFhcY\n"
        + "GRobHB0eHwSB8ItchyBlVZs2ORLadRX6FJReebnXXOsNuzEOWXCwhuj2rvx/Cv1M\n"
        + "su3oRUbB3Iv0XBrWP4O5vyEe2baVizygcHg8syGcfPNnJ+lT1nvY8v7c499mLObu\n"
        + "oUE3tW5o1Ma8uE0ukhP/ipg+2OTZMZSs9Ftk8JHcDq3c0HQYG7UXKPvjfaq+F/ki\n"
        + "JwDC2M2LWTogFn22WpsciPfL+Lc3rgr9VkEeJ0L2q8xpjrWyD8Dm7ThgSj/14qz5\n"
        + "hdSszN1Ow9sFoqQ6pLDXmpU+SEOr4jaa371Dskzc3528a7WwhKn8VRZdZ84cv1JZ\n"
        + "lg/hSTlvX6seSA==\n"
        + "-----END ENCRYPTED SM9 ENC PRIVATE KEY-----\n";

    private static final String C1 = "03420004"
        + "2445471164490618E1EE20528FF1D545B0F14C8BCAA44544F03DAB5DAC07D8FF"
        + "42FFCA97D57CDDC05EA405F2E586FEB3A6930715532B8000759F13059ED59AC0";
    private static final String CBC =
        "E05B6FAC6F11B965268C994F00DBA7A8132C95745B2CACB382FBFD906D9BA86A";
    private static final String PRINTED_C3 =
        "12AF121DE3795AA514D0C6E7949CE479807E8B03140DCA09D18DD075E47EB03C";

    @Test
    void publicVectors() throws Exception {
        main(new String[0]);
    }

    public static void main(String[] args) throws Exception {
        if (!SM9.isAvailable()) {
            throw new IllegalStateException(SM9.nativeLoadErrorMessage());
        }
        try (SM9SignMasterKey master = SM9SignMasterKey.fromPublicPem(ascii(SIGN_PUBLIC))) {
            verifyAlice(master);
        }
        try (SM9EncKey bob = SM9EncKey.fromEncryptedPem("interop-vectors", ascii(BOB_PRIVATE), "Bob")) {
            decapsulateBob(bob);
            decryptBob(bob);
        }
    }

    private static void verifyAlice(SM9SignMasterKey master) {
        byte[] message = ascii("Chinese IBS standard");
        String h = "0420823C4B21E4BD2DFE1ED92C606653E996668563152FC33F55D7BFBB9BD9705ADB";
        String x = "73BF96923CE58B6AD0E13E9643A406D8EB98417C50EF1B29CEF9ADB48B6D598C";
        String y = "856712F1C2E0968AB7769F42A99586AED139D5B8B3E15891827CC2ACED9BAA05";
        byte[] signature = hex("3066" + h + "03420004" + x + y);
        byte[] compressed = hex("3046" + h + "03220003" + x);
        if (!SM9.verify(master, "Alice", message, signature)
                || !SM9.verify(master, "Alice", message, compressed)
                || SM9.verify(master, "Bob", message, signature)) {
            throw new AssertionError("GB/T 38635.2 A.2 signature verification failed");
        }
    }

    private static void decapsulateBob(SM9EncKey bob) {
        String x = "1EDEE2C3F465914491DE44CEFB2CB434AB02C308D9DC5E2067B4FED5AAAC8A0F";
        String y = "1C9B4C435ECA35AB83BB734174C0F78FDE81A53374AFF3B3602BBC5E37BE9A4C";
        byte[] k = hex("4FF5CF86D2AD40C8F4BAC98D76ABDBDE0C0E2F0A829D3F911EF5B2BCE0695480");
        for (String raw : new String[]{"04" + x + y, "02" + x}) {
            if (!Arrays.equals(k, SM9.kemDecapsulate(bob, hex(raw), k.length))) {
                throw new AssertionError("GB/T 38635.2 A.4 KEM decapsulation failed");
            }
        }
    }

    private static void decryptBob(SM9EncKey bob) {
        // GB/T 38635.2-2020 A.5 流密码方案。
        verifyCipher(bob, Sm9CipherScheme.KDF_STREAM_XOR, "307F020100",
            "BA672387BCD6DE5016A158A52BB2E7FC429197BCAB70B25AFEE37A2B9DB9F367",
            "04141B5F5B0E951489682F3E64E1378CDD5DA9513B1C");

        // GM/T 0044.5-2016 D.2 历史 ECB 样本。
        verifyCipher(bob, Sm9CipherScheme.SM4_ECB_PKCS7, "30818B020101",
            "FD3C98DD92C44C68332675A370CCEEDE31E0C5CD209C257601149D12B394A2BE",
            "0420E05B6FAC6F11B965268C994F00DBA7A8BB00FD60583546CBDF4649250863F10A");

        // 项目回归。A.5 印刷页 36 的 C3 只匹配省略 IV 的 C2。
        verifyCipher(bob, Sm9CipherScheme.SM4_CBC_ZERO_IV, "30818B020102", PRINTED_C3, "0420" + CBC);
        String prefixed = "043000000000000000000000000000000000" + CBC;
        verifyCipher(bob, Sm9CipherScheme.SM4_CBC_PREFIXED_IV, "30819B020102",
            "97DBA4373F1BFD6849AA030868394FF0AF58AEDF8548FFC736C199376ABA9A34", prefixed);
        reject(bob, Sm9CipherScheme.SM4_CBC_PREFIXED_IV, hex("30819B020102" + C1 + "0420" + PRINTED_C3 + prefixed));
    }

    private static void verifyCipher(SM9EncKey bob, Sm9CipherScheme scheme, String header, String c3, String c2) {
        String prefix = header + C1 + "0420";
        byte[] encoded = hex(prefix + c3 + c2);
        byte[] plain = SM9.decrypt(bob, encoded, options(scheme));
        if (!Arrays.equals(ascii("Chinese IBE standard"), plain)) {
            throw new AssertionError(scheme + " plaintext mismatch");
        }
        encoded[prefix.length() / 2] ^= 1;
        reject(bob, scheme, encoded);
    }

    private static void reject(SM9EncKey bob, Sm9CipherScheme scheme, byte[] encoded) {
        SM9DecryptOptions options = options(scheme);
        try {
            SM9.decrypt(bob, encoded, options);
        } catch (SM9Exception expected) {
            return;
        }
        throw new AssertionError(scheme + " accepted a wrong C3");
    }

    private static SM9DecryptOptions options(Sm9CipherScheme scheme) {
        return new SM9DecryptOptions(scheme, Sm9DecryptMacPolicy.STRICT_STANDARD_SM3);
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] hex(String text) {
        if ((text.length() & 1) != 0) {
            throw new AssertionError("Odd length in SM9 fixture");
        }
        byte[] data = new byte[text.length() / 2];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
        }
        return data;
    }
}
