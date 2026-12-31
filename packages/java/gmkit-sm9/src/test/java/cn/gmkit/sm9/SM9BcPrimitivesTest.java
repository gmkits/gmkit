package cn.gmkit.sm9;

import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static cn.gmkit.sm9.SM9PurePrimitives.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * 固定输入与输出由 OpenSSL 3.5.10 的 dgst、kdf 和 enc 独立核对。
 * 仅保存公开测试向量，执行时无需外部进程。
 */
class SM9BcPrimitivesTest {
    private static final String KEY = "0123456789abcdeffedcba9876543210";

    @Test
    void sm3AcceptsEmptyAndFragmentedMessages() {
        assertArrayEquals(Hex.decode("1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"), sm3());
        assertArrayEquals(Hex.decode("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
                sm3(ascii("a"), new byte[0], ascii("bc")));
        // GB/T 32905 的 64 字节示例，分块跨过末尾的填充边界。
        byte[] block = ascii("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd");
        assertArrayEquals(Hex.decode("debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"),
                sm3(Arrays.copyOf(block, 55), Arrays.copyOfRange(block, 55, 64)));
    }

    @Test
    void sm3KdfUsesBigEndianCountersAndTruncatesTheLastBlock() {
        // SM3("abc" || 00000001) || SM3("abc" || 00000002) || SM3("abc" || 00000003)
        byte[] expected = Hex.decode("fe1ea80dac6f100c33537bd24619ec7c72a1e8b1ffeaefb1eb52a37791fdaf61"
                + "9db16c0ac7bebb47238c6cc925ff66af7936e278e12d2664502bb38b03fd41cb"
                + "2975a660d33ecc32fe62f27c738964e266ec71694f39a68810af5a05d3b45d67");
        byte[] a = ascii("a");
        byte[] b = ascii("b");
        byte[] c = ascii("c");
        for (int length : new int[]{0, 1, 31, 32, 33, 63, 64, 65}) {
            byte[] truncated = Arrays.copyOf(expected, length);
            assertArrayEquals(truncated, sm3Kdf(a, b, c, length));
            assertArrayEquals(truncated, sm3Kdf(length, a, new byte[0], b, c));
        }
        assertArrayEquals(ascii("a"), a);
        assertArrayEquals(ascii("b"), b);
        assertArrayEquals(ascii("c"), c);
    }

    @Test
    void kdfRestoresMultiBlockPrefixAndCarriesTheCounter() {
        // SM3(00..46 || ct)，依次核对 ct = 256 与 ct = 257（仅取前 3 字节）。
        byte[] out = sm3Kdf(256 * 32 + 3, sequence(71));
        assertArrayEquals(Hex.decode("67773e0ff0fd37b7d0bda30899b93ca572379e24d25d01973c48e33fab1af8592c0276"),
                Arrays.copyOfRange(out, 255 * 32, out.length));
    }

    @ParameterizedTest
    @CsvSource({
        "64, 14ccadbee92a9be279c849b7359fafac65a9f04b156fa8723a72700e506927d5",
        "65, d8e0da366fe29229d40388a3c8632b6e01c2aaa6695d3f8983dad620ac27624d"
    })
    void hmacUsesOnlyTheRequestedSlices(int keyLength, String mac) {
        byte[] key = new byte[keyLength + 2];
        Arrays.fill(key, (byte) 0xa5);
        System.arraycopy(sequence(keyLength), 0, key, 1, keyLength);
        byte[] original = key.clone();
        byte[] message = ascii("--abc-");
        assertArrayEquals(Hex.decode(mac), hmacSm3(key, 1, keyLength, message, 2, 3));
        assertArrayEquals(original, key);
        assertArrayEquals(ascii("--abc-"), message);
    }

    @Test
    void pbkdf2UsesExactPasswordBytesAndIterationCount() {
        assertArrayEquals(Hex.decode("4612f922a1fdcefaf4312fc6f8f3322b"),
                pbkdf2HmacSm3(ascii("password"), ascii("salt"), 1, 16));
        assertArrayEquals(Hex.decode("2a641790403e6d1f5888212c3a62bdbd"),
                pbkdf2HmacSm3(ascii("password"), sequence(16), 65536, 16));
        // 超过一个 HMAC 密钥块，口令与盐均含零字节，派生输出跨越两个 SM3 块。
        byte[] password = sequence(65);
        byte[] salt = new byte[]{0, 's', 'a', 'l', 't', 0};
        assertArrayEquals(Hex.decode("8150060fe1a9146a6727c77e81360d6d65eb2ed7141d14bec11100f6722e8336"
                        + "b020dd7715e80a94c71b0ca277af20a675"),
                pbkdf2HmacSm3(password, salt, 2, 49));
        assertArrayEquals(sequence(65), password);
        assertArrayEquals(new byte[]{0, 's', 'a', 'l', 't', 0}, salt);
    }

    @Test
    void pbkdf2UsesUtf8BytesAndChecksIterationBounds() {
        byte[] pass = "口令A".getBytes(StandardCharsets.UTF_8);
        byte[] salt = sequence(16);
        assertArrayEquals(Hex.decode("cea908f4b4c65ae12ab434ffe8c5735b"), pbkdf2HmacSm3(pass, salt, 2048, 16));
        assertThrows(IllegalArgumentException.class, () -> pbkdf2HmacSm3(pass, salt, 0, 16));
        assertThrows(IllegalArgumentException.class, () -> pbkdf2HmacSm3(pass, salt, 1_000_001, 16));
    }

    @Test
    void ecbAddsAnEntirePaddingBlockForAlignedPlaintext() {
        // 首块取自 GB/T 32907 的 SM4 单块示例，次块是 16 个 0x10 的密文。
        byte[] key = Hex.decode(KEY);
        byte[] message = Hex.decode(KEY);
        byte[] expected = Hex.decode("681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2");
        assertArrayEquals(expected, sm4EncryptPkcs7(key, null, message, false));
        assertArrayEquals(message, sm4DecryptPkcs7(key, null, expected, 0));
        // IBE 传递 K1 || K2，SM4 只消费前 16 字节，保留后续认证所需的 K2。
        byte[] combined = sequence(48);
        System.arraycopy(key, 0, combined, 0, key.length);
        byte[] original = combined.clone();
        assertArrayEquals(expected, sm4EncryptPkcs7(combined, null, message, false));
        assertArrayEquals(message, sm4DecryptPkcs7(combined, null, expected, 0));
        assertArrayEquals(original, combined);
        assertArrayEquals(Hex.decode(KEY), key);
        assertArrayEquals(Hex.decode(KEY), message);
    }

    @ParameterizedTest
    @CsvSource({
        "0,  4b910651754b5553f10cfa0c8a09e9e5",
        "15, 4d950697534850c92dca2e02785d5ef4",
        "16, 2677f46b09c122cc975533105bd4a22a3b880e6867772522ae55d2f0ae7478ae",
        "17, 2677f46b09c122cc975533105bd4a22afa0d4b95a5e96da824f52031975c7efc"
    })
    void cbcPrefixDoesNotChangeTheEncryptedBody(int length, String ciphertext) {
        byte[] key = Hex.decode(KEY);
        byte[] iv = sequence(16);
        byte[] plain = sequence(length);
        byte[] body = Hex.decode(ciphertext);
        byte[] prefixed = Hex.decode("000102030405060708090a0b0c0d0e0f" + ciphertext);
        assertArrayEquals(body, sm4EncryptPkcs7(key, iv, plain, false));
        assertArrayEquals(prefixed, sm4EncryptPkcs7(key, iv, plain, true));
        byte[] original = prefixed.clone();
        assertArrayEquals(plain, sm4DecryptPkcs7(key, iv, body, 0));
        assertArrayEquals(plain, sm4DecryptPkcs7(key, iv, prefixed, 16));
        assertArrayEquals(original, prefixed);
        assertArrayEquals(Hex.decode(ciphertext), body);
        assertArrayEquals(Hex.decode(KEY), key);
        assertArrayEquals(sequence(16), iv);
        assertArrayEquals(sequence(length), plain);
    }

    @Test
    void invalidCiphertextReturnsNull() {
        byte[] key = Hex.decode(KEY);
        assertNull(sm4DecryptPkcs7(key, null, null, 0));
        assertNull(sm4DecryptPkcs7(key, null, new byte[16], -1));
        assertNull(sm4DecryptPkcs7(key, null, new byte[15], 0));
        assertNull(sm4DecryptPkcs7(key, sequence(16), new byte[16], 16));
        assertNull(sm4DecryptPkcs7(key, sequence(16), new byte[31], 16));
        // enc -sm4-ecb -nopad 的固定结果。解密后分别是全零块、尾字节 11、尾两字节 01 02。
        for (String invalid : new String[]{
                "2677f46b09c122cc975533105bd4a22a",
                "9b89c43821157e5fda5765858cc6942d",
                "ba75717218806b5339fe9fc0d0b2ef34"}) {
            byte[] block = Hex.decode(invalid);
            assertNull(sm4DecryptPkcs7(key, null, block, 0));
            assertArrayEquals(Hex.decode(invalid), block);
        }
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] sequence(int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) i;
        }
        return out;
    }
}
