package cn.gmkit.kdf;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * RFC 8018 PBKDF2 口令密钥派生工具类（直接基于原始字节运算，保证任意二进制或 UTF-8 口令跨语言字节一致）。
 */
public final class Pbkdf2 {

    /** 最小允许盐字节数。 */
    public static final int MIN_SALT_LENGTH = 8;

    /** 最小允许迭代次数。 */
    public static final int MIN_ITERATIONS = 1000;

    private Pbkdf2() {
    }

    /**
     * 执行 PBKDF2 密钥派生。
     *
     * @param hash       底层哈希算法（支持 {@link HkdfHash#SM3}、SHA-2 与 SHA3-256）
     * @param password   口令原始字节（非空）
     * @param salt       盐值字节（长度不少于 8 字节，推荐 16 字节随机盐）
     * @param iterations 迭代次数（必须 {@code >= 1000}；新系统建议优先采用 {@link Argon2id}）
     * @param length     目标输出字节数（范围 {@code 1..1024}）
     * @return 派生出的 {@code length} 字节密钥
     * @throws GmkitException 盐长度不足、迭代次数过小或输出长度越界时抛出
     */
    public static byte[] derive(HkdfHash hash, byte[] password, byte[] salt, int iterations, int length) {
        Checks.requireNonNull(hash, "PBKDF2 hash");
        Bytes.requireNonNull(password, "PBKDF2 password");
        Bytes.requireNonNull(salt, "PBKDF2 salt");
        if (salt.length < MIN_SALT_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "PBKDF2 盐长度不能少于 8 字节，实际为 " + salt.length + " 字节",
                "Invalid PBKDF2 salt length: expected at least 8 bytes, got " + salt.length));
        }
        if (iterations < MIN_ITERATIONS || iterations > 100_000_000) {
            throw new GmkitException(Messages.bilingual(
                "PBKDF2 迭代次数必须在 1000..100000000 之间，实际为 " + iterations,
                "Invalid PBKDF2 iterations: expected 1000..100000000, got " + iterations));
        }
        if (length < 1 || length > 1024) {
            throw new GmkitException(Messages.bilingual(
                "PBKDF2 输出长度必须在 1..1024 字节之间，实际为 " + length,
                "Invalid PBKDF2 output length: expected 1..1024, got " + length));
        }

        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(hash.newDigest());
        generator.init(password, salt, iterations);
        KeyParameter param = (KeyParameter) generator.generateDerivedMacParameters(length * 8);
        return param.getKey();
    }
}
