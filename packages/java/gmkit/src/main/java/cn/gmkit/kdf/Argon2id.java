package cn.gmkit.kdf;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * RFC 9106 Argon2id（v0x13）内存硬口令哈希与密钥派生工具类。
 */
public final class Argon2id {

    /** Argon2id 最小允许盐字节长度。 */
    public static final int MIN_SALT_LENGTH = 8;

    private Argon2id() {
    }

    /**
     * 使用默认参数（{@code t=3, m=65536 KiB, p=1, tagLength=32}）执行 Argon2id 口令派生。
     *
     * @param password 口令原始字节
     * @param salt     盐值字节（长度不少于 8 字节，推荐 16 字节随机盐）
     * @return 32 字节派生输出
     * @throws GmkitException 参数为空或盐过短时抛出
     */
    public static byte[] derive(byte[] password, byte[] salt) {
        return derive(password, salt, Argon2idOptions.defaults());
    }

    /**
     * 使用指定参数执行 RFC 9106 Argon2id（v0x13）口令派生。
     *
     * @param password 口令原始字节
     * @param salt     盐值字节（长度不少于 8 字节）
     * @param options  时间、内存、并行度与输出长度配置（传 {@code null} 时使用默认配置）
     * @return 长度为 {@code options.tagLength()} 的派生输出字节数组
     * @throws GmkitException 参数为空或盐过短时抛出
     */
    public static byte[] derive(byte[] password, byte[] salt, Argon2idOptions options) {
        Bytes.requireNonNull(password, "Argon2id password");
        Bytes.requireNonNull(salt, "Argon2id salt");
        if (salt.length < MIN_SALT_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "Argon2id 盐长度不能少于 8 字节，实际为 " + salt.length + " 字节",
                "Invalid Argon2id salt length: expected at least 8 bytes, got " + salt.length));
        }
        Argon2idOptions resolved = Checks.defaultIfNull(options, Argon2idOptions.defaults());
        Argon2Parameters.Builder builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(resolved.timeCost())
            .withMemoryAsKB(resolved.memoryCostKiB())
            .withParallelism(resolved.parallelism())
            .withSalt(salt);

        byte[] secret = resolved.secret();
        if (secret != null && secret.length > 0) {
            builder.withSecret(secret);
        }
        byte[] ad = resolved.associatedData();
        if (ad != null && ad.length > 0) {
            builder.withAdditional(ad);
        }

        Argon2Parameters params = builder.build();
        try {
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);
            byte[] out = new byte[resolved.tagLength()];
            generator.generateBytes(password, out, 0, out.length);
            return out;
        } finally {
            params.clear();
        }
    }
}
