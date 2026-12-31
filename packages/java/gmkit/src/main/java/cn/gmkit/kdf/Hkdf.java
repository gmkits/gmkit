package cn.gmkit.kdf;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * RFC 5869 HKDF（Extract-and-Expand）基于 HMAC 的密钥派生工具类，原生支持国密 {@link HkdfHash#SM3} 与 SHA-2 / SHA-3。
 * <p>
 * 通过 Multi-Release JAR 在 JDK 25+ 对 {@code SHA-256/384/512} 优先委托 JEP 510 原生 {@code javax.crypto.KDF}，
 * 对 {@link HkdfHash#SM3}、{@code SHA-3} 以及 JDK 8~24 环境自动使用 BouncyCastle 实现。
 */
public final class Hkdf {

    private static final byte[] EMPTY = new byte[0];

    private Hkdf() {
    }

    /**
     * 执行 RFC 5869 Extract 阶段，将高熵输入密钥材料（IKM）与可选盐值压缩为固定长度伪随机密钥（PRK）。
     *
     * @param hash 底层哈希算法（不可为 {@code null}）
     * @param ikm  输入密钥材料字节（不可为 {@code null}，不可直接传低熵明文口令）
     * @param salt 可选盐值字节；为 {@code null} 或空数组时按 RFC 5869 使用全零 {@code HashLen} 字节
     * @return 长度为 {@code hash.digestLength()} 的 PRK 字节数组
     * @throws GmkitException {@code hash} 或 {@code ikm} 为 {@code null} 时抛出
     */
    public static byte[] extract(HkdfHash hash, byte[] ikm, byte[] salt) {
        Checks.requireNonNull(hash, "HKDF hash");
        Bytes.requireNonNull(ikm, "HKDF ikm");
        byte[] effectiveSalt = Checks.hasBytes(salt) ? salt : new byte[hash.digestLength()];
        byte[] jcaPrk = HkdfJcaBridge.tryExtract(hash, ikm, effectiveSalt);
        if (jcaPrk != null) {
            return jcaPrk;
        }
        return hmac(hash, effectiveSalt, ikm);
    }

    /**
     * 执行 RFC 5869 Expand 阶段，从 PRK 与上下文绑定信息派生指定长度的子密钥材料（OKM）。
     *
     * @param hash   底层哈希算法（不可为 {@code null}）
     * @param prk    Extract 阶段产出的伪随机密钥（不可为 {@code null}，长度不少于 {@code hash.digestLength()}）
     * @param info   可选上下文与协议域分隔字节（可为 {@code null} 或空数组）
     * @param length 目标输出字节长度（范围 {@code 1 .. 255 * HashLen}）
     * @return 派生出的 {@code length} 字节密钥材料
     * @throws GmkitException {@code hash}/{@code prk} 为 {@code null}、{@code prk} 长度不足或 {@code length} 越界时抛出
     */
    public static byte[] expand(HkdfHash hash, byte[] prk, byte[] info, int length) {
        Checks.requireNonNull(hash, "HKDF hash");
        Bytes.requireNonNull(prk, "HKDF prk");
        int hashLen = hash.digestLength();
        if (prk.length < hashLen) {
            throw new GmkitException(Messages.bilingual(
                "HKDF PRK 长度至少为 " + hashLen + " 字节，实际为 " + prk.length + " 字节",
                "Invalid HKDF PRK length: expected at least " + hashLen + " bytes, got " + prk.length));
        }
        requireValidOutputLength(hashLen, length);

        byte[] safeInfo = info != null ? info : EMPTY;
        byte[] jcaOkm = HkdfJcaBridge.tryExpand(hash, prk, safeInfo, length);
        if (jcaOkm != null) {
            return jcaOkm;
        }
        return expandWithBc(hash, prk, safeInfo, length);
    }

    /**
     * 执行完整 RFC 5869 HKDF（Extract + Expand）密钥派生。
     *
     * @param hash   底层哈希算法（不可为 {@code null}）
     * @param ikm    输入密钥材料字节（不可为 {@code null}，允许为空数组）
     * @param salt   可选盐值字节（可为 {@code null} 或空数组）
     * @param info   可选上下文与用途绑定信息字节（可为 {@code null} 或空数组）
     * @param length 目标输出密钥字节长度（范围 {@code 1 .. 255 * HashLen}）
     * @return 派生出的 {@code length} 字节密钥材料
     * @throws GmkitException {@code hash} 或 {@code ikm} 为 {@code null}，或 {@code length} 越界时抛出
     */
    public static byte[] derive(HkdfHash hash, byte[] ikm, byte[] salt, byte[] info, int length) {
        Checks.requireNonNull(hash, "HKDF hash");
        Bytes.requireNonNull(ikm, "HKDF ikm");
        int hashLen = hash.digestLength();
        requireValidOutputLength(hashLen, length);

        byte[] effectiveSalt = Checks.hasBytes(salt) ? salt : new byte[hashLen];
        byte[] safeInfo = info != null ? info : EMPTY;
        byte[] jcaDerived = HkdfJcaBridge.tryDerive(hash, ikm, effectiveSalt, safeInfo, length);
        if (jcaDerived != null) {
            return jcaDerived;
        }
        byte[] prk = hmac(hash, effectiveSalt, ikm);
        try {
            return expandWithBc(hash, prk, safeInfo, length);
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    private static void requireValidOutputLength(int hashLen, int length) {
        int maxLen = 255 * hashLen;
        if (length < 1 || length > maxLen) {
            throw new GmkitException(Messages.bilingual(
                "HKDF 输出长度必须在 1.." + maxLen + " 字节之间，实际为 " + length,
                "Invalid HKDF length: expected 1.." + maxLen + ", got " + length));
        }
    }

    private static byte[] expandWithBc(HkdfHash hash, byte[] prk, byte[] safeInfo, int length) {
        int hashLen = hash.digestLength();
        int blocks = (length + hashLen - 1) / hashLen;
        byte[] okm = new byte[length];
        byte[] block = new byte[hashLen];
        HMac mac = new HMac(hash.newDigest());
        mac.init(new KeyParameter(prk));
        try {
            int offset = 0;
            for (int i = 1; i <= blocks; i++) {
                mac.reset();
                if (i > 1) {
                    mac.update(block, 0, hashLen);
                }
                if (safeInfo.length > 0) {
                    mac.update(safeInfo, 0, safeInfo.length);
                }
                mac.update((byte) i);
                mac.doFinal(block, 0);
                int copyLen = Math.min(hashLen, length - offset);
                System.arraycopy(block, 0, okm, offset, copyLen);
                offset += copyLen;
            }
            return okm;
        } finally {
            Arrays.fill(block, (byte) 0);
        }
    }

    private static byte[] hmac(HkdfHash hash, byte[] key, byte[] message) {
        HMac mac = new HMac(hash.newDigest());
        mac.init(new KeyParameter(key));
        mac.update(message, 0, message.length);
        byte[] out = new byte[mac.getMacSize()];
        mac.doFinal(out, 0);
        return out;
    }
}
