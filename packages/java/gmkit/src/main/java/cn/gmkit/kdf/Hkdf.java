package cn.gmkit.kdf;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * RFC 5869 HKDF（Extract-and-Expand）基于 HMAC 的密钥派生工具类，原生支持国密 {@link HkdfHash#SM3} 与 SHA-2 / SHA-3。
 */
public final class Hkdf {

    private Hkdf() {
    }

    /**
     * 执行 RFC 5869 Extract 阶段，将高熵输入密钥材料（IKM）与可选盐值压缩为固定长度伪随机密钥（PRK）。
     *
     * @param hash 底层哈希算法（非空）
     * @param ikm  输入密钥材料字节（非空，不可直接传低熵明文口令）
     * @param salt 可选盐值字节；为 {@code null} 或空数组时按 RFC 5869 使用全零 {@code HashLen} 字节
     * @return 长度为 {@code hash.digestLength()} 的 PRK 字节数组
     * @throws GmkitException {@code hash} 或 {@code ikm} 为 {@code null} 时抛出
     */
    public static byte[] extract(HkdfHash hash, byte[] ikm, byte[] salt) {
        Checks.requireNonNull(hash, "HKDF hash");
        Bytes.requireNonNull(ikm, "HKDF ikm");
        byte[] effectiveSalt = (salt != null && salt.length > 0) ? salt : new byte[hash.digestLength()];
        byte[] jcaPrk = HkdfJcaBridge.tryExtract(hash, ikm, effectiveSalt);
        if (jcaPrk != null) {
            return jcaPrk;
        }
        return hmac(hash, effectiveSalt, ikm);
    }

    /**
     * 执行 RFC 5869 Expand 阶段，从 PRK 与上下文绑定信息派生指定长度的子密钥材料（OKM）。
     *
     * @param hash   底层哈希算法
     * @param prk    Extract 阶段产出的伪随机密钥（长度不少于 {@code hash.digestLength()}）
     * @param info   可选上下文与协议域分隔字节（可为 {@code null}）
     * @param length 目标输出字节长度（范围 {@code 1 .. 255 * HashLen}）
     * @return 派生出的 {@code length} 字节密钥材料
     * @throws GmkitException {@code prk} 长度不足或 {@code length} 越界时抛出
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
        int maxLen = 255 * hashLen;
        if (length < 1 || length > maxLen) {
            throw new GmkitException(Messages.bilingual(
                "HKDF 输出长度必须在 1.." + maxLen + " 字节之间，实际为 " + length,
                "Invalid HKDF length: expected 1.." + maxLen + ", got " + length));
        }

        byte[] safeInfo = info != null ? info : new byte[0];
        byte[] jcaOkm = HkdfJcaBridge.tryExpand(hash, prk, safeInfo, length);
        if (jcaOkm != null) {
            return jcaOkm;
        }
        int blocks = (length + hashLen - 1) / hashLen;
        byte[] okm = new byte[blocks * hashLen];
        byte[] prev = new byte[0];
        HMac mac = new HMac(hash.newDigest());
        mac.init(new KeyParameter(prk));

        for (int i = 1; i <= blocks; i++) {
            mac.reset();
            if (prev.length > 0) {
                mac.update(prev, 0, prev.length);
            }
            if (safeInfo.length > 0) {
                mac.update(safeInfo, 0, safeInfo.length);
            }
            mac.update((byte) i);
            prev = new byte[hashLen];
            mac.doFinal(prev, 0);
            System.arraycopy(prev, 0, okm, (i - 1) * hashLen, hashLen);
        }
        return okm.length == length ? okm : Bytes.copyOfRange(okm, 0, length);
    }

    /**
     * 执行完整 RFC 5869 HKDF（Extract + Expand）密钥派生。
     *
     * @param hash   底层哈希算法
     * @param ikm    输入密钥材料字节
     * @param salt   可选盐值字节
     * @param info   可选上下文与用途绑定信息字节
     * @param length 目标输出密钥字节长度
     * @return 派生出的 {@code length} 字节密钥材料
     * @throws GmkitException 参数为空或 {@code length} 越界时抛出
     */
    public static byte[] derive(HkdfHash hash, byte[] ikm, byte[] salt, byte[] info, int length) {
        Checks.requireNonNull(hash, "HKDF hash");
        Bytes.requireNonNull(ikm, "HKDF ikm");
        int maxLen = 255 * hash.digestLength();
        if (length < 1 || length > maxLen) {
            throw new GmkitException(Messages.bilingual(
                "HKDF 输出长度必须在 1.." + maxLen + " 字节之间，实际为 " + length,
                "Invalid HKDF length: expected 1.." + maxLen + ", got " + length));
        }
        byte[] effectiveSalt = (salt != null && salt.length > 0) ? salt : new byte[hash.digestLength()];
        byte[] safeInfo = info != null ? info : new byte[0];
        byte[] jcaDerived = HkdfJcaBridge.tryDerive(hash, ikm, effectiveSalt, safeInfo, length);
        if (jcaDerived != null) {
            return jcaDerived;
        }
        byte[] prk = extract(hash, ikm, salt);
        return expand(hash, prk, info, length);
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
