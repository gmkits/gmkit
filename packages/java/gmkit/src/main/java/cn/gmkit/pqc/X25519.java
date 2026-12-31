package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

import java.util.Arrays;

/**
 * RFC 7748 X25519 椭圆曲线密钥协商工具类（32 字节公钥、32 字节私钥、32 字节共享密钥）。
 * <p>
 * 直接基于 BouncyCastle {@code bcprov-jdk18on} 在原始 32 字节标量/点编码上运算，避免 JCA PKCS#8 / X.509 ASN.1 DER
 * 包装开销、{@code PKCS8EncodedKeySpec} 私钥克隆残留以及精简 {@code jlink} 镜像缺失 {@code jdk.crypto.ec} 模块的问题。
 */
public final class X25519 {

    /** X25519 公钥、私钥与共享密钥的固定字节长度（32 字节）。 */
    public static final int KEY_LENGTH = 32;

    private X25519() {
    }

    /**
     * 使用默认安全随机源生成 X25519 密钥对。
     *
     * @return 32 字节公钥与 32 字节私钥组成的 {@link ByteKeyPair}
     */
    public static ByteKeyPair keygen() {
        byte[] seed = new byte[KEY_LENGTH];
        try {
            GmSecurityContexts.defaults().secureRandom().nextBytes(seed);
            return keygen(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * 从 32 字节确定性种子生成 X25519 密钥对。
     *
     * @param seed 32 字节私钥种子
     * @return 32 字节公钥与 32 字节私钥组成的 {@link ByteKeyPair}
     * @throws GmkitException {@code seed} 为 {@code null} 或长度不为 32 字节时抛出
     */
    public static ByteKeyPair keygen(byte[] seed) {
        Bytes.requireLength(seed, KEY_LENGTH, "X25519 seed");
        byte[] pk = publicFromPrivate(seed);
        return new ByteKeyPair(pk, seed);
    }

    /**
     * 从 32 字节 X25519 私钥派生对应 32 字节公钥。
     *
     * @param secretKey 32 字节 X25519 私钥
     * @return 32 字节 X25519 公钥
     * @throws GmkitException {@code secretKey} 为 {@code null} 或长度不为 32 字节时抛出
     */
    public static byte[] publicFromPrivate(byte[] secretKey) {
        Bytes.requireLength(secretKey, KEY_LENGTH, "X25519 secretKey");
        X25519PrivateKeyParameters priv = new X25519PrivateKeyParameters(secretKey, 0);
        return priv.generatePublicKey().getEncoded();
    }

    /**
     * 计算 X25519 32 字节共享密钥，并按 RFC 7748 第 6.1 节拒绝低阶点产生的全零共享密钥。
     *
     * @param secretKey     己方 32 字节 X25519 私钥
     * @param peerPublicKey 对端 32 字节 X25519 公钥
     * @return 32 字节原始共享密钥（建议再经 {@code Hkdf} 派生对称密钥）
     * @throws GmkitException 参数为 {@code null}、密钥长度非法或对端公钥为低阶点（共享密钥全零）时抛出
     */
    public static byte[] sharedSecret(byte[] secretKey, byte[] peerPublicKey) {
        Bytes.requireLength(secretKey, KEY_LENGTH, "X25519 secretKey");
        Bytes.requireLength(peerPublicKey, KEY_LENGTH, "X25519 peerPublicKey");
        try {
            X25519PrivateKeyParameters priv = new X25519PrivateKeyParameters(secretKey, 0);
            X25519PublicKeyParameters pub = new X25519PublicKeyParameters(peerPublicKey, 0);
            byte[] shared = new byte[KEY_LENGTH];
            priv.generateSecret(pub, shared, 0);
            requireNonZero(shared);
            return shared;
        } catch (GmkitException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                "X25519 对端公钥为低阶点或格式非法",
                "Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret"), ex);
        }
    }

    private static void requireNonZero(byte[] shared) {
        int acc = 0;
        for (byte b : shared) {
            acc |= (b & 0xff);
        }
        if (acc == 0) {
            throw new GmkitException(Messages.bilingual(
                "X25519 对端公钥为低阶点，产生全零共享密钥",
                "Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret"));
        }
    }
}
