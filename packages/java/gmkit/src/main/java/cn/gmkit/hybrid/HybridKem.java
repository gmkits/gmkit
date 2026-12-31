package cn.gmkit.hybrid;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import cn.gmkit.pqc.ByteKeyPair;
import cn.gmkit.pqc.KemEncapsulation;
import cn.gmkit.pqc.MlKem;
import cn.gmkit.pqc.MlKemVariant;
import cn.gmkit.pqc.X25519;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * 经典椭圆曲线与后量子格密码双保险混合密钥封装工具类（{@code gmkit-hybrid-kem-v1} 跨语言协议）。
 * <p>
 * 同时组合经典 ECDH（{@code SM2} 或 {@code X25519}）与 {@code ML-KEM-768} 共享秘密，并将临时公钥与接收方静态公钥绑定至 HKDF 转录信息，
 * 确保任意单一数学难题未被攻破时混合共享密钥依然不可区分于随机值。
 */
public final class HybridKem {

    private static final X9ECParameters SM2_X9 = GMNamedCurves.getByName("sm2p256v1");
    private static final ECCurve SM2_CURVE = SM2_X9.getCurve();
    private static final ECPoint SM2_G = SM2_X9.getG();
    private static final BigInteger SM2_N = SM2_X9.getN();

    private static final byte[] INFO_X25519_KEM =
        "gmkit-hybrid-kem-v1:X25519-MLKEM768".getBytes(StandardCharsets.UTF_8);
    private static final byte[] INFO_SM2_KEM =
        "gmkit-hybrid-kem-v1:SM2-MLKEM768".getBytes(StandardCharsets.UTF_8);

    private HybridKem() {
    }

    /**
     * 使用默认安全随机源生成混合 KEM 密钥对。
     *
     * @param suite 混合 KEM 套件（{@link HybridKemSuite#SM2_MLKEM768} 或 {@link HybridKemSuite#X25519_MLKEM768}）
     * @return 组合后的 {@link ByteKeyPair}
     * @throws GmkitException {@code suite} 为 {@code null} 时抛出
     */
    public static ByteKeyPair keygen(HybridKemSuite suite) {
        Checks.requireNonNull(suite, "HybridKemSuite");
        return keygen(suite, null, null);
    }

    /**
     * 使用可选确定性种子生成混合 KEM 密钥对（供跨语言向量对账与确定性测试使用）。
     *
     * @param suite         混合 KEM 套件
     * @param classicalSeed 32 字节经典私钥种子（传 {@code null} 时自动随机采样）
     * @param mlKemSeed     64 字节 ML-KEM-768 密钥种子（传 {@code null} 时自动随机采样）
     * @return 组合后的 {@link ByteKeyPair}
     * @throws GmkitException 种子长度或标量范围非法时抛出
     */
    public static ByteKeyPair keygen(HybridKemSuite suite, byte[] classicalSeed, byte[] mlKemSeed) {
        Checks.requireNonNull(suite, "HybridKemSuite");
        ByteKeyPair pqKp = mlKemSeed != null
            ? MlKem.keygen(MlKemVariant.ML_KEM_768, mlKemSeed)
            : MlKem.keygen(MlKemVariant.ML_KEM_768);

        if (suite == HybridKemSuite.X25519_MLKEM768) {
            ByteKeyPair xKp = classicalSeed != null ? X25519.keygen(classicalSeed) : X25519.keygen();
            return new ByteKeyPair(
                Bytes.concat(xKp.publicKey(), pqKp.publicKey()),
                Bytes.concat(xKp.secretKey(), pqKp.secretKey()));
        }

        byte[] sm2Sk = sampleSm2ScalarBytes(classicalSeed);
        byte[] sm2Pk = sm2PublicFromPrivate(sm2Sk);
        return new ByteKeyPair(
            Bytes.concat(sm2Pk, pqKp.publicKey()),
            Bytes.concat(sm2Sk, pqKp.secretKey()));
    }

    /**
     * 使用安全随机源对接收方混合公钥执行密钥封装。
     *
     * @param suite     混合 KEM 套件
     * @param publicKey 接收方混合公钥字节（{@code SM2_MLKEM768} 为 1249B，{@code X25519_MLKEM768} 为 1216B）
     * @return 包含混合封装密文与 32 字节共享密钥的 {@link KemEncapsulation}
     * @throws GmkitException 公钥长度、曲线点或模格公钥编码非法时抛出
     */
    public static KemEncapsulation encapsulate(HybridKemSuite suite, byte[] publicKey) {
        return encapsulate(suite, publicKey, null, null);
    }

    /**
     * 使用可选确定性临时种子对接收方混合公钥执行密钥封装。
     *
     * @param suite         混合 KEM 套件
     * @param publicKey     接收方混合公钥字节
     * @param classicalSeed 32 字节经典临时私钥种子（传 {@code null} 时自动随机采样）
     * @param mlKemSeed     32 字节 ML-KEM-768 封装随机种子（传 {@code null} 时自动随机采样）
     * @return 包含混合封装密文与 32 字节共享密钥的 {@link KemEncapsulation}
     * @throws GmkitException 公钥或种子非法时抛出
     */
    public static KemEncapsulation encapsulate(
        HybridKemSuite suite,
        byte[] publicKey,
        byte[] classicalSeed,
        byte[] mlKemSeed
    ) {
        Checks.requireNonNull(suite, "HybridKemSuite");
        Bytes.requireLength(publicKey, suite.publicKeyLength(), suite.name() + " publicKey");

        if (suite == HybridKemSuite.X25519_MLKEM768) {
            byte[] peerXPub = Bytes.copyOfRange(publicKey, 0, X25519.KEY_LENGTH);
            byte[] peerPqPub = Bytes.copyOfRange(publicKey, X25519.KEY_LENGTH, publicKey.length);

            ByteKeyPair ephX = classicalSeed != null ? X25519.keygen(classicalSeed) : X25519.keygen();
            byte[] ephSk = ephX.secretKey();
            byte[] xSs = null;
            byte[] pqSs = null;
            byte[] ikm = null;
            try {
                xSs = X25519.sharedSecret(ephSk, peerXPub);
                KemEncapsulation pqEnc = mlKemSeed != null
                    ? MlKem.encapsulate(MlKemVariant.ML_KEM_768, peerPqPub, mlKemSeed)
                    : MlKem.encapsulate(MlKemVariant.ML_KEM_768, peerPqPub);
                pqSs = pqEnc.sharedSecret();
                ikm = Bytes.concat(xSs, pqSs);
                byte[] info = Bytes.concat(INFO_X25519_KEM, ephX.publicKey(), peerXPub);
                byte[] sharedSecret = Hkdf.derive(HkdfHash.SHA256, ikm, null, info, 32);
                return new KemEncapsulation(Bytes.concat(ephX.publicKey(), pqEnc.ciphertext()), sharedSecret);
            } finally {
                zeroize(ephSk, xSs, pqSs, ikm);
            }
        }

        byte[] peerSm2Pub = Bytes.copyOfRange(publicKey, 0, 65);
        byte[] peerPqPub = Bytes.copyOfRange(publicKey, 65, publicKey.length);

        byte[] ephSm2Sk = sampleSm2ScalarBytes(classicalSeed);
        byte[] sm2Ss = null;
        byte[] pqSs = null;
        byte[] ikm = null;
        try {
            byte[] ephSm2Pub = sm2PublicFromPrivate(ephSm2Sk);
            sm2Ss = sm2EcdhSharedXY(ephSm2Sk, peerSm2Pub, "SM2-MLKEM768 peer");
            KemEncapsulation pqEnc = mlKemSeed != null
                ? MlKem.encapsulate(MlKemVariant.ML_KEM_768, peerPqPub, mlKemSeed)
                : MlKem.encapsulate(MlKemVariant.ML_KEM_768, peerPqPub);
            pqSs = pqEnc.sharedSecret();
            ikm = Bytes.concat(sm2Ss, pqSs);
            byte[] info = Bytes.concat(INFO_SM2_KEM, ephSm2Pub, peerSm2Pub);
            byte[] sharedSecret = Hkdf.derive(HkdfHash.SM3, ikm, null, info, 32);
            return new KemEncapsulation(Bytes.concat(ephSm2Pub, pqEnc.ciphertext()), sharedSecret);
        } finally {
            zeroize(ephSm2Sk, sm2Ss, pqSs, ikm);
        }
    }

    /**
     * 使用接收方混合私钥解封装混合密文，恢复 32 字节共享密钥。
     *
     * @param suite      混合 KEM 套件
     * @param secretKey  接收方 2432 字节混合私钥
     * @param ciphertext 混合封装密文字节（{@code SM2_MLKEM768} 为 1153B，{@code X25519_MLKEM768} 为 1120B）
     * @return 32 字节混合共享密钥
     * @throws GmkitException 私钥或密文长度错误，或临时椭圆曲线公钥非法时抛出
     */
    public static byte[] decapsulate(HybridKemSuite suite, byte[] secretKey, byte[] ciphertext) {
        Checks.requireNonNull(suite, "HybridKemSuite");
        Bytes.requireLength(secretKey, suite.secretKeyLength(), suite.name() + " secretKey");
        Bytes.requireLength(ciphertext, suite.ciphertextLength(), suite.name() + " ciphertext");

        if (suite == HybridKemSuite.X25519_MLKEM768) {
            byte[] xSk = Bytes.copyOfRange(secretKey, 0, X25519.KEY_LENGTH);
            byte[] pqSk = Bytes.copyOfRange(secretKey, X25519.KEY_LENGTH, secretKey.length);
            byte[] ephXPub = Bytes.copyOfRange(ciphertext, 0, X25519.KEY_LENGTH);
            byte[] pqCt = Bytes.copyOfRange(ciphertext, X25519.KEY_LENGTH, ciphertext.length);
            byte[] xSs = null;
            byte[] pqSs = null;
            byte[] ikm = null;
            try {
                byte[] ownXPub = X25519.publicFromPrivate(xSk);
                xSs = X25519.sharedSecret(xSk, ephXPub);
                pqSs = MlKem.decapsulate(MlKemVariant.ML_KEM_768, pqSk, pqCt);
                ikm = Bytes.concat(xSs, pqSs);
                byte[] info = Bytes.concat(INFO_X25519_KEM, ephXPub, ownXPub);
                return Hkdf.derive(HkdfHash.SHA256, ikm, null, info, 32);
            } finally {
                zeroize(xSk, pqSk, xSs, pqSs, ikm);
            }
        }

        byte[] sm2Sk = Bytes.copyOfRange(secretKey, 0, 32);
        byte[] pqSk = Bytes.copyOfRange(secretKey, 32, secretKey.length);
        byte[] ephSm2Pub = Bytes.copyOfRange(ciphertext, 0, 65);
        byte[] pqCt = Bytes.copyOfRange(ciphertext, 65, ciphertext.length);
        byte[] sm2Ss = null;
        byte[] pqSs = null;
        byte[] ikm = null;
        try {
            byte[] ownSm2Pub = sm2PublicFromPrivate(sm2Sk);
            sm2Ss = sm2EcdhSharedXY(sm2Sk, ephSm2Pub, "SM2-MLKEM768 ephemeral");
            pqSs = MlKem.decapsulate(MlKemVariant.ML_KEM_768, pqSk, pqCt);
            ikm = Bytes.concat(sm2Ss, pqSs);
            byte[] info = Bytes.concat(INFO_SM2_KEM, ephSm2Pub, ownSm2Pub);
            return Hkdf.derive(HkdfHash.SM3, ikm, null, info, 32);
        } finally {
            zeroize(sm2Sk, pqSk, sm2Ss, pqSs, ikm);
        }
    }

    private static void zeroize(byte[]... buffers) {
        for (byte[] buf : buffers) {
            if (buf != null) {
                Arrays.fill(buf, (byte) 0);
            }
        }
    }

    private static BigInteger parseSm2Scalar(byte[] scalarBytes, String label) {
        Bytes.requireLength(scalarBytes, 32, label);
        BigInteger k = new BigInteger(1, scalarBytes);
        if (k.compareTo(BigInteger.ONE) < 0 || k.compareTo(SM2_N) >= 0) {
            throw new GmkitException(Messages.bilingual(
                label + " 必须在 [1, n - 1] 范围内",
                "Invalid " + label + ": scalar must be in [1, n - 1]"));
        }
        return k;
    }

    private static byte[] sampleSm2ScalarBytes(byte[] explicitSeed) {
        if (explicitSeed != null) {
            parseSm2Scalar(explicitSeed, "SM2 scalar seed");
            return Bytes.clone(explicitSeed);
        }
        for (int attempt = 0; attempt < 16; attempt++) {
            byte[] candidate = new byte[32];
            GmSecurityContexts.defaults().secureRandom().nextBytes(candidate);
            BigInteger k = new BigInteger(1, candidate);
            if (k.compareTo(BigInteger.ONE) >= 0 && k.compareTo(SM2_N) < 0) {
                return candidate;
            }
        }
        throw new GmkitException(Messages.bilingual(
            "无法从安全随机源采样合法 SM2 私钥标量",
            "Failed to sample valid SM2 scalar from SecureRandom"));
    }

    private static byte[] sm2PublicFromPrivate(byte[] secretBytes) {
        BigInteger d = parseSm2Scalar(secretBytes, "SM2 secretKey");
        return SM2_G.multiply(d).normalize().getEncoded(false);
    }

    private static ECPoint parseSm2UncompressedPoint(byte[] pointBytes, String label) {
        Bytes.requireLength(pointBytes, 65, label);
        if (pointBytes[0] != 0x04) {
            throw new GmkitException(Messages.bilingual(
                label + " 必须是 0x04 开头的 65 字节非压缩点",
                "Invalid " + label + ": expected 65-byte uncompressed point starting with 0x04"));
        }
        try {
            ECPoint point = SM2_CURVE.decodePoint(pointBytes).normalize();
            if (point.isInfinity() || !point.isValid()) {
                throw new GmkitException(Messages.bilingual(
                    label + " 不在 sm2p256v1 曲线上或为无穷远点",
                    "Invalid " + label + ": point is at infinity or not on sm2p256v1"));
            }
            return point;
        } catch (GmkitException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                label + " 曲线点解码失败",
                "Invalid " + label + ": curve point decoding failed"), ex);
        }
    }

    private static byte[] sm2EcdhSharedXY(byte[] scalarBytes, byte[] peerPubBytes, String label) {
        BigInteger k = parseSm2Scalar(scalarBytes, label + " scalar");
        ECPoint peer = parseSm2UncompressedPoint(peerPubBytes, label + " publicKey");
        ECPoint shared = peer.multiply(k).normalize();
        if (shared.isInfinity()) {
            throw new GmkitException(Messages.bilingual(
                label + " ECDH 导出无穷远点",
                "Invalid " + label + ": ECDH produced point at infinity"));
        }
        byte[] uncompressed = shared.getEncoded(false);
        return Bytes.copyOfRange(uncompressed, 1, 65);
    }
}
