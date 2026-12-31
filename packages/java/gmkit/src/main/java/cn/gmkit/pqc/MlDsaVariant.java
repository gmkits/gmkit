package cn.gmkit.pqc;

import org.bouncycastle.crypto.params.MLDSAParameters;

/**
 * NIST FIPS 204 ML-DSA（模格数字签名算法）参数集枚举。
 */
public enum MlDsaVariant {

    /** NIST 安全等级 3（推荐通用抗量子数字签名基线，公钥 1952B、私钥 4032B、签名 3309B）。 */
    ML_DSA_65(1952, 4032, 3309, 32, MLDSAParameters.ml_dsa_65),

    /** NIST 安全等级 5（根 CA / 固件签名等高敏长周期场景，公钥 2592B、私钥 4896B、签名 4627B）。 */
    ML_DSA_87(2592, 4896, 4627, 32, MLDSAParameters.ml_dsa_87);

    private final int publicKeyLength;
    private final int secretKeyLength;
    private final int signatureLength;
    private final int seedLength;
    private final MLDSAParameters bcParams;

    MlDsaVariant(
        int publicKeyLength,
        int secretKeyLength,
        int signatureLength,
        int seedLength,
        MLDSAParameters bcParams
    ) {
        this.publicKeyLength = publicKeyLength;
        this.secretKeyLength = secretKeyLength;
        this.signatureLength = signatureLength;
        this.seedLength = seedLength;
        this.bcParams = bcParams;
    }

    /**
     * 获取公钥字节长度。
     *
     * @return 公钥字节数
     */
    public int publicKeyLength() {
        return publicKeyLength;
    }

    /**
     * 获取展开私钥字节长度。
     *
     * @return 私钥字节数
     */
    public int secretKeyLength() {
        return secretKeyLength;
    }

    /**
     * 获取签名字节长度。
     *
     * @return 签名字节数
     */
    public int signatureLength() {
        return signatureLength;
    }

    /**
     * 获取确定性密钥生成种子 {@code xi} 字节长度（固定 32 字节）。
     *
     * @return 种子字节数
     */
    public int seedLength() {
        return seedLength;
    }

    MLDSAParameters bcParams() {
        return bcParams;
    }
}
