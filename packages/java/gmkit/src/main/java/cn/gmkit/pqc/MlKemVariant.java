package cn.gmkit.pqc;

import org.bouncycastle.crypto.params.MLKEMParameters;

/**
 * NIST FIPS 203 ML-KEM（模格密钥封装机制）参数集枚举。
 */
public enum MlKemVariant {

    /** NIST 安全等级 3（推荐通用抗量子基线，公钥 1184B、私钥 2400B、密文 1088B、共享密钥 32B）。 */
    ML_KEM_768(1184, 2400, 1088, 32, 64, MLKEMParameters.ml_kem_768),

    /** NIST 安全等级 5（高敏长周期数据保护，公钥 1568B、私钥 3168B、密文 1568B、共享密钥 32B）。 */
    ML_KEM_1024(1568, 3168, 1568, 32, 64, MLKEMParameters.ml_kem_1024);

    private final int publicKeyLength;
    private final int secretKeyLength;
    private final int ciphertextLength;
    private final int sharedSecretLength;
    private final int seedLength;
    private final MLKEMParameters bcParams;

    MlKemVariant(
        int publicKeyLength,
        int secretKeyLength,
        int ciphertextLength,
        int sharedSecretLength,
        int seedLength,
        MLKEMParameters bcParams
    ) {
        this.publicKeyLength = publicKeyLength;
        this.secretKeyLength = secretKeyLength;
        this.ciphertextLength = ciphertextLength;
        this.sharedSecretLength = sharedSecretLength;
        this.seedLength = seedLength;
        this.bcParams = bcParams;
    }

    /**
     * 获取公钥（encapsulation key）字节长度。
     *
     * @return 公钥字节数
     */
    public int publicKeyLength() {
        return publicKeyLength;
    }

    /**
     * 获取展开私钥（decapsulation key）字节长度。
     *
     * @return 私钥字节数
     */
    public int secretKeyLength() {
        return secretKeyLength;
    }

    /**
     * 获取封装密文字节长度。
     *
     * @return 封装密文字节数
     */
    public int ciphertextLength() {
        return ciphertextLength;
    }

    /**
     * 获取共享密钥字节长度（固定 32 字节）。
     *
     * @return 共享密钥字节数
     */
    public int sharedSecretLength() {
        return sharedSecretLength;
    }

    /**
     * 获取确定性密钥生成种子 {@code d || z} 字节长度（固定 64 字节）。
     *
     * @return 种子字节数
     */
    public int seedLength() {
        return seedLength;
    }

    MLKEMParameters bcParams() {
        return bcParams;
    }
}
