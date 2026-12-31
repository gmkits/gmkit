package cn.gmkit.hybrid;

/**
 * 经典椭圆曲线 + NIST FIPS 203 {@code ML-KEM-768} 混合密钥封装（Hybrid KEM）套件枚举。
 */
public enum HybridKemSuite {

    /** 国密 {@code sm2p256v1}（非压缩公钥 65B）+ {@code ML-KEM-768}，使用 {@code HKDF-SM3} 组合导出 32B 共享密钥。 */
    SM2_MLKEM768(1249, 2432, 1153, 32),

    /** {@code X25519}（公钥 32B）+ {@code ML-KEM-768}，使用 {@code HKDF-SHA256} 组合导出 32B 共享密钥。 */
    X25519_MLKEM768(1216, 2432, 1120, 32);

    private final int publicKeyLength;
    private final int secretKeyLength;
    private final int ciphertextLength;
    private final int sharedSecretLength;

    HybridKemSuite(int publicKeyLength, int secretKeyLength, int ciphertextLength, int sharedSecretLength) {
        this.publicKeyLength = publicKeyLength;
        this.secretKeyLength = secretKeyLength;
        this.ciphertextLength = ciphertextLength;
        this.sharedSecretLength = sharedSecretLength;
    }

    /**
     * 获取混合公钥总字节数。
     *
     * @return 公钥字节数
     */
    public int publicKeyLength() {
        return publicKeyLength;
    }

    /**
     * 获取混合私钥总字节数。
     *
     * @return 私钥字节数
     */
    public int secretKeyLength() {
        return secretKeyLength;
    }

    /**
     * 获取混合封装密文总字节数。
     *
     * @return 封装密文字节数
     */
    public int ciphertextLength() {
        return ciphertextLength;
    }

    /**
     * 获取派生共享密钥字节数（固定 32 字节）。
     *
     * @return 共享密钥字节数
     */
    public int sharedSecretLength() {
        return sharedSecretLength;
    }
}
