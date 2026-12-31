package cn.gmkit.hybrid;

import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import cn.gmkit.kdf.HkdfHash;

/**
 * {@code GMH1} 二进制混合加密信封支持的算法套件枚举（与 TypeScript {@code HybridSealSuite} 字节级互通）。
 */
public enum HybridSealSuite {

    /** {@code 0x01}：国密 {@code SM2 + ML-KEM-768 + HKDF-SM3 + AES-256-GCM}（推荐抗 ECC/量子双保险默认套件）。 */
    SM2_MLKEM768_AES256GCM((byte) 0x01, "SM2-MLKEM768-AES256GCM", HybridKemSuite.SM2_MLKEM768, HkdfHash.SM3, 12, 32),

    /** {@code 0x02}：纯国密对称 {@code SM2 + ML-KEM-768 + HKDF-SM3 + SM4-GCM}。 */
    SM2_MLKEM768_SM4GCM((byte) 0x02, "SM2-MLKEM768-SM4GCM", HybridKemSuite.SM2_MLKEM768, HkdfHash.SM3, 12, 16),

    /** {@code 0x03}：国际通用 {@code X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM}。 */
    X25519_MLKEM768_AES256GCM((byte) 0x03, "X25519-MLKEM768-AES256GCM", HybridKemSuite.X25519_MLKEM768, HkdfHash.SHA256, 12, 32),

    /** {@code 0x04}：扩展 Nonce {@code X25519 + ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305}。 */
    X25519_MLKEM768_XCHACHA20POLY1305((byte) 0x04, "X25519-MLKEM768-XCHACHA20POLY1305", HybridKemSuite.X25519_MLKEM768, HkdfHash.SHA256, 24, 32);

    private final byte suiteId;
    private final String wireName;
    private final HybridKemSuite kemSuite;
    private final HkdfHash kdfHash;
    private final int nonceLength;
    private final int aeadKeyLength;

    HybridSealSuite(
        byte suiteId,
        String wireName,
        HybridKemSuite kemSuite,
        HkdfHash kdfHash,
        int nonceLength,
        int aeadKeyLength
    ) {
        this.suiteId = suiteId;
        this.wireName = wireName;
        this.kemSuite = kemSuite;
        this.kdfHash = kdfHash;
        this.nonceLength = nonceLength;
        this.aeadKeyLength = aeadKeyLength;
    }

    /**
     * 获取写入 {@code GMH1} 信封第 5 字节的套件编号。
     *
     * @return 单字节套件 ID
     */
    public byte suiteId() {
        return suiteId;
    }

    /**
     * 获取与 TypeScript / 共享测试向量对齐的标准套件标识字符串。
     *
     * @return 套件标识字符串
     */
    public String wireName() {
        return wireName;
    }

    /**
     * 获取关联的混合 KEM 套件。
     *
     * @return {@link HybridKemSuite}
     */
    public HybridKemSuite kemSuite() {
        return kemSuite;
    }

    /**
     * 获取派生对称会话密钥所使用的 HKDF 哈希算法。
     *
     * @return {@link HkdfHash}
     */
    public HkdfHash kdfHash() {
        return kdfHash;
    }

    /**
     * 获取对称 AEAD Nonce 字节数。
     *
     * @return Nonce 字节数（12 或 24）
     */
    public int nonceLength() {
        return nonceLength;
    }

    /**
     * 获取对称 AEAD 会话密钥字节数。
     *
     * @return 密钥字节数（16 或 32）
     */
    public int aeadKeyLength() {
        return aeadKeyLength;
    }

    /**
     * 按单字节套件 ID 解析 {@link HybridSealSuite}。
     *
     * @param id 单字节套件 ID
     * @return 匹配的 {@link HybridSealSuite}
     * @throws GmkitException 套件 ID 未知时抛出
     */
    public static HybridSealSuite fromSuiteId(byte id) {
        for (HybridSealSuite candidate : values()) {
            if (candidate.suiteId == id) {
                return candidate;
            }
        }
        throw new GmkitException(Messages.bilingual(
            String.format("不支持的 GMH1 混合套件编号: 0x%02x", id & 0xff),
            String.format("Unsupported GMH1 hybrid suite ID: 0x%02x", id & 0xff)));
    }

    /**
     * 按跨语言标识字符串解析 {@link HybridSealSuite}。
     *
     * @param wireName 套件标识字符串（如 {@code "SM2-MLKEM768-AES256GCM"}）
     * @return 匹配的 {@link HybridSealSuite}
     * @throws GmkitException 标识未知时抛出
     */
    public static HybridSealSuite fromWireName(String wireName) {
        for (HybridSealSuite candidate : values()) {
            if (candidate.wireName.equals(wireName)) {
                return candidate;
            }
        }
        throw new GmkitException(Messages.bilingual(
            "不支持的混合信封套件名称: " + wireName,
            "Unsupported hybrid seal suite: " + wireName));
    }
}
