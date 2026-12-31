package cn.gmkit.kdf;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SM3Digest;

/**
 * HKDF 与 PBKDF2 支持的底层伪随机哈希算法枚举。
 */
public enum HkdfHash {

    /** 国密 SM3（256 位 / 32 字节摘要）。 */
    SM3(32) {
        @Override
        Digest newDigest() {
            return new SM3Digest();
        }
    },

    /** FIPS 180-4 SHA-256（32 字节摘要）。 */
    SHA256(32) {
        @Override
        Digest newDigest() {
            return new SHA256Digest();
        }
    },

    /** FIPS 180-4 SHA-384（48 字节摘要）。 */
    SHA384(48) {
        @Override
        Digest newDigest() {
            return new SHA384Digest();
        }
    },

    /** FIPS 180-4 SHA-512（64 字节摘要）。 */
    SHA512(64) {
        @Override
        Digest newDigest() {
            return new SHA512Digest();
        }
    },

    /** FIPS 202 SHA3-256（32 字节摘要）。 */
    SHA3_256(32) {
        @Override
        Digest newDigest() {
            return new SHA3Digest(256);
        }
    };

    private final int digestLength;

    HkdfHash(int digestLength) {
        this.digestLength = digestLength;
    }

    /**
     * 获取该哈希算法的摘要输出字节长度。
     *
     * @return 摘要输出字节长度
     */
    public int digestLength() {
        return digestLength;
    }

    abstract Digest newDigest();
}
