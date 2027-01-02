package cn.gmkit.message;

import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.sm4.SM4;
import cn.gmkit.sm4.SM4Options;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;

import static cn.gmkit.message.Der.*;

/** 按所属协议解析不同的隐式标签，保留空密文与分离密文的区别。 */
public final class EncryptedContentInfo {
    private final MessageType type;
    private final String algorithm;
    private final byte[] iv;
    private final int tagLength;
    private final byte[] ciphertext;
    private final byte[] sharedInfo1;
    private final byte[] sharedInfo2;

    EncryptedContentInfo(Profile profile, ASN1Encodable encoded) {
        ASN1Sequence info = sequence(encoded, 2, 5);
        type = MessageType.resolve(profile, oid(info.getObjectAt(0)));
        ASN1Sequence alg = sequence(info.getObjectAt(1), 1, 2);
        algorithm = oid(alg.getObjectAt(0));
        byte[][] parts = new byte[3][];
        int last = -1;
        for (int i = 2; i < info.size(); ++i) {
            ASN1TaggedObject field = ASN1TaggedObject.getContextInstance(info.getObjectAt(i));
            int tag = field.getTagNo();
            require(tag > last && tag < 3, "encrypted content tag");
            parts[tag] = ASN1OctetString.getInstance(field, false).getOctets();
            require(java.util.Arrays.equals(encode(field), encode(implicit(tag, octets(parts[tag])))),
                    "implicit content tag");
            last = tag;
        }
        ciphertext = parts[profile == Profile.SM2 ? 0 : 2];
        sharedInfo1 = parts[profile == Profile.SM2 ? 1 : 0];
        sharedInfo2 = parts[profile == Profile.SM2 ? 2 : 1];
        if (GmOids.SM9_XOR.equals(algorithm)) {
            require(profile == Profile.SM9 && alg.size() == 1, "SM9 XOR parameters");
            if (ciphertext != null) Recipient.validateIbe(read(ciphertext), false);
            iv = null;
            tagLength = 0;
            return;
        }
        require(alg.size() == 2, "SM4 parameters");
        if (GmOids.SM4_CBC.equals(algorithm)) {
            iv = bytes(alg.getObjectAt(1));
            tagLength = 0;
            require(iv.length == 16, "CBC IV");
            require(ciphertext == null || (ciphertext.length > 0 && ciphertext.length % 16 == 0), "CBC ciphertext");
            return;
        }
        ASN1Sequence params = sequence(alg.getObjectAt(1), 2, 2);
        iv = bytes(params.getObjectAt(0));
        tagLength = number(params.getObjectAt(1));
        if (GmOids.SM4_GCM.equals(algorithm)) {
            require(iv.length >= 12 && iv.length <= 16 && tagLength >= 12 && tagLength <= 16, "GCM parameters");
        } else {
            require(GmOids.SM4_CCM.equals(algorithm), "content algorithm");
            require(iv.length >= 7 && iv.length <= 13 && tagLength >= 4 && tagLength <= 16 && tagLength % 2 == 0,
                    "CCM parameters");
            if (ciphertext != null && iv.length >= 12) {
                require(ciphertext.length < (1 << ((15 - iv.length) * 8)), "CCM ciphertext length");
            }
        }
    }

    static ASN1Sequence data(Profile profile, ASN1Sequence algorithm, byte[] ciphertext) {
        return seq(oid(profile.oid(MessageType.DATA)), algorithm,
                implicit(profile == Profile.SM2 ? 0 : 2, octets(ciphertext)));
    }

    static SM4Options options(SM4CipherMode mode, byte[] iv, byte[] aad, int length, byte[] tag) {
        SM4Options.Builder options = SM4Options.builder().mode(mode).iv(iv);
        if (mode == SM4CipherMode.CBC) return options.padding(SM4Padding.PKCS7).build();
        return options.padding(SM4Padding.NONE).aad(aad).tagLength(length).tag(tag).build();
    }

    // 低层解析保留嵌套内容、分离密文和共享信息。高层解密没有处理这些字段的上下文。
    void requireAttachedData() {
        require(type == MessageType.DATA && ciphertext != null && sharedInfo1 == null && sharedInfo2 == null,
                "attached Data without shared information");
    }

    byte[] decrypt(byte[] key, byte[] aad, byte[] tag) {
        require(!GmOids.SM9_XOR.equals(algorithm), "SM4 ciphertext");
        SM4CipherMode mode = GmOids.SM4_CBC.equals(algorithm) ? SM4CipherMode.CBC
                : GmOids.SM4_GCM.equals(algorithm) ? SM4CipherMode.GCM : SM4CipherMode.CCM;
        return new SM4().decrypt(key, ciphertext, options(mode, iv, aad, tagLength, tag));
    }

    /**
     * 读取普通信封、签封、鉴别信封或加密消息中的加密信息。
     *
     * @param message 已解析消息
     * @return 加密内容信息
     */
    public static EncryptedContentInfo from(GmMessage message) {
        return Envelopes.parts(message).content;
    }

    /**
     * 读取内容类型标识。
     *
     * @return 内层内容类型。
     */
    public MessageType type() { return type; }
    /**
     * 读取内容加密算法标识。
     *
     * @return 内容加密算法 OID。
     */
    public String algorithm() { return algorithm; }
    /**
     * 读取算法参数中的初始向量。
     *
     * @return CBC 的 IV 或 GCM、CCM 的 nonce 副本。SM9 XOR 返回 {@code null}。
     */
    public byte[] iv() { return iv == null ? null : iv.clone(); }
    /**
     * 读取算法参数中的 ICVlen。
     *
     * @return 鉴别码字节数，非鉴别加密为零。
     */
    public int tagLength() { return tagLength; }
    /**
     * 提取加密内容字段。
     *
     * @return 密文，分离时返回 null。
     */
    public byte[] ciphertext() { return ciphertext == null ? null : ciphertext.clone(); }
    /**
     * 读取 sharedInfo1。
     *
     * @return 第一项共享信息，缺失时返回 null。
     */
    public byte[] sharedInfo1() { return sharedInfo1 == null ? null : sharedInfo1.clone(); }
    /**
     * 读取 sharedInfo2。
     *
     * @return 第二项共享信息，缺失时返回 null。
     */
    public byte[] sharedInfo2() { return sharedInfo2 == null ? null : sharedInfo2.clone(); }
}
