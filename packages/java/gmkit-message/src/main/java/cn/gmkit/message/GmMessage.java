package cn.gmkit.message;

import java.security.MessageDigest;
import java.util.Objects;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Sequence;

import static cn.gmkit.message.Der.*;

/** 国标 ContentInfo 的不可变表示。解析成功只说明格式受支持，尚需验签或鉴别解密。 */
public final class GmMessage {
    /** 消息整体的最大 DER 字节数。 */
    public static final int MAX_ENCODED_SIZE = MAX_BYTES;

    private final Profile profile;
    private final MessageType type;
    private final ASN1Encodable body;

    private GmMessage(Profile profile, MessageType type, ASN1Encodable body) {
        this.profile = profile;
        this.type = type;
        this.body = body;
    }

    /**
     * 构造八位字节串消息。
     *
     * @param profile 消息所属协议
     * @param content 原始内容字节
     * @return 构造或解析后的消息
     */
    public static GmMessage data(Profile profile, byte[] content) {
        return wrap(profile, MessageType.DATA, octets(content));
    }

    /**
     * 构造 SM3 摘要消息。分离内容模式下接收方需另行提供相同的原始字节。
     *
     * @param profile 消息所属协议
     * @param content 原始内容字节
     * @param detached 是否省略消息中的内容字节
     * @return 构造或解析后的消息
     */
    public static GmMessage digested(Profile profile, byte[] content, boolean detached) {
        ASN1Sequence inner = encapsulate(profile, content, detached);
        return wrap(profile, MessageType.DIGESTED_DATA, seq(integer(profile.digestVersion()),
                algorithm(GmOids.SM3_256), inner, octets(sm3(content))));
    }

    /**
     * 解析单个完整 DER ContentInfo。拒绝尾随数据、非规范编码及未知协议。
     *
     * @param der 完整 DER 编码
     * @return 结构已校验的消息，调用方仍需按类型验签、验证摘要或鉴别解密
     * @throws IllegalArgumentException 编码不规范、超出资源限制或消息结构及算法不受支持
     */
    public static GmMessage parse(byte[] der) {
        try {
            ASN1Sequence outer = sequence(read(der), 2, 2);
            String contentType = oid(outer.getObjectAt(0));
            for (Profile profile : Profile.values()) {
                for (MessageType type : MessageType.values()) {
                    if (!profile.oid(type).equals(contentType)) continue;
                    GmMessage msg = new GmMessage(profile, type, unwrap(outer.getObjectAt(1), 0));
                    msg.validate();
                    return msg;
                }
            }
            throw new IllegalArgumentException("Unknown ContentInfo OID");
        } catch (cn.gmkit.core.GmkitException | cn.gmkit.sm9.SM9Exception | IllegalStateException | ArithmeticException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("Invalid message", e);
        }
    }

    /**
     * 显式兼容 Data、DigestedData 的 BER 不定长 SEQUENCE 和 [0] 外层。禁止对签名或鉴别消息做此转换，返回值总是规范 DER。
     *
     * @param input 待解析字节串
     * @return 构造或解析后的消息
     */
    public static GmMessage parseBer(byte[] input) {
        GmMessage message = parse(encode(read(input, true)));
        require(message.type == MessageType.DATA || message.type == MessageType.DIGESTED_DATA, "BER type");
        return message;
    }

    static GmMessage wrap(Profile profile, MessageType type, ASN1Encodable body) {
        return parse(new GmMessage(profile, type, body).encoded());
    }

    private void validate() {
        switch (type) {
            case DATA:
                bytes(body);
                break;
            case DIGESTED_DATA:
                ASN1Sequence digest = sequence(body, 4, 4);
                require(number(digest.getObjectAt(0)) == profile.digestVersion(), "DigestedData version");
                checkDigestAlgorithm(digest.getObjectAt(1));
                content();
                require(bytes(digest.getObjectAt(3)).length == 32, "SM3 digest");
                break;
            case KEY_AGREEMENT_INFO:
                AgreementInfo.from(this);
                break;
            case SIGNED_DATA:
                Signatures.validate(this);
                break;
            default:
                Envelopes.validate(this);
        }
    }

    static void checkDigestAlgorithm(ASN1Encodable field) {
        String digest = algorithmId(field);
        require(GmOids.SM3_256.equals(digest) || GmOids.SM3.equals(digest), "SM3 identifier");
    }

    static ASN1Sequence encapsulate(Profile profile, byte[] content, boolean detached) {
        Objects.requireNonNull(content, "content");
        ASN1Encodable data = oid(profile.oid(MessageType.DATA));
        return detached ? seq(data) : seq(data, explicit(0, octets(content)));
    }

    ASN1Sequence fields() { return ASN1Sequence.getInstance(body); }

    /**
     * 识别 SM2 或 SM9 消息协议。
     *
     * @return 所属国标。
     */
    public Profile profile() { return profile; }

    /**
     * 读取内容类型标识。
     *
     * @return 外层消息类型。
     */
    public MessageType type() { return type; }

    /**
     * 按 DER 规则序列化。
     *
     * @return 规范 DER，返回独立副本。
     */
    public byte[] encoded() {
        return encode(seq(oid(profile.oid(type)), explicit(0, body)));
    }

    /**
     * 提取未经验证的内容。
     *
     * @return 返回 Data、SignedData 或 DigestedData 中的原始内容。分离内容时返回 null。
     */
    public byte[] content() {
        if (type == MessageType.DATA) return bytes(body);
        require(type == MessageType.SIGNED_DATA || type == MessageType.DIGESTED_DATA, "content message");
        ASN1Sequence inner = sequence(fields().getObjectAt(2), 1, 2);
        require(oid(inner.getObjectAt(0)).equals(profile.oid(MessageType.DATA)), "eContentType");
        return inner.size() == 1 ? null : bytes(unwrap(inner.getObjectAt(1), 0));
    }

    byte[] resolveContent(byte[] detached) {
        byte[] embedded = content();
        require((embedded == null) != (detached == null), "detached content");
        return embedded == null ? detached.clone() : embedded;
    }

    /**
     * 检查摘要，内嵌内容传 null。摘要校验不提供身份认证。
     *
     * @param detached 分离的原始内容，内嵌消息传 null
     * @return 校验通过时返回 true
     */
    public boolean verifyDigest(byte[] detached) {
        require(type == MessageType.DIGESTED_DATA, "DigestedData");
        return MessageDigest.isEqual(sm3(resolveContent(detached)), bytes(fields().getObjectAt(3)));
    }
}
