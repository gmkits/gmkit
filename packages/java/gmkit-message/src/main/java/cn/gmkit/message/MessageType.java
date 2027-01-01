package cn.gmkit.message;

/** 两份标准表 1 中定义的 ContentInfo 类型。 */
public enum MessageType {
    /** 八位字节串。 */
    DATA(1, 1),
    /** 签名数据。 */
    SIGNED_DATA(2, 2),
    /** 数字信封。 */
    ENVELOPED_DATA(3, 3),
    /** 签名及数字信封。 */
    SIGNED_AND_ENVELOPED_DATA(4, 4),
    /** 加密数据。 */
    ENCRYPTED_DATA(5, 5),
    /** 密钥协商。 */
    KEY_AGREEMENT_INFO(6, 6),
    /** 摘要数据。 */
    DIGESTED_DATA(10, 7),
    /** 鉴别数字信封。 */
    AUTH_ENVELOPED_DATA(11, 8);

    final int sm2Arc;
    final int sm9Arc;

    MessageType(int sm2Arc, int sm9Arc) {
        this.sm2Arc = sm2Arc;
        this.sm9Arc = sm9Arc;
    }

    static MessageType resolve(Profile profile, String oid) {
        for (MessageType type : values()) {
            if (profile.oid(type).equals(oid)) return type;
        }
        throw new IllegalArgumentException("Unexpected content type");
    }
}
