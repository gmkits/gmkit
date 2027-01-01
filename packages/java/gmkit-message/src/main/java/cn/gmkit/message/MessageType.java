package cn.gmkit.message;

/** 两份标准表 1 中定义的 ContentInfo 类型。 */
public enum MessageType {
    DATA(1, 1),
    SIGNED_DATA(2, 2),
    ENVELOPED_DATA(3, 3),
    SIGNED_AND_ENVELOPED_DATA(4, 4),
    ENCRYPTED_DATA(5, 5),
    KEY_AGREEMENT_INFO(6, 6),
    DIGESTED_DATA(10, 7),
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
