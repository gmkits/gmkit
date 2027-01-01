package cn.gmkit.message;

/** 国标消息协议。 */
public enum Profile {
    /** GB/T 35275—2026。 */
    SM2(2),
    /** GB/T 47471—2026。 */
    SM9(4);

    private final String root;

    Profile(int arc) {
        root = "1.2.156.10197.6.1.4." + arc + ".";
    }

    /**
     * 消息类型标识符，独立于算法和设备标识。
     *
     * @param type 消息类型
     * @return 消息类型 OID
     */
    public String oid(MessageType type) {
        return root + (this == SM2 ? type.sm2Arc : type.sm9Arc);
    }

    int digestVersion() {
        return this == SM2 ? 1 : 2;
    }
}
