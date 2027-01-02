package cn.gmkit.message;

import cn.gmkit.sm2.SM2;
import cn.gmkit.sm9.SM9KeyPackage;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.util.encoders.Hex;

import static cn.gmkit.message.Der.*;

/** 密钥协商参数的传输格式。上层负责证书信任、有效期以及密钥确认。 */
public final class AgreementInfo {
    private final byte[] point;
    private final byte[] certificate;
    private final byte[] userId;
    private final MessageIdentity initiator;
    private final MessageIdentity responder;
    private final int hid;

    private AgreementInfo(byte[] point, byte[] certificate, byte[] userId,
                          MessageIdentity initiator, MessageIdentity responder, int hid) {
        this.point = point;
        this.certificate = certificate;
        this.userId = userId;
        this.initiator = initiator;
        this.responder = responder;
        this.hid = hid;
    }

    /**
     * 封装 SM2 临时 SEC1 点、用户证书及 ID。
     * <p>
     * 报文层按标准 OCTET STRING 承载原始 {@code id}；若后续送入 SM2 密钥协商（{@code ZA}/{@code ZB} 计算），
     * 协议层要求 {@code id.length < 8192} 字节（双字节比特长度 {@code ENTL} 上限）。
     *
     * @param point 临时公钥原始点
     * @param certificateDer X.509 证书 DER
     * @param id 原始用户标识字节
     * @return 构造或解析后的消息
     */
    public static GmMessage sm2(byte[] point, byte[] certificateDer, byte[] id) {
        return GmMessage.wrap(Profile.SM2, MessageType.KEY_AGREEMENT_INFO,
                seq(integer(1), new DERBitString(point), read(certificateDer), octets(id)));
    }

    /**
     * 封装 SM9 临时点及双方标识。hid 为 3 时按 DER 规则省略。
     *
     * @param point 临时公钥原始点
     * @param a 协商发起方标识
     * @param b 协商响应方标识
     * @param hid 协议约定的单字节函数识别符
     * @return 构造或解析后的消息
     */
    public static GmMessage sm9(byte[] point, MessageIdentity a, MessageIdentity b, int hid) {
        require(hid >= 0 && hid <= 255, "hid");
        require(a.profile() == Profile.SM9 && b.profile() == Profile.SM9, "SM9 parties");
        DERBitString temp = new DERBitString(point);
        return GmMessage.wrap(Profile.SM9, MessageType.KEY_AGREEMENT_INFO, hid == 3
                ? seq(integer(2), temp, octets(a.encoded()), octets(b.encoded()))
                : seq(integer(2), temp, octets(a.encoded()), octets(b.encoded()), octets(new byte[]{(byte) hid})));
    }

    /**
     * 从已解析消息获取参数，不执行密钥派生。
     *
     * @param msg 已解析协商消息
     * @return 协商参数
     */
    public static AgreementInfo from(GmMessage msg) {
        require(msg.type() == MessageType.KEY_AGREEMENT_INFO, "KeyAgreementInfo");
        ASN1Sequence s = sequence(msg.fields(), 4, msg.profile() == Profile.SM2 ? 4 : 5);
        require(number(s.getObjectAt(0)) == (msg.profile() == Profile.SM2 ? 1 : 2), "agreement version");
        byte[] point = bits(s.getObjectAt(1));
        if (msg.profile() == Profile.SM2) {
            require((point.length == 65 && point[0] == 4)
                    || (point.length == 33 && (point[0] == 2 || point[0] == 3)), "SM2 point");
            new SM2().compressPublicKey(Hex.toHexString(point));
            byte[] certificate = encode(s.getObjectAt(2));
            MessageIdentity.fromCertificate(certificate);
            return new AgreementInfo(point, certificate, bytes(s.getObjectAt(3)), null, null, -1);
        }
        SM9KeyPackage.toDer(point);
        int hid = 3;
        if (s.size() == 5) {
            byte[] raw = bytes(s.getObjectAt(4));
            require(raw.length == 1 && raw[0] != 3, "hid");
            hid = raw[0] & 255;
        }
        return new AgreementInfo(point, null, null, MessageIdentity.parse(Profile.SM9, bytes(s.getObjectAt(2))),
                MessageIdentity.parse(Profile.SM9, bytes(s.getObjectAt(3))), hid);
    }

    /**
     * 获取对端传输的临时公钥。
     *
     * @return 临时公钥原始点。
     */
    public byte[] point() { return point.clone(); }
    /**
     * 获取协商参与方证书。
     *
     * @return SM2 证书 DER，SM9 返回 null。
     */
    public byte[] certificate() { return certificate == null ? null : certificate.clone(); }
    /**
     * 读取用户标识。
     *
     * @return SM2 用户 ID，SM9 返回 null。
     */
    public byte[] userId() { return userId == null ? null : userId.clone(); }
    /**
     * 读取协商发起方。
     *
     * @return SM9 发起方，SM2 返回 null。
     */
    public MessageIdentity initiator() { return initiator; }
    /**
     * 读取协商响应方。
     *
     * @return SM9 响应方，SM2 返回 null。
     */
    public MessageIdentity responder() { return responder; }
    /**
     * 读取私钥生成函数识别符。
     *
     * @return SM9 hid，SM2 返回 -1。
     */
    public int hid() { return hid; }
}
