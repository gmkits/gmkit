package cn.gmkit.message;

import java.math.BigInteger;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.Arrays;
import java.util.Objects;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.util.encoders.Hex;

import cn.gmkit.sm2.SM2;

import static cn.gmkit.message.Der.*;

/** SM2 颁发者和证书序列号，或 GM/T 0090 的 SM9 标识。解析不验证信任和有效期。 */
public final class MessageIdentity {
    private static final DateTimeFormatter UTC = DateTimeFormatter.ofPattern("uuuuMMddHHmmss'Z'")
            .withResolverStyle(ResolverStyle.STRICT);
    private final Profile profile;
    private final ASN1Sequence value;
    private final byte[] identityData;

    private MessageIdentity(Profile profile, ASN1Sequence value, byte[] identityData) {
        this.profile = Objects.requireNonNull(profile, "profile");
        this.value = value;
        this.identityData = identityData;
    }

    /**
     * 使用 DER Name 和正整数证书序列号构造颁发者标识。
     *
     * @param issuerNameDer 颁发者 Name 的 DER
     * @param serial 证书正序列号
     * @return 已校验结构的标识
     */
    public static MessageIdentity sm2(byte[] issuerNameDer, BigInteger serial) {
        return from(Profile.SM2, seq(read(issuerNameDer), new ASN1Integer(serial)));
    }

    /**
     * 从证书中提取颁发者和序列号，不执行证书链验证。
     *
     * @param certificateDer X.509 证书 DER
     * @return 已校验结构的标识
     */
    public static MessageIdentity fromCertificate(byte[] certificateDer) {
        Certificate certificate = Certificate.getInstance(read(certificateDer));
        require(certificate.getSignatureAlgorithm().equals(certificate.getTBSCertificate().getSignature()),
                "certificate signature algorithm");
        require(bits(certificate.getSignature()).length > 0, "certificate signature");
        SubjectPublicKeyInfo spki = certificate.getSubjectPublicKeyInfo();
        require(X9ObjectIdentifiers.id_ecPublicKey.equals(spki.getAlgorithm().getAlgorithm())
                && oid(GmOids.SM2).equals(spki.getAlgorithm().getParameters()), "SM2 named curve");
        byte[] point = bits(spki.getPublicKeyData());
        require((point.length == 65 && point[0] == 4) || (point.length == 33 && (point[0] == 2 || point[0] == 3)),
                "certificate SM2 point");
        new SM2().compressPublicKey(Hex.toHexString(point));
        return sm2(encode(certificate.getIssuer()), certificate.getSerialNumber().getValue());
    }

    /**
     * 使用原始标识字节和 UTC 起始时间（yyyyMMddHHmmssZ）构造无截止日期的 SM9 标识。
     *
     * @param id 原始用户标识字节
     * @param validStartUtc UTC 起始时间，精确到秒
     * @return 已校验结构的标识
     */
    public static MessageIdentity sm9(byte[] id, String validStartUtc) {
        return from(Profile.SM9, seq(oid(GmOids.SM9), new DERUTF8String("SM9"), octets(id),
                new ASN1GeneralizedTime(validStartUtc)));
    }

    /**
     * 读取完整标识，包括可选序列号、有效期和扩展。
     *
     * @param profile 消息所属协议
     * @param der 完整 DER 编码
     * @return 已校验结构的标识
     */
    public static MessageIdentity parse(Profile profile, byte[] der) {
        return from(profile, read(der));
    }

    static MessageIdentity from(Profile profile, ASN1Encodable subject) {
        if (profile == Profile.SM2) {
            ASN1Sequence s = sequence(subject, 2, 2);
            for (ASN1Encodable rdn : ASN1Sequence.getInstance(s.getObjectAt(0))) {
                for (ASN1Encodable attr : set(rdn)) oid(sequence(attr, 2, 2).getObjectAt(0));
            }
            BigInteger serial = ASN1Integer.getInstance(s.getObjectAt(1)).getValue();
            require(serial.signum() > 0 && serial.toByteArray().length <= 20, "certificate serial");
            return new MessageIdentity(profile, s, null);
        }
        ASN1Sequence s = sequence(subject, 4, 7);
        require(GmOids.SM9.equals(oid(s.getObjectAt(0))), "identity type");
        require("SM9".equals(ASN1UTF8String.getInstance(s.getObjectAt(1)).getString()), "identity alias");
        byte[] id = bytes(s.getObjectAt(2));
        require(id.length != 0, "empty identityData");
        int i = 3;
        if (tagged(s.getObjectAt(i), 0)) {
            require(ASN1Integer.getInstance(unwrap(s.getObjectAt(i++), 0)).getValue().signum() >= 0, "serial");
        }
        require(i < s.size(), "validStart");
        LocalDateTime start = time(s.getObjectAt(i++));
        if (i < s.size() && tagged(s.getObjectAt(i), 1)) {
            require(!time(unwrap(s.getObjectAt(i++), 1)).isBefore(start), "validEnd");
        }
        if (i < s.size()) bytes(unwrap(s.getObjectAt(i++), 2));
        require(i == s.size(), "Identifier fields");
        return new MessageIdentity(profile, s, id);
    }

    private static LocalDateTime time(ASN1Encodable value) {
        String timestamp = ASN1GeneralizedTime.getInstance(value).getTimeString();
        require(timestamp.length() == 15, "UTC time");
        try {
            return LocalDateTime.parse(timestamp, UTC);
        } catch (java.time.DateTimeException e) {
            throw new IllegalArgumentException("Invalid UTC time", e);
        }
    }

    ASN1Sequence value() { return value; }

    /**
     * 识别 SM2 或 SM9 消息协议。
     *
     * @return 标识所属协议。
     */
    public Profile profile() { return profile; }

    /**
     * 直接读取标识中的二进制数据。
     *
     * @return 用于 SM9 密码运算的原始标识字节副本
     * @throws IllegalStateException 当前是没有 identityData 字段的 SM2 证书标识
     */
    public byte[] identityData() {
        if (identityData == null) throw new IllegalStateException("SM2 has no identityData");
        return identityData.clone();
    }

    /**
     * 按 DER 规则序列化。
     *
     * @return 传输使用的完整 ASN.1 结构。
     */
    public byte[] encoded() { return encode(value); }

    /**
     * 比较协议和完整标识的 DER 编码。SM9 的有效期和扩展字段也参与比较。
     *
     * @param other 待比较的对象
     * @return 仅当协议和编码均相同时返回 true
     */
    @Override
    public boolean equals(Object other) {
        if (!(other instanceof MessageIdentity)) return false;
        MessageIdentity that = (MessageIdentity) other;
        return profile == that.profile && Arrays.equals(encoded(), that.encoded());
    }

    /**
     * 按协议和完整标识的 DER 编码计算散列值。
     *
     * @return 与 {@link #equals(Object)} 一致的散列值
     */
    @Override
    public int hashCode() {
        return 31 * profile.hashCode() + Arrays.hashCode(encoded());
    }
}
