package cn.gmkit.message;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

import cn.gmkit.sm2.SM2Signatures;
import cn.gmkit.sm9.SM9KeyPackage;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;

import static cn.gmkit.message.Der.*;

/** SignedData 与 SignedAndEnvelopedData 共用的签名规则。 */
public final class Signatures {
    private static final String MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

    private Signatures() {}

    /**
     * 同一份内容由一个或多个签名者分别签名，每个签名者标识只能出现一次。
     *
     * @param content 原始内容字节
     * @param detached 是否省略消息中的内容字节
     * @param signedAttrs 是否加入签名摘要属性
     * @param signers 同一协议下的签名者集合
     * @return 构造或解析后的消息
     */
    public static GmMessage sign(byte[] content, boolean detached, boolean signedAttrs, Signer... signers) {
        require(signers.length > 0 && signers.length <= 256, "signer count");
        Profile profile = signers[0].identity.profile();
        byte[] snapshot = content.clone();
        return GmMessage.wrap(profile, MessageType.SIGNED_DATA, seq(integer(profile.digestVersion()),
                algorithms(), GmMessage.encapsulate(profile, snapshot, detached),
                signerSet(profile, snapshot, signedAttrs, signers)));
    }

    static ASN1Set signerSet(Profile profile, byte[] input, boolean signedAttrs, Signer[] signers) {
        require(signers.length > 0 && signers.length <= 256, "signer count");
        Signer[] expected = signers.clone();
        Set<MessageIdentity> seen = new HashSet<>();
        long size = 0;
        for (Signer signer : expected) {
            require(signer.identity.profile() == profile && seen.add(signer.identity), "signer identity");
            size += signer.identity.encoded().length;
            require(size <= MAX_BYTES, "signer list size");
        }
        // 本次签发的 messageDigest 属性相同，每位签名者仍独立签名。
        ASN1Set attrs = signedAttrs
                ? new DERSet(seq(oid(MESSAGE_DIGEST), new DERSet(octets(sm3(input))))) : null;
        byte[] target = attrs == null ? input : encode(attrs);
        ASN1EncodableVector infos = new ASN1EncodableVector();
        for (Signer signer : expected) {
            infos.add(info(signer, target, attrs));
        }
        return new DERSet(infos);
    }

    static ASN1Set algorithms() {
        return new DERSet(algorithm(GmOids.SM3_256));
    }

    private static String algorithmFor(Profile profile) {
        return profile == Profile.SM2 ? GmOids.SM2_SIGNATURE : GmOids.SM9_SIGNATURE;
    }

    private static ASN1Sequence info(Signer signer, byte[] target, ASN1Set attrs) {
        Profile profile = signer.identity.profile();
        ASN1EncodableVector fields = new ASN1EncodableVector();
        fields.add(integer(2));
        fields.add(signer.identity.value());
        fields.add(algorithm(GmOids.SM3_256));
        if (attrs != null) {
            fields.add(implicit(0, attrs));
        }
        fields.add(algorithm(algorithmFor(profile)));
        byte[] signature = signer.sign.apply(target);
        fields.add(profile == Profile.SM2 ? octets(signature) : read(signature));
        return new DERSequence(fields);
    }

    static void validate(GmMessage message) {
        ASN1Sequence s = sequence(message.fields(), 4, 6);
        require(number(s.getObjectAt(0)) == message.profile().digestVersion(), "SignedData version");
        message.content();
        validateSigners(message);
    }

    private static int materialsStart(GmMessage message) {
        if (message.type() == MessageType.SIGNED_DATA) return 3;
        require(message.type() == MessageType.SIGNED_AND_ENVELOPED_DATA, "signed message type");
        return 4;
    }

    static void validateSigners(GmMessage message) {
        ASN1Sequence s = message.fields();
        int i = materialsStart(message);
        // Both layouts put the digest set and content field before the optional material.
        ASN1Set algorithms = set(s.getObjectAt(i - 2));
        require(algorithms.size() == 1, "digestAlgorithms");
        GmMessage.checkDigestAlgorithm(algorithms.getObjectAt(0));
        // Preserve external trust material without using it as an implicit trust anchor.
        for (int tag = 0; tag <= 1; tag++) {
            if (i < s.size() - 1 && tagged(s.getObjectAt(i), tag)) {
                for (ASN1Encodable item : implicitSet(s.getObjectAt(i++), tag)) {
                    require(ASN1Sequence.getInstance(item).size() > 0, "empty material entry");
                }
            }
        }
        require(i + 1 == s.size(), "signerInfos position");
        Set<MessageIdentity> seen = new HashSet<>();
        for (ASN1Encodable info : set(s.getObjectAt(i))) {
            Fields fields = new Fields(message.profile(), info);
            require(seen.add(fields.identity), "duplicate signer");
        }
    }

    /**
     * 按线上 signerInfos 的 DER 顺序读取声明的签名人。此操作不验证签名或身份。
     *
     * @param message 已解析的 SignedData 或 SignedAndEnvelopedData
     * @return 不可修改的签名人标识列表
     */
    public static List<MessageIdentity> signerIdentities(GmMessage message) {
        materialsStart(message);
        ASN1Sequence s = message.fields();
        ASN1Set infos = set(s.getObjectAt(s.size() - 1));
        List<MessageIdentity> ids = new ArrayList<>(infos.size());
        for (ASN1Encodable info : infos) {
            ids.add(MessageIdentity.from(message.profile(), ASN1Sequence.getInstance(info).getObjectAt(1)));
        }
        return Collections.unmodifiableList(ids);
    }

    /**
     * 读取未经信任验证的凭据集合。调用方需独立验证每项凭据及其与签名人的关联。
     *
     * @param message 已解析的 SignedData 或 SignedAndEnvelopedData
     * @return 完整的 [0] IMPLICIT DER 副本，缺省返回 {@code null}
     */
    public static byte[] credentials(GmMessage message) {
        return material(message, 0);
    }

    /**
     * 读取未经信任验证的吊销集合。
     *
     * @param message 已解析的 SignedData 或 SignedAndEnvelopedData
     * @return 完整的 [1] IMPLICIT DER 副本，缺省返回 {@code null}
     */
    public static byte[] revocations(GmMessage message) {
        return material(message, 1);
    }

    private static byte[] material(GmMessage message, int tag) {
        int start = materialsStart(message);
        ASN1Sequence s = message.fields();
        for (int i = start; i < s.size() - 1; i++) {
            if (tagged(s.getObjectAt(i), tag)) return encode(s.getObjectAt(i));
        }
        return null;
    }

    /**
     * 替换两个可选集合，保留已签内容及全部签名字段。传 {@code null} 删除对应字段。
     * 每个集合须按 DER 排序且至少包含一项非空 SEQUENCE。仅检查编码结构，不建立信任。
     *
     * @param message 已解析的 SignedData 或 SignedAndEnvelopedData
     * @param credentials 完整的 [0] IMPLICIT 凭据集合 DER 或 {@code null}
     * @param revocations 完整的 [1] IMPLICIT 吊销集合 DER 或 {@code null}
     * @return 重新进行完整结构校验的新消息
     */
    public static GmMessage withMaterials(GmMessage message, byte[] credentials, byte[] revocations) {
        int start = materialsStart(message);
        ASN1Sequence s = message.fields();
        ASN1EncodableVector fields = new ASN1EncodableVector();
        for (int i = 0; i < start; i++) fields.add(s.getObjectAt(i));
        if (credentials != null) fields.add(readMaterial(credentials, 0));
        if (revocations != null) fields.add(readMaterial(revocations, 1));
        fields.add(s.getObjectAt(s.size() - 1));
        return GmMessage.wrap(message.profile(), message.type(), new DERSequence(fields));
    }

    private static ASN1Encodable readMaterial(byte[] der, int tag) {
        ASN1Encodable field = read(der);
        require(tagged(field, tag), "material tag");
        return field;
    }

    /** SignedData 的密码学签名与应用信任策略的联合结果。 */
    public enum VerificationResult {
        /** 签名无效或签名人集合不匹配，未调用信任策略。 */
        INVALID_SIGNATURE,
        /** 全部签名有效，但应用信任策略拒绝了消息。 */
        UNTRUSTED,
        /** 全部签名有效且应用信任策略接受了消息。 */
        TRUSTED
    }

    /**
     * 先按 {@link #verifyAll} 校验全部预期签名，成功后调用一次应用提供的策略。
     * 策略负责检查签名人、凭据、有效期及吊销状态等，策略抛出的异常直接传给调用方。
     *
     * @param message 已解析的 SignedData
     * @param detached 分离的原始内容，内嵌消息传 {@code null}
     * @param policy 应用信任策略，接收原消息，返回 true 表示接受
     * @param verifiers 预期签名者的完整集合，顺序不限
     * @return 签名和信任策略的联合结果
     */
    public static VerificationResult verifyWithPolicy(GmMessage message, byte[] detached,
                                                      Predicate<GmMessage> policy, Verifier... verifiers) {
        Objects.requireNonNull(policy, "policy");
        if (!verifyAll(message, detached, verifiers)) return VerificationResult.INVALID_SIGNATURE;
        return policy.test(message) ? VerificationResult.TRUSTED : VerificationResult.UNTRUSTED;
    }

    /**
     * 验证全部签名且签名者集合必须与预期相同。顺序无关，拒绝缺项、额外项或重复身份。
     *
     * @param message 已解析消息
     * @param detached 分离的原始内容，内嵌消息传 null
     * @param verifiers 预期签名者的完整集合，顺序不限
     * @return 校验通过时返回 true
     */
    public static boolean verifyAll(GmMessage message, byte[] detached, Verifier... verifiers) {
        require(message.type() == MessageType.SIGNED_DATA, "SignedData");
        return verify(message, verifiers, message.resolveContent(detached));
    }

    static boolean verify(GmMessage message, Verifier[] verifiers, byte[] input) {
        ASN1Sequence s = message.fields();
        ASN1Set infos = set(s.getObjectAt(s.size() - 1));
        if (verifiers.length != infos.size()) return false;
        Map<MessageIdentity, Verifier> expected = new HashMap<>();
        for (Verifier verifier : verifiers) {
            if (expected.put(verifier.identity, verifier) != null) return false;
        }
        byte[] digest = null;
        for (ASN1Encodable value : infos) {
            Fields fields = new Fields(message.profile(), value);
            Verifier verifier = expected.remove(fields.identity);
            if (verifier == null) return false;
            byte[] target = input;
            if (fields.signedAttrs != null) {
                if (digest == null) digest = sm3(input);
                if (!MessageDigest.isEqual(digest, fields.digest)) return false;
                target = encode(fields.signedAttrs);
            }
            if (!verifier.verify.test(target, fields.signature)) return false;
        }
        return expected.isEmpty();
    }

    private static final class Fields {
        final MessageIdentity identity;
        final ASN1Set signedAttrs;
        final byte[] digest;
        final byte[] signature;

        Fields(Profile profile, ASN1Encodable info) {
            ASN1Sequence s = sequence(info, 5, 7);
            require(number(s.getObjectAt(0)) == 2, "SignerInfo version");
            identity = MessageIdentity.from(profile, s.getObjectAt(1));
            GmMessage.checkDigestAlgorithm(s.getObjectAt(2));
            int i = 3;
            if (tagged(s.getObjectAt(i), 0)) {
                signedAttrs = attributes(implicitSet(s.getObjectAt(i++), 0));
                digest = digestAttribute(signedAttrs);
            } else {
                signedAttrs = null;
                digest = null;
            }
            require(algorithmId(s.getObjectAt(i++)).equals(algorithmFor(profile)), "signature algorithm");
            if (profile == Profile.SM2) {
                signature = bytes(s.getObjectAt(i++));
                SM2Signatures.derToRaw(signature);
            } else {
                ASN1Sequence sm9 = sequence(s.getObjectAt(i++), 2, 2);
                require(bytes(sm9.getObjectAt(0)).length == 32, "SM9 H");
                SM9KeyPackage.toDer(bits(sm9.getObjectAt(1)));
                signature = encode(sm9);
            }
            if (i < s.size()) attributes(implicitSet(s.getObjectAt(i++), 1));
            require(i == s.size(), "SignerInfo fields");
        }
    }

    private static byte[] digestAttribute(ASN1Set attrs) {
        for (ASN1Encodable attr : attrs) {
            ASN1Sequence pair = ASN1Sequence.getInstance(attr);
            if (MESSAGE_DIGEST.equals(oid(pair.getObjectAt(0)))) {
                ASN1Set values = set(pair.getObjectAt(1));
                require(values.size() == 1, "messageDigest count");
                byte[] digest = bytes(values.getObjectAt(0));
                require(digest.length == 32, "messageDigest length");
                return digest;
            }
        }
        throw new IllegalArgumentException("Missing messageDigest");
    }
}
