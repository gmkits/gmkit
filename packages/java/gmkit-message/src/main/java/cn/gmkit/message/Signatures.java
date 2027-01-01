package cn.gmkit.message;

import java.security.MessageDigest;
import java.util.HashSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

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
        Set<MessageIdentity> seen = new HashSet<>();
        long size = 0;
        ASN1EncodableVector infos = new ASN1EncodableVector();
        for (Signer signer : signers) {
            require(signer.identity.profile() == profile && seen.add(signer.identity), "signer identity");
            size += signer.identity.encoded().length;
            require(size <= MAX_BYTES, "signer list size");
            infos.add(info(signer, input, signedAttrs));
        }
        return new DERSet(infos);
    }

    static ASN1Set algorithms() {
        return new DERSet(algorithm(GmOids.SM3_256));
    }

    private static String algorithmFor(Profile profile) {
        return profile == Profile.SM2 ? GmOids.SM2_SIGNATURE : GmOids.SM9_SIGNATURE;
    }

    private static ASN1Sequence info(Signer signer, byte[] input, boolean signedAttrs) {
        Profile profile = signer.identity.profile();
        ASN1EncodableVector fields = new ASN1EncodableVector();
        fields.add(integer(2));
        fields.add(signer.identity.value());
        fields.add(algorithm(GmOids.SM3_256));
        if (signedAttrs) {
            ASN1Set attrs = new DERSet(seq(oid(MESSAGE_DIGEST), new DERSet(octets(sm3(input)))));
            fields.add(implicit(0, attrs));
            input = encode(attrs);
        }
        fields.add(algorithm(algorithmFor(profile)));
        byte[] signature = signer.sign.apply(input);
        fields.add(profile == Profile.SM2 ? octets(signature) : read(signature));
        return new DERSequence(fields);
    }

    static void validate(GmMessage message) {
        ASN1Sequence s = sequence(message.fields(), 4, 6);
        require(number(s.getObjectAt(0)) == message.profile().digestVersion(), "SignedData version");
        message.content();
        validateSigners(message, 1, 3);
    }

    static void validateSigners(GmMessage message, int digestIndex, int optionalStart) {
        ASN1Sequence s = message.fields();
        ASN1Set algorithms = set(s.getObjectAt(digestIndex));
        require(algorithms.size() == 1, "digestAlgorithms");
        GmMessage.checkDigestAlgorithm(algorithms.getObjectAt(0));
        int i = optionalStart;
        // Preserve external trust material without using it as an implicit trust anchor.
        for (int tag = 0; tag <= 1; tag++) {
            if (i < s.size() - 1 && tagged(s.getObjectAt(i), tag)) {
                for (ASN1Encodable item : implicitSet(s.getObjectAt(i++), tag)) {
                    ASN1Sequence.getInstance(item);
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
