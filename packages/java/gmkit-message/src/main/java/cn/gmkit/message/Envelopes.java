package cn.gmkit.message;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.sm4.SM4;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm9.SM9DecryptOptions;
import cn.gmkit.sm9.SM9EncKey;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9EncryptOptions;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERSequence;

import static cn.gmkit.message.Der.*;

/**
 * 国标加密消息与数字信封。默认推荐鉴别信封。
 * 普通 CBC 数字信封和对称 EncryptedData 需要上层另行保证完整性。
 * 解密和开封仅支持无共享信息且密文内嵌的 Data。其他内容可用 {@link EncryptedContentInfo#from(GmMessage)} 读取。
 */
public final class Envelopes {
    private static final SecureRandom RANDOM = new SecureRandom();

    private Envelopes() {}

    private static byte[] nonce(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static ASN1Sequence cbc(Profile profile, byte[] key, byte[] plaintext) {
        byte[] iv = nonce(16);
        SM4CipherResult result = new SM4().encrypt(key, plaintext,
                EncryptedContentInfo.options(SM4CipherMode.CBC, iv, null, 0, null));
        return EncryptedContentInfo.data(profile, seq(oid(GmOids.SM4_CBC), octets(iv)), result.ciphertext());
    }

    /**
     * 使用调用方持有的 SM4 密钥生成 EncryptedData，采用 CBC 和 PKCS#7。
     *
     * @param profile 消息所属协议
     * @param key 16 字节 SM4 密钥
     * @param plaintext 待加密的明文
     * @return 构造或解析后的消息
     */
    public static GmMessage encrypt(Profile profile, byte[] key, byte[] plaintext) {
        require(plaintext.length <= MAX_BYTES, "plaintext");
        return GmMessage.wrap(profile, MessageType.ENCRYPTED_DATA, seq(integer(2), cbc(profile, key, plaintext)));
    }

    private static EncryptedContentInfo encryptedData(GmMessage message) {
        require(message.type() == MessageType.ENCRYPTED_DATA, "EncryptedData");
        EncryptedContentInfo content = parts(message).content;
        content.requireAttachedData();
        return content;
    }

    /**
     * 解密对称 EncryptedData。仅接受无共享信息且密文内嵌的 Data。
     *
     * @param message 已解析消息
     * @param key 16 字节 SM4 密钥
     * @return 明文副本
     */
    public static byte[] decrypt(GmMessage message, byte[] key) {
        return encryptedData(message).decrypt(key, null, null);
    }

    /**
     * 使用 SM9 IBE 直接加密消息，采用 XOR 和标准 SM3 认证。
     *
     * @param master 可信 SM9 主公钥
     * @param id 用户标识
     * @param plaintext 待加密的明文
     * @return 构造或解析后的消息
     */
    public static GmMessage encryptSm9(SM9EncMasterKey master, MessageIdentity id, byte[] plaintext) {
        byte[] cipher = master.encryptForId(plaintext, id.identityData(), SM9EncryptOptions.defaults());
        ASN1Sequence info = EncryptedContentInfo.data(Profile.SM9, algorithm(GmOids.SM9_XOR), cipher);
        return GmMessage.wrap(Profile.SM9, MessageType.ENCRYPTED_DATA, seq(integer(2), info));
    }

    /**
     * 解密 SM9 IBE EncryptedData。仅接受无共享信息且密文内嵌的 Data。
     *
     * @param message 已解析消息
     * @param key SM9 用户解密私钥
     * @return 明文副本
     */
    public static byte[] decryptSm9(GmMessage message, SM9EncKey key) {
        EncryptedContentInfo content = encryptedData(message);
        require(GmOids.SM9_XOR.equals(content.algorithm()), "SM9 EncryptedData");
        return key.decrypt(content.ciphertext(), SM9DecryptOptions.defaults());
    }

    /**
     * 使用随机生成的 SM4 密钥和 IV 构造 CBC 数字信封。
     *
     * @param data 原始内容字节
     * @param recipients 一个或多个接收者，直接 KEM 限一个
     * @return 构造或解析后的消息
     */
    public static GmMessage seal(byte[] data, Recipient... recipients) {
        return create(data, recipients, (profile, infos, key, plaintext) ->
                GmMessage.wrap(profile, MessageType.ENVELOPED_DATA,
                        seq(integer(2), infos, cbc(profile, key, plaintext))));
    }

    /**
     * 构造鉴别数字信封。每次生成 12 字节 nonce 和 16 字节标签。authAttrsDer 为完整的 DER SET OF Attribute，缺省时传 null。
     *
     * @param mode SM4 的 GCM 或 CCM 模式
     * @param authAttrsDer 鉴别属性 SET 的 DER，缺省传 null
     * @param data 原始内容字节
     * @param recipients 一个或多个接收者，直接 KEM 限一个
     * @return 构造或解析后的消息
     */
    public static GmMessage authenticate(SM4CipherMode mode, byte[] authAttrsDer, byte[] data,
                                         Recipient... recipients) {
        require(mode == SM4CipherMode.GCM || mode == SM4CipherMode.CCM, "AEAD mode");
        if (mode == SM4CipherMode.CCM) {
            require(data.length <= 0xFF_FFFF, "CCM plaintext length");
        }
        ASN1Set attrs = authAttrsDer == null ? null : attributes(set(read(authAttrsDer)));
        return create(data, recipients, (profile, infos, key, plaintext) -> {
            byte[] iv = nonce(12);
            SM4CipherResult result = new SM4().encrypt(key, plaintext,
                    EncryptedContentInfo.options(mode, iv, attrs == null ? null : encode(attrs), 16, null));
            String oid = mode == SM4CipherMode.GCM ? GmOids.SM4_GCM : GmOids.SM4_CCM;
            ASN1Sequence alg = seq(oid(oid), seq(octets(iv), integer(16)));
            ASN1EncodableVector body = new ASN1EncodableVector();
            body.add(integer(profile == Profile.SM2 ? 1 : 2));
            body.add(infos);
            body.add(EncryptedContentInfo.data(profile, alg, result.ciphertext()));
            if (attrs != null) body.add(implicit(0, attrs));
            body.add(octets(result.tag()));
            return GmMessage.wrap(profile, MessageType.AUTH_ENVELOPED_DATA, new DERSequence(body));
        });
    }

    /**
     * 构造签封。版本 1 对明文签名，SM9 版本 2 对接收者集合和加密信息的 DER 拼接签名。
     *
     * @param signer 本地签名者
     * @param version SM2 使用 1，SM9 使用 1 或 2
     * @param signedAttrs 是否加入签名摘要属性
     * @param data 原始内容字节
     * @param recipients 一个或多个接收者，直接 KEM 限一个
     * @return 构造或解析后的消息
     */
    public static GmMessage signAndSeal(Signer signer, int version, boolean signedAttrs, byte[] data,
                                        Recipient... recipients) {
        return signAndSealAll(new Signer[]{signer}, version, signedAttrs, data, recipients);
    }

    /**
     * 使用同一版本规则创建包含多个签名者的签封。
     *
     * @param signers 同一协议下的签名者集合
     * @param version SM2 使用 1，SM9 使用 1 或 2
     * @param signedAttrs 是否加入签名摘要属性
     * @param data 原始内容字节
     * @param recipients 一个或多个接收者，直接 KEM 限一个
     * @return 构造或解析后的消息
     */
    public static GmMessage signAndSealAll(Signer[] signers, int version, boolean signedAttrs,
                                           byte[] data, Recipient... recipients) {
        Signer[] expected = signers.clone();
        return create(data, recipients, (profile, infos, key, plaintext) -> {
            checkVersion(profile, version);
            ASN1Sequence encrypted = cbc(profile, key, plaintext);
            byte[] input = version == 1 ? plaintext : signatureInput(infos, encrypted);
            ASN1Set signatures = Signatures.signerSet(profile, input, signedAttrs, expected);
            return GmMessage.wrap(profile, MessageType.SIGNED_AND_ENVELOPED_DATA,
                    seq(integer(version), infos, Signatures.algorithms(), encrypted, signatures));
        });
    }

    private interface Encoder {
        GmMessage encode(Profile profile, ASN1Set recipients, byte[] key, byte[] plaintext);
    }

    private static GmMessage create(byte[] data, Recipient[] recipients, Encoder encoder) {
        require(data.length <= MAX_BYTES && recipients.length > 0 && recipients.length <= 256, "envelope input");
        Recipient[] snapshot = recipients.clone();
        byte[] plaintext = data.clone();
        byte[] key = new SM4().generateKey();
        try {
            ASN1Set infos = Recipient.wrapAll(snapshot, key);
            return encoder.encode(snapshot[0].id.profile(), infos, key, plaintext);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * 打开普通 CBC 数字信封。上层应在调用前完成独立的真实性检查。
     *
     * @param message 已解析消息
     * @param key 与接收者匹配的解封密钥
     * @return 明文副本
     */
    public static byte[] open(GmMessage message, RecipientKey key) {
        require(message.type() == MessageType.ENVELOPED_DATA, "EnvelopedData");
        return open(message, key, null, parts(message));
    }

    /**
     * 按默认约定打开 GCM 信封，要求 16 字节标签且无鉴别属性。
     *
     * @param message 已解析消息
     * @param key 与接收者匹配的解封密钥
     * @return 明文副本
     */
    public static byte[] openAuthenticated(GmMessage message, RecipientKey key) {
        return openAuthenticated(message, key, SM4CipherMode.GCM, null);
    }

    /**
     * 约定 16 字节标签，并按外部指定的算法和鉴别属性打开信封。
     *
     * @param message 已解析消息
     * @param key 与接收者匹配的解封密钥
     * @param mode SM4 的 GCM 或 CCM 模式
     * @param expectedAttrsDer 独立约定的鉴别属性 SET 的 DER，缺省传 null
     * @return 明文副本
     */
    public static byte[] openAuthenticated(GmMessage message, RecipientKey key, SM4CipherMode mode,
                                           byte[] expectedAttrsDer) {
        return openAuthenticated(message, key, mode, 16, expectedAttrsDer);
    }

    /**
     * 按调用方预先约定的算法、标签字节数和鉴别属性验证，禁止从输入中推断预期参数。
     *
     * @param message 已解析消息
     * @param key 与接收者匹配的解封密钥
     * @param mode SM4 的 GCM 或 CCM 模式
     * @param tagLength 协议约定的标签字节数
     * @param expectedAttrsDer 独立约定的鉴别属性 SET 的 DER，缺省传 null
     * @return 明文副本
     */
    public static byte[] openAuthenticated(GmMessage message, RecipientKey key, SM4CipherMode mode,
                                           int tagLength, byte[] expectedAttrsDer) {
        require(message.type() == MessageType.AUTH_ENVELOPED_DATA, "AuthEnvelopedData");
        require(mode == SM4CipherMode.GCM || mode == SM4CipherMode.CCM, "AEAD mode");
        Parts parts = parts(message);
        String algorithm = mode == SM4CipherMode.GCM ? GmOids.SM4_GCM : GmOids.SM4_CCM;
        require(algorithm.equals(parts.content.algorithm()) && parts.content.tagLength() == tagLength
                && Arrays.equals(parts.aad, expectedAttrsDer), "authentication profile");
        return open(message, key, null, parts);
    }

    /**
     * 打开签封，要求版本号与本地协议一致，并验证指定签名者的签名。
     *
     * @param message 已解析消息
     * @param key 与接收者匹配的解封密钥
     * @param verifier 预期签名者及公钥
     * @param expectedVersion 协议预先约定的签封版本
     * @return 明文副本
     */
    public static byte[] openSigned(GmMessage message, RecipientKey key, Verifier verifier, int expectedVersion) {
        return openSignedAll(message, key, expectedVersion, verifier);
    }

    /**
     * 要求签封版本和签名者集合完整匹配且全部验签通过。
     *
     * @param message 已解析消息
     * @param key 与接收者匹配的解封密钥
     * @param expectedVersion 协议预先约定的签封版本
     * @param verifiers 预期签名者的完整集合，顺序不限
     * @return 明文副本
     */
    public static byte[] openSignedAll(GmMessage message, RecipientKey key, int expectedVersion, Verifier... verifiers) {
        require(message.type() == MessageType.SIGNED_AND_ENVELOPED_DATA, "SignedAndEnvelopedData");
        Parts parts = parts(message);
        require(parts.version == expectedVersion, "signed envelope version");
        return open(message, key, Objects.requireNonNull(verifiers, "verifiers").clone(), parts);
    }

    private static byte[] open(GmMessage message, RecipientKey key, Verifier[] verifiers, Parts parts) {
        parts.content.requireAttachedData();
        byte[] contentKey = null;
        byte[] plaintext = null;
        boolean accepted = false;
        try {
            if (verifiers != null && parts.version == 2) {
                require(Signatures.verify(message, verifiers,
                        signatureInput(parts.recipients, message.fields().getObjectAt(3))), "signature");
            }
            contentKey = key.unwrap(message.profile(), parts.recipients);
            plaintext = parts.content.decrypt(contentKey, parts.aad, parts.mac);
            if (verifiers != null && parts.version == 1) {
                require(Signatures.verify(message, verifiers, plaintext), "signature");
            }
            accepted = true;
            return plaintext;
        } catch (cn.gmkit.core.GmkitException | cn.gmkit.sm9.SM9Exception | IllegalArgumentException ex) {
            throw new IllegalArgumentException("Envelope authentication or decryption failed");
        } finally {
            if (contentKey != null) Arrays.fill(contentKey, (byte) 0);
            if (!accepted && plaintext != null) Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static byte[] signatureInput(ASN1Set recipients, ASN1Encodable encrypted) {
        return org.bouncycastle.util.Arrays.concatenate(encode(recipients), encode(encrypted));
    }

    private static void checkVersion(Profile profile, int version) {
        require(version == 1 || (profile == Profile.SM9 && version == 2), "signed envelope version");
    }

    /**
     * 读取参与鉴别的完整 DER 属性集合。仅在鉴别解密成功后才可信。
     *
     * @param message 已解析消息
     * @return 鉴别属性集合的 DER 副本，缺省返回 null
     */
    public static byte[] authenticatedAttributes(GmMessage message) {
        require(message.type() == MessageType.AUTH_ENVELOPED_DATA, "AuthEnvelopedData");
        return parts(message).aad;
    }

    static void validate(GmMessage message) {
        Parts p = parts(message);
        if (p.recipients != null) Recipient.validate(message.profile(), p.recipients);
        if (message.type() == MessageType.SIGNED_AND_ENVELOPED_DATA) Signatures.validateSigners(message);
    }

    static Parts parts(GmMessage message) {
        MessageType type = message.type();
        boolean signed = type == MessageType.SIGNED_AND_ENVELOPED_DATA;
        boolean auth = type == MessageType.AUTH_ENVELOPED_DATA;
        boolean encrypted = type == MessageType.ENCRYPTED_DATA;
        require(signed || auth || encrypted || type == MessageType.ENVELOPED_DATA, "encrypted message type");
        ASN1Sequence s = sequence(message.fields(), 2, 7);
        int version = number(s.getObjectAt(0));
        if (signed) checkVersion(message.profile(), version);
        else require(version == (auth && message.profile() == Profile.SM2 ? 1 : 2), "envelope version");
        ASN1Set recipients = encrypted ? null : set(s.getObjectAt(1));
        int i = encrypted ? 1 : signed ? 3 : 2;
        EncryptedContentInfo content = new EncryptedContentInfo(message.profile(), s.getObjectAt(i++));
        require(auth == (content.tagLength() != 0), "content encryption mode");
        require(encrypted || !GmOids.SM9_XOR.equals(content.algorithm()), "SM9 transport");
        if (type == MessageType.ENVELOPED_DATA) {
            MessageType inner = content.type();
            require(inner == MessageType.DATA || inner == MessageType.DIGESTED_DATA || inner == MessageType.SIGNED_DATA,
                    "envelope content type");
        }
        byte[] aad = null;
        byte[] mac = null;
        if (auth) {
            if (i < s.size() && tagged(s.getObjectAt(i), 0)) {
                aad = encode(attributes(implicitSet(s.getObjectAt(i++), 0)));
            }
            require(i < s.size(), "mac");
            mac = bytes(s.getObjectAt(i++));
            require(mac.length == content.tagLength(), "ICVlen");
        }
        if (!signed) {
            if (i < s.size()) attributes(implicitSet(s.getObjectAt(i++), 1));
            require(i == s.size(), "envelope fields");
        }
        return new Parts(version, recipients, content, aad, mac);
    }

    static final class Parts {
        final int version;
        final ASN1Set recipients;
        final EncryptedContentInfo content;
        final byte[] aad;
        final byte[] mac;

        Parts(int version, ASN1Set recipients, EncryptedContentInfo content, byte[] aad, byte[] mac) {
            this.version = version;
            this.recipients = recipients;
            this.content = content;
            this.aad = aad;
            this.mac = mac;
        }
    }
}
