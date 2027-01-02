package cn.gmkit.message;

import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2Ciphertexts;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9EncryptOptions;
import cn.gmkit.sm9.SM9KeyPackage;
import cn.gmkit.sm9.Sm9KemEncapsulation;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERSet;

import static cn.gmkit.message.Der.*;

/** 数字信封接收者和密钥传输算法。同一信封使用同一把内容密钥。 */
public final class Recipient {
    final MessageIdentity id;
    private final String method;
    private final Function<byte[], ASN1Encodable> wrap;

    private Recipient(MessageIdentity id, String method, Function<byte[], ASN1Encodable> wrap) {
        this.id = id;
        this.method = method;
        this.wrap = wrap;
    }

    /**
     * 采用 SM2 加密内容密钥，DER 密文外有 OCTET STRING。
     *
     * @param id 用户标识
     * @param publicKeyHex 公钥点十六进制串
     * @return 接收者及其密钥传输方式
     */
    public static Recipient sm2(MessageIdentity id, String publicKeyHex) {
        require(id.profile() == Profile.SM2, "SM2 recipient");
        Objects.requireNonNull(publicKeyHex, "publicKeyHex");
        return new Recipient(id, GmOids.SM2_ENCRYPTION, key -> {
            byte[] raw = new SM2().encrypt(publicKeyHex, key, SM2CipherMode.C1C3C2);
            return octets(SM2Ciphertexts.encodeDer(raw, SM2CipherMode.C1C3C2));
        });
    }

    /**
     * 采用 SM9 XOR 和标准 SM3 认证，支持多个接收者。
     *
     * @param id 用户标识
     * @param master 可信 SM9 主公钥
     * @return 接收者及其密钥传输方式
     */
    public static Recipient sm9(MessageIdentity id, SM9EncMasterKey master) {
        require(id.profile() == Profile.SM9, "SM9 recipient");
        Objects.requireNonNull(master, "master");
        return new Recipient(id, GmOids.SM9_XOR,
                key -> read(master.encryptForId(key, id.identityData(), SM9EncryptOptions.defaults())));
    }

    /**
     * 单接收者直接使用 KEM 输出的密钥，消息中仅携带 SM9KeyBlob1。
     *
     * @param id 用户标识
     * @param master 可信 SM9 主公钥
     * @return 接收者及其密钥传输方式
     */
    public static Recipient kem(MessageIdentity id, SM9EncMasterKey master) {
        require(id.profile() == Profile.SM9, "SM9 recipient");
        Objects.requireNonNull(master, "master");
        return new Recipient(id, GmOids.SM9_KEM, key -> {
            try (Sm9KemEncapsulation result = SM9.kemEncapsulateForId(master, id.identityData(), 16, false)) {
                byte[] secret = result.keyBytes();
                try {
                    System.arraycopy(secret, 0, key, 0, 16);
                    return read(result.ciphertextDer());
                } finally {
                    java.util.Arrays.fill(secret, (byte) 0);
                }
            }
        });
    }

    static ASN1Set wrapAll(Recipient[] recipients, byte[] key) {
        Profile profile = recipients[0].id.profile();
        Set<MessageIdentity> seen = new HashSet<>();
        long size = 0;
        for (Recipient recipient : recipients) {
            require(recipient.id.profile() == profile && seen.add(recipient.id), "recipient identity");
            require(recipients.length == 1 || !GmOids.SM9_KEM.equals(recipient.method), "multiple KEM recipients");
            size += recipient.id.encoded().length;
            require(size <= MAX_BYTES, "recipient list length");
        }
        ASN1EncodableVector infos = new ASN1EncodableVector();
        for (Recipient recipient : recipients) {
            infos.add(seq(integer(profile == Profile.SM2 ? 1 : 2), recipient.id.value(),
                    algorithm(recipient.method), recipient.wrap.apply(key)));
        }
        return new DERSet(infos);
    }

    static void validate(Profile profile, ASN1Set recipients) {
        Set<MessageIdentity> seen = new HashSet<>();
        for (ASN1Encodable value : recipients) {
            ASN1Sequence info = sequence(value, 4, 4);
            require(number(info.getObjectAt(0)) == (profile == Profile.SM2 ? 1 : 2), "RecipientInfo version");
            require(seen.add(MessageIdentity.from(profile, info.getObjectAt(1))), "duplicate recipient");
            if (profile == Profile.SM9) sequence(info.getObjectAt(2), 1, 1);
            String method = algorithmId(info.getObjectAt(2));
            ASN1Encodable wrapped = info.getObjectAt(3);
            if (profile == Profile.SM2) {
                require(GmOids.SM2_ENCRYPTION.equals(method), "SM2 transport");
                byte[] der = bytes(wrapped);
                require(der.length <= 124, "SM2Cipher length");
                read(der);
                require(SM2Ciphertexts.decodeDer(der, SM2CipherMode.C1C3C2).length == 113, "SM2 content key");
            } else if (GmOids.SM9_KEM.equals(method)) {
                require(recipients.size() == 1, "multiple KEM recipients");
                SM9KeyPackage.toDer(bits(wrapped));
            } else {
                require(GmOids.SM9_XOR.equals(method), "SM9 transport");
                validateIbe(wrapped, true);
            }
        }
    }

    static void validateIbe(ASN1Encodable value, boolean key) {
        ASN1Sequence cipher = sequence(value, 4, 4);
        require(number(cipher.getObjectAt(0)) == 0, "SM9 EnType");
        SM9KeyPackage.toDer(bits(cipher.getObjectAt(1)));
        require(bytes(cipher.getObjectAt(2)).length == 32, "SM9 C3");
        int length = ASN1OctetString.getInstance(cipher.getObjectAt(3)).getOctets().length;
        require(key ? length == 16 : length > 0 && length <= SM9.MAX_SINGLE_IBE_PLAINTEXT_BYTES, "SM9 C2");
    }
}
