package cn.gmkit.message;

import java.util.Arrays;
import java.util.Objects;
import java.util.function.Function;

import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2Ciphertexts;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9DecryptOptions;
import cn.gmkit.sm9.SM9EncKey;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;

import static cn.gmkit.message.Der.*;

/** 本地接收者密钥，按完整标识匹配，绝不逐个试解密。 */
public final class RecipientKey {
    private final MessageIdentity id;
    private final Function<ASN1Sequence, byte[]> unwrap;

    private RecipientKey(MessageIdentity id, Function<ASN1Sequence, byte[]> unwrap) {
        this.id = id;
        this.unwrap = unwrap;
    }

    /**
     * 提供证书标识及对应的 SM2 私钥。
     *
     * @param id 用户标识
     * @param privateKeyHex 私钥十六进制串
     * @return 用于解封的接收者密钥
     */
    public static RecipientKey sm2(MessageIdentity id, String privateKeyHex) {
        require(id.profile() == Profile.SM2, "SM2 recipient");
        Objects.requireNonNull(privateKeyHex, "privateKeyHex");
        return new RecipientKey(id, info -> {
            byte[] raw = SM2Ciphertexts.decodeDer(bytes(info.getObjectAt(3)), SM2CipherMode.C1C3C2);
            return new SM2().decrypt(privateKeyHex, raw, SM2CipherMode.C1C3C2);
        });
    }

    /**
     * 创建前核实解密私钥与 identityData 的实际归属。导入 PEM 时如提供了标识标签，也须与实际身份一致。
     * 调用方负责验证加密主公钥的可信来源。
     *
     * @param id 用户标识
     * @param key SM9 用户解密私钥
     * @return 用于解封的接收者密钥
     */
    public static RecipientKey sm9(MessageIdentity id, SM9EncKey key) {
        require(id.profile() == Profile.SM9, "SM9 recipient");
        Objects.requireNonNull(key, "key");
        byte[] bound = key.getIdBytes();
        byte[] expected = id.identityData();
        require((bound == null || Arrays.equals(bound, expected)) && key.matchesIdentity(expected),
                "SM9 recipient identity");
        return new RecipientKey(id, info -> {
            ASN1Encodable wrapped = info.getObjectAt(3);
            if (GmOids.SM9_KEM.equals(algorithmId(info.getObjectAt(2)))) {
                return SM9.kemDecapsulateForId(key, expected, bits(wrapped), 16);
            }
            return key.decryptForId(encode(wrapped), expected, SM9DecryptOptions.defaults());
        });
    }

    byte[] unwrap(Profile profile, ASN1Set infos) {
        require(id.profile() == profile, "recipient profile");
        for (ASN1Encodable value : infos) {
            ASN1Sequence info = ASN1Sequence.getInstance(value);
            if (id.equals(MessageIdentity.from(profile, info.getObjectAt(1)))) return unwrap.apply(info);
        }
        throw new IllegalArgumentException("Missing recipient");
    }
}
