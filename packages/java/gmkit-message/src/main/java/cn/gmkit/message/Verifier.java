package cn.gmkit.message;

import java.util.Objects;
import java.util.function.BiPredicate;

import cn.gmkit.core.SM2SignatureInputFormat;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2VerifyOptions;
import cn.gmkit.sm9.SM9SignMasterKey;
import cn.gmkit.sm9.SM9Signature;

import static cn.gmkit.message.Der.require;

/** 使用外部可信公钥验签。调用方须核对证书或标识有效期、吊销状态及公钥来源。 */
public final class Verifier {
    final MessageIdentity identity;
    final BiPredicate<byte[], byte[]> verify;

    private Verifier(MessageIdentity identity, BiPredicate<byte[], byte[]> verify) {
        this.identity = identity;
        this.verify = verify;
    }

    /**
     * 指定证书标识、公钥及协议约定的 SM2 用户 ID。
     *
     * @param identity 消息中的签名者标识
     * @param publicKeyHex 公钥点十六进制串
     * @param userId SM2 用户 ID，空字符串使用标准默认值
     * @return 绑定预期身份和公钥的验签器
     */
    public static Verifier sm2(MessageIdentity identity, String publicKeyHex, String userId) {
        require(identity.profile() == Profile.SM2, "SM2 identity");
        Objects.requireNonNull(publicKeyHex, "publicKeyHex");
        SM2VerifyOptions options = SM2VerifyOptions.builder().signatureFormat(SM2SignatureInputFormat.DER)
                .userId(Objects.requireNonNull(userId, "userId")).build();
        return new Verifier(identity, (input, sig) -> new SM2().verify(publicKeyHex, input, sig, options));
    }

    /**
     * 使用原始 SM2 用户 ID，零长度明确表示空 ID，保留 ZA 计算。
     *
     * @param identity 消息中的签名者标识
     * @param publicKeyHex 公钥点十六进制串
     * @param signerId 原始标识字节，最多 8191 字节
     * @return 绑定预期身份和公钥的验签器
     */
    public static Verifier sm2Exact(MessageIdentity identity, String publicKeyHex, byte[] signerId) {
        require(identity.profile() == Profile.SM2 && signerId.length < 8192, "SM2 signing identity");
        Objects.requireNonNull(publicKeyHex, "publicKeyHex");
        byte[] id = signerId.clone();
        return new Verifier(identity, (input, sig) -> new SM2().verifyExact(publicKeyHex, input, id, sig));
    }

    /**
     * 指定完整的预期标识和可信的签名主公钥。
     *
     * @param identity 消息中的签名者标识
     * @param master 可信 SM9 主公钥
     * @return 绑定预期身份和公钥的验签器
     */
    public static Verifier sm9(MessageIdentity identity, SM9SignMasterKey master) {
        require(identity.profile() == Profile.SM9, "SM9 identity");
        Objects.requireNonNull(master, "master");
        return new Verifier(identity, (input, sig) -> {
            try (SM9Signature verifier = new SM9Signature(false)) {
                verifier.update(input);
                return verifier.verifyForId(sig, master, identity.identityData());
            }
        });
    }

    /**
     * 仅接受该标识独立签署的内容。多签名使用 Signatures.verifyAll。内嵌内容传 null。
     *
     * @param message 已解析消息
     * @param detached 分离的原始内容，内嵌消息传 null
     * @return 校验通过时返回 true
     */
    public boolean verify(GmMessage message, byte[] detached) {
        return Signatures.verifyAll(message, detached, this);
    }
}
