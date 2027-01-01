package cn.gmkit.message;

import java.util.Arrays;
import java.util.Objects;
import java.util.function.Function;

import cn.gmkit.core.SM2SignatureFormat;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2SignOptions;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9SignKey;

import static cn.gmkit.message.Der.require;

/** 单个消息签名者。调用方管理传入私钥的生命周期。 */
public final class Signer {
    final MessageIdentity identity;
    final Function<byte[], byte[]> sign;

    private Signer(MessageIdentity identity, Function<byte[], byte[]> sign) {
        this.identity = identity;
        this.sign = sign;
    }

    /**
     * 指定签名者证书标识和独立的 SM2 用户 ID。
     *
     * @param identity 消息中的签名者标识
     * @param privateKeyHex 私钥十六进制串
     * @param userId SM2 用户 ID，空字符串使用标准默认值
     * @return 绑定身份的签名者
     */
    public static Signer sm2(MessageIdentity identity, String privateKeyHex, String userId) {
        require(identity.profile() == Profile.SM2, "SM2 identity");
        Objects.requireNonNull(privateKeyHex, "privateKeyHex");
        SM2SignOptions options = SM2SignOptions.builder().signatureFormat(SM2SignatureFormat.DER)
                .userId(Objects.requireNonNull(userId, "userId")).build();
        return new Signer(identity, input -> new SM2().sign(privateKeyHex, input, options));
    }

    /**
     * 使用原始 SM2 用户 ID，零长度明确表示空 ID，保留 ZA 计算。
     *
     * @param identity 消息中的签名者标识
     * @param privateKeyHex 私钥十六进制串
     * @param signerId 原始标识字节，最多 8191 字节
     * @return 绑定身份的签名者
     */
    public static Signer sm2Exact(MessageIdentity identity, String privateKeyHex, byte[] signerId) {
        require(identity.profile() == Profile.SM2 && signerId.length < 8192, "SM2 signing identity");
        Objects.requireNonNull(privateKeyHex, "privateKeyHex");
        byte[] id = signerId.clone();
        return new Signer(identity, input -> new SM2().signExact(privateKeyHex, input, id));
    }

    /**
     * 创建前核实私钥与 identityData 的实际归属。导入 PEM 时如提供了标识标签，也须一致。
     * 调用方负责验证签名主公钥的可信来源。
     *
     * @param identity 消息中的签名者标识
     * @param key SM9 用户签名私钥
     * @return 绑定身份的签名者
     */
    public static Signer sm9(MessageIdentity identity, SM9SignKey key) {
        require(identity.profile() == Profile.SM9, "SM9 identity");
        byte[] bound = key.getIdBytes();
        byte[] expected = identity.identityData();
        require((bound == null || Arrays.equals(bound, expected)) && key.matchesIdentity(expected),
                "SM9 signing key identity");
        return new Signer(identity, input -> SM9.sign(key, input));
    }

    /**
     * 生成签名消息。signedAttrs 启用后写入内容的 SM3 摘要属性。
     *
     * @param content 原始内容字节
     * @param detached 是否省略消息中的内容字节
     * @param signedAttrs 是否加入签名摘要属性
     * @return 构造或解析后的消息
     */
    public GmMessage sign(byte[] content, boolean detached, boolean signedAttrs) {
        return Signatures.sign(content, detached, signedAttrs, this);
    }
}
