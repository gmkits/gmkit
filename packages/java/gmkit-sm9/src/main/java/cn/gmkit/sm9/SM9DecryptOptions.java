package cn.gmkit.sm9;

/** 不可变的 SM9 解密参数。接受压缩和未压缩点，默认只使用标准 SM3。 */
public final class SM9DecryptOptions {
    private final Sm9CipherScheme scheme;
    private final Sm9DecryptMacPolicy macPolicy;

    /**
     * 设置解密方案。
     * @param scheme 双方约定的加密方案
     * @param macPolicy 认证策略，仅 XOR 可使用历史兼容选项
     * @throws SM9Exception 参数缺失或认证策略与方案不兼容
     */
    public SM9DecryptOptions(Sm9CipherScheme scheme, Sm9DecryptMacPolicy macPolicy) {
        this.scheme = SM9Checks.requireNonNull(scheme, "scheme");
        this.macPolicy = SM9Checks.requireNonNull(macPolicy, "macPolicy");
        if (scheme != Sm9CipherScheme.KDF_STREAM_XOR && macPolicy != Sm9DecryptMacPolicy.STRICT_STANDARD_SM3) {
            throw new SM9Exception("Legacy authentication requires XOR");
        }
    }

    /**
     * 选择标准 XOR 和 SM3 认证。
     * @return 默认解密参数
     */
    public static SM9DecryptOptions defaults() {
        return new SM9DecryptOptions(Sm9CipherScheme.KDF_STREAM_XOR, Sm9DecryptMacPolicy.STRICT_STANDARD_SM3);
    }

    /**
     * 获取约定的加密方案。
     * @return 加密方案
     */
    public Sm9CipherScheme scheme() { return scheme; }

    /**
     * 获取认证策略。
     * @return 当前认证策略
     */
    public Sm9DecryptMacPolicy macPolicy() { return macPolicy; }

    int flags() { return scheme.flag | macPolicy.flag; }
}
