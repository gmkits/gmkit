package cn.gmkit.sm9;

/** 不可变的 SM9 加密参数。默认生成未压缩点，默认只使用标准 SM3。 */
public final class SM9EncryptOptions {
    private final Sm9CipherScheme scheme;
    private final Sm9MacMode macMode;
    private final boolean compressed;

    /**
     * 设置加密方案。
     * @param scheme 双方约定的加密方案
     * @param macMode 认证策略，仅 XOR 可使用历史兼容选项
     * @param compressed 是否输出压缩点
     * @throws SM9Exception 参数缺失或认证策略与方案不兼容
     */
    public SM9EncryptOptions(Sm9CipherScheme scheme, Sm9MacMode macMode, boolean compressed) {
        this.scheme = SM9Checks.requireNonNull(scheme, "scheme");
        this.macMode = SM9Checks.requireNonNull(macMode, "macMode");
        if (scheme != Sm9CipherScheme.KDF_STREAM_XOR && macMode != Sm9MacMode.STANDARD_SM3) {
            throw new SM9Exception("Legacy authentication requires XOR");
        }
        this.compressed = compressed;
    }

    /**
     * 选择标准 XOR 和 SM3 认证。
     * @return 默认加密参数
     */
    public static SM9EncryptOptions defaults() {
        return new SM9EncryptOptions(Sm9CipherScheme.KDF_STREAM_XOR, Sm9MacMode.STANDARD_SM3, false);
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
    public Sm9MacMode macMode() { return macMode; }

    /**
     * 查询密文点是否压缩。
     * @return 启用压缩时返回 true
     */
    public boolean compressed() { return compressed; }

    int flags() { return scheme.flag | macMode.flag | (compressed ? 256 : 0); }
}
