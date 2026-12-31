package cn.gmkit.sm9;

/** 加密时生成认证值的方式。 */
public enum Sm9MacMode {
    /** 国标 SM3 认证。 */
    STANDARD_SM3(0),
    /** 兼容旧版 GmSSL 的 XOR 密文。 */
    GMSSL_LEGACY_HMAC(16);

    final int flag;
    Sm9MacMode(int flag) { this.flag = flag; }
}
