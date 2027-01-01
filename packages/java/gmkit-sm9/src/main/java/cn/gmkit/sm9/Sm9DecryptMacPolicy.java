package cn.gmkit.sm9;

/** 解密时允许的认证值类型。 */
public enum Sm9DecryptMacPolicy {
    /** 只接受国标 SM3 认证。 */
    STRICT_STANDARD_SM3(0),
    /** 只接受旧版 HMAC。 */
    STRICT_GMSSL_LEGACY_HMAC(16),
    /** 迁移期接受两种认证值，仅用于 XOR。 */
    DUAL_READ_COMPAT(32);

    final int flag;
    Sm9DecryptMacPolicy(int flag) { this.flag = flag; }
}
