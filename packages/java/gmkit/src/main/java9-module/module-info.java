/**
 * GMKit 主运行时多算法密码模块（国密 SM2/SM3/SM4/ZUC、256 位 AEAD、SHA-2/SHA-3/KDF、后量子 PQC 与混合加密）。
 */
module cn.gmkit {
    requires transitive org.bouncycastle.provider;

    exports cn.gmkit.aead;
    exports cn.gmkit.core;
    exports cn.gmkit.hash;
    exports cn.gmkit.hybrid;
    exports cn.gmkit.integration;
    exports cn.gmkit.kdf;
    exports cn.gmkit.pqc;
    exports cn.gmkit.sm2;
    exports cn.gmkit.sm3;
    exports cn.gmkit.sm4;
    exports cn.gmkit.zuc;
}
