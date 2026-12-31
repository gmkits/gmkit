/**
 * GMKit SM9 标识密码模块（基于 Bouncy Castle，支持可选 JNI 和 JDK 22+ FFM 后端）。
 */
@SuppressWarnings("module")
module cn.gmkit.sm9 {
    requires org.bouncycastle.provider;
    exports cn.gmkit.sm9;
}
