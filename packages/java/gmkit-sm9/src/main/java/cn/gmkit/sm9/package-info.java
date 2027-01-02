/**
 * SM9 标识密码算法模块（GM/T 0044.1~5-2025 / GB/T 38635.1~2-2020）。
 * <p>
 * 算法流程对照 {@code GM/T 0044.1~4-2025} 核对，参数定义对应 {@code GM/T 0044.5-2025}（历史测试向量来源仍单独保留 {@code GM/T 0044.5-2016}、
 * {@code GB/T 38635.2-2020} 与 {@code GB/T 41389-2022} 标注，2025 版第 5 部分全量样例逐项对照按里程碑持续推进）。
 * <p>
 * JDK 8 及以上的标准包使用 Bouncy Castle 轻量 API，无需全局注册提供者或授予原生访问权限。
 * 可选原生构建支持 JNI，JDK 22 及以上授权后还可使用 Project Panama FFM。
 * <p>
 * 对外主入口为门面工具类 {@link cn.gmkit.sm9.SM9}，对象式入口包括
 * {@link cn.gmkit.sm9.SM9SignMasterKey}、{@link cn.gmkit.sm9.SM9EncMasterKey}、
 * {@link cn.gmkit.sm9.SM9Signature} 等。
 *
 * <h2>能力范围</h2>
 * 当前模块支持签名、验签、基于身份的加密、密钥封装和密钥交换。
 * 选项式加密单次支持 16 MiB。无选项入口的明文上限为 {@value cn.gmkit.sm9.SM9EncMasterKey#MAX_PLAINTEXT_SIZE} 字节，
 * 解密接受的 DER 密文上限为 {@value cn.gmkit.sm9.SM9EncKey#MAX_CIPHERTEXT_SIZE} 字节。
 *
 * <h2>可用性与安全校验</h2>
 * 可选原生构建的内置库经过 {@code META-INF/gmkit/sm9-native.sha256} 完整性校验；当检测到动态库摘要篡改、
 * 显式 {@code -Dgmkit.sm9.native.path} 失效、安全策略拒绝或强制 {@code -Dgmkit.sm9.requireNative=true} 而无可用原生库时，
 * 模块保持 fail-closed，{@link cn.gmkit.sm9.SM9#isAvailable()} 返回 {@code false}。
 */
package cn.gmkit.sm9;
