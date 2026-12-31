/**
 * SM9 标识密码算法模块（GM/T 0044.1~4-2025、GM/T 0044.5-2016 / GB/T 38635.1~2-2020）。
 * <p>
 * 通过 Multi-Release JAR 提供三通道零警告运行时引擎：
 * <ul>
 *     <li>JDK 8~21：优先通过 JNI 桥接内置五平台 GmSSL v3.1.1 动态库；</li>
 *     <li>JDK 22+（已授予 {@code --enable-native-access} 或清单 {@code Enable-Native-Access}）：通过 Project Panama FFM（JEP 454）直接调用平坦 C-ABI（{@code gmkit_sm9_*}）；</li>
 *     <li>JDK 22+ 默认裸跑（未开启原生访问权限）或无内置原生库的操作系统/架构：自动切换至内置零外部依赖纯 Java SM9 引擎，全程 0 受限方法警告，且所有 PEM / DER 格式逐字节互通。</li>
 * </ul>
 * 对外主入口为门面工具类 {@link cn.gmkit.sm9.SM9}，对象式入口包括
 * {@link cn.gmkit.sm9.SM9SignMasterKey}、{@link cn.gmkit.sm9.SM9EncMasterKey}、
 * {@link cn.gmkit.sm9.SM9Signature} 等。
 *
 * <h2>能力范围</h2>
 * 当前模块提供签名 / 验签与基于身份的加密（IBE）加解密能力，<b>暂未封装密钥交换</b>；
 * 单次加密明文上限为 {@value cn.gmkit.sm9.SM9EncMasterKey#MAX_PLAINTEXT_SIZE} 字节，
 * 解密接受的 DER 密文上限为 {@value cn.gmkit.sm9.SM9EncKey#MAX_CIPHERTEXT_SIZE} 字节。
 *
 * <h2>可用性与安全校验</h2>
 * JAR 内置五平台原生库均经过 {@code META-INF/gmkit/sm9-native.sha256} 完整性校验；当检测到动态库摘要篡改、
 * 显式 {@code -Dgmkit.sm9.native.path} 失效、安全策略拒绝或强制 {@code -Dgmkit.sm9.requireNative=true} 而无可用原生库时，
 * 模块保持 fail-closed，{@link cn.gmkit.sm9.SM9#isAvailable()} 返回 {@code false}。
 */
package cn.gmkit.sm9;
