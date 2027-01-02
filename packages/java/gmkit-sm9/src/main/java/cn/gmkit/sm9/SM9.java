package cn.gmkit.sm9;

/**
 * SM9 门面工具类，提供一次性签名、验签与 IBE 加解密入口。
 * <p>
 * 该类封装了 {@link SM9Signature} 上下文的创建与释放，适合“一次性”短数据场景；
 * 对大数据流式处理或需要复用上下文的场景，请直接使用 {@link SM9Signature}。
 *
 * <h2>能力范围</h2>
 * 能力等级 2 增加密钥封装、密钥交换、内存 PEM 和带选项的 IBE。
 *
 * <h2>可用性与运行时后端</h2>
 * 标准包默认使用 Java + Bouncy Castle，可选原生构建支持 JNI 和 Project Panama FFM（JDK 22+ 开启原生访问）。
 * 诊断方法在后端不可用（例如强制 {@code requireNative=true} 但缺失原生库，或动态库完整性校验失败）时仍可安全调用，
 * 可通过 {@link #isAvailable()}、{@link #nativeVersion()} 与 {@link #nativeLoadErrorMessage()} 查询当前状态。
 */
public final class SM9 {

    private SM9() {
    }

    /**
     * 判断当前 SM9 运行时后端（JNI、FFM 或零警告 Pure-Java）是否已就绪可用。
     *
     * @return 后端可用返回 {@code true}
     */
    public static boolean isAvailable() {
        return SM9Dispatcher.isAvailable();
    }

    /**
     * 返回当前激活的 SM9 后端版本标识（如 JNI、FFM 或零警告 Pure-Java）。
     *
     * @return 版本标识
     */
    public static String nativeVersion() {
        return SM9Dispatcher.version();
    }

    /**
     * 返回当前运行环境对应的 native 平台标识，例如 {@code linux-x86_64}。
     * <p>
     * 如果操作系统或 CPU 架构不在支持范围内，返回 {@code unsupported}，可结合
     * {@link #nativeLoadErrorMessage()} 查看具体原因。
     *
     * @return native 平台标识
     */
    public static String nativePlatform() {
        return SM9Dispatcher.platform();
    }

    /**
     * 返回运行时后端加载失败的诊断消息。
     *
     * @return 加载失败消息；后端已可用时返回 {@code null}
     */
    public static String nativeLoadErrorMessage() {
        return SM9Dispatcher.loadErrorMessage();
    }

    // ---------------------------------------------------------------------
    // 密钥管理
    // ---------------------------------------------------------------------

    /**
     * 生成 SM9 签名主密钥。
     *
     * @return 签名主密钥
     * @throws SM9Exception native 不可用或生成操作失败时抛出
     */
    public static SM9SignMasterKey generateSignMasterKey() {
        return SM9SignMasterKey.generate();
    }

    /**
     * 生成 SM9 加密主密钥。
     *
     * @return 加密主密钥
     * @throws SM9Exception native 不可用或生成操作失败时抛出
     */
    public static SM9EncMasterKey generateEncMasterKey() {
        return SM9EncMasterKey.generate();
    }

    /**
     * 派生用户签名私钥。
     *
     * @param master 签名主密钥
     * @param id     用户标识
     * @return 用户签名私钥
     * @throws SM9Exception master 为空、ID 为空或 native 派生失败时抛出
     */
    public static SM9SignKey extractSignKey(SM9SignMasterKey master, String id) {
        SM9Checks.requireNonNull(master, "master");
        return master.extractKey(id);
    }

    /**
     * 派生用户解密私钥。
     *
     * @param master 加密主密钥
     * @param id     用户标识
     * @return 用户解密私钥
     * @throws SM9Exception master 为空、ID 为空或 native 派生失败时抛出
     */
    public static SM9EncKey extractEncKey(SM9EncMasterKey master, String id) {
        SM9Checks.requireNonNull(master, "master");
        return master.extractKey(id);
    }

    // ---------------------------------------------------------------------
    // 签名 / 验签
    // ---------------------------------------------------------------------

    /**
     * 使用用户签名私钥对数据进行签名。
     *
     * @param signKey 用户签名私钥
     * @param data    待签名数据
     * @return 签名值
     * @throws SM9Exception 参数为空、native 不可用或签名失败时抛出
     */
    public static byte[] sign(SM9SignKey signKey, byte[] data) {
        return sign(signKey, data, false);
    }

    /**
     * 使用公开主密钥与用户标识验证签名。
     *
     * @param masterPublicKey 公开主密钥
     * @param id              签名者用户标识
     * @param data            原始数据
     * @param signature       待验证签名值
     * @return 验证通过返回 {@code true}；非成功返回码统一为 {@code false}，不区分签名或 DER 错误
     * @throws SM9Exception 主公钥、数据或签名为空，或用户标识无效时抛出
     */
    public static boolean verify(SM9SignMasterKey masterPublicKey, String id, byte[] data, byte[] signature) {
        SM9Checks.requireNonNull(masterPublicKey, "masterPublicKey");
        SM9Checks.requireNonNull(data, "data");
        SM9Checks.requireNonNull(signature, "signature");
        try (SM9Signature verifier = new SM9Signature(false)) {
            verifier.update(data);
            return verifier.verify(signature, masterPublicKey, id);
        }
    }

    // ---------------------------------------------------------------------
    // 加密 / 解密（IBE）
    // ---------------------------------------------------------------------

    /**
     * 使用公开主密钥向指定用户标识加密明文。
     *
     * @param masterPublicKey 公开主密钥
     * @param id              接收方用户标识
     * @param plaintext       明文，长度不得超过 {@link SM9EncMasterKey#MAX_PLAINTEXT_SIZE}
     * @return 密文
     * @throws SM9Exception 主密钥为空、ID 无效、明文为空/超长或 native 加密失败时抛出
     */
    public static byte[] encrypt(SM9EncMasterKey masterPublicKey, String id, byte[] plaintext) {
        SM9Checks.requireNonNull(masterPublicKey, "masterPublicKey");
        return masterPublicKey.encrypt(plaintext, id);
    }

    /**
     * 使用用户解密私钥解密密文。
     *
     * @param encKey     用户解密私钥
     * @param ciphertext 密文
     * @return 明文
     * @throws SM9Exception 私钥为空、密文为空/超长或 native 解密失败时抛出
     */
    public static byte[] decrypt(SM9EncKey encKey, byte[] ciphertext) {
        SM9Checks.requireNonNull(encKey, "encKey");
        return encKey.decrypt(ciphertext);
    }

    /** KEM 与密钥交换允许派生的最大字节数。 */
    public static final int MAX_DERIVED_KEY_BYTES = 1024;
    /** 选项式 IBE 单次允许的最大明文长度，以字节计。 */
    public static final int MAX_SINGLE_IBE_PLAINTEXT_BYTES = 16777216;
    /** 选项式 IBE 单次允许的最大 DER 密文长度，以字节计。 */
    public static final int MAX_SINGLE_IBE_CIPHERTEXT_BYTES = 16777365;

    /**
     * 查询已加载的原生接口版本。
     * @return 原生后端的 ABI 等级，纯 Java 或不可用时为 0
     */
    public static int nativeAbiVersion() { return SM9Dispatcher.backend().nativeAbiVersion(); }

    /**
     * 查询当前后端支持的功能等级。
     * <p>
     * 等级 {@code 2} 表示支持选项式 IBE、KEM、密钥交换和内存 PEM 等扩展接口；
     * 若还需对导入的签名或解密私钥执行 {@link SM9SignKey#matchesIdentity(byte[])}（v2 操作 15）或
     * {@link SM9EncKey#matchesIdentity(byte[])}（v2 操作 16），选用外部原生库时须使用 {@code 0.12.0} 同版动态库（默认纯 Java 后端直接支持）。
     *
     * @return 不可用时为 0，旧版为 1，支持扩展接口时为 2
     */
    public static int capabilityLevel() { return SM9Dispatcher.backend().capabilityLevel(); }

    /**
     * 生成 DER 签名并选择签名点的格式。
     * @param signKey 用户签名私钥
     * @param data 原始消息
     * @param compressed 是否压缩签名点
     * @return DER 签名
     * @throws SM9Exception 参数无效、后端不支持或签名失败
     */
    public static byte[] sign(SM9SignKey signKey, byte[] data, boolean compressed) {
        SM9Checks.requireNonNull(signKey, "signKey");
        SM9Checks.requireNonNull(data, "data");
        try (SM9Signature signer = new SM9Signature(true)) {
            signer.update(data);
            return signer.sign(signKey, compressed);
        }
    }

    /**
     * 使用指定方案加密。
     * @param master 加密主公钥
     * @param id 接收方标识
     * @param plaintext 1 字节至 16 MiB 的明文
     * @param options 加密参数
     * @return DER 密文
     * @throws SM9Exception 参数无效或操作失败
     */
    public static byte[] encrypt(SM9EncMasterKey master, String id, byte[] plaintext, SM9EncryptOptions options) {
        return SM9Checks.requireNonNull(master, "master").encrypt(plaintext, id, options);
    }

    /**
     * 使用指定方案认证和解密。
     * @param key 接收方私钥
     * @param ciphertext DER 密文
     * @param options 预先约定的解密参数
     * @return 认证通过后的明文
     * @throws SM9Exception 参数无效、认证或解密失败
     */
    public static byte[] decrypt(SM9EncKey key, byte[] ciphertext, SM9DecryptOptions options) {
        return SM9Checks.requireNonNull(key, "key").decrypt(ciphertext, options);
    }

    /**
     * 封装密钥，默认输出未压缩点。
     * @param master 加密主公钥
     * @param id 接收方标识
     * @param keyLengthBytes 密钥长度，1 至 1024 字节
     * @return 需关闭的封装结果
     * @throws SM9Exception 参数无效或封装失败
     */
    public static Sm9KemEncapsulation kemEncapsulate(SM9EncMasterKey master, String id, int keyLengthBytes) {
        return kemEncapsulate(master, id, keyLengthBytes, false);
    }

    /**
     * 封装密钥并选择密文点的格式。
     * @param master 加密主公钥
     * @param id 接收方标识
     * @param keyLengthBytes 密钥长度，1 至 1024 字节
     * @param compressed 是否压缩输出点
     * @return 需关闭的封装结果
     * @throws SM9Exception 参数无效或封装失败
     */
    public static Sm9KemEncapsulation kemEncapsulate(SM9EncMasterKey master, String id,
                                                       int keyLengthBytes, boolean compressed) {
        return kemEncapsulateForId(master, SM9V2.id(id), keyLengthBytes, compressed);
    }

    /**
     * 按原始标识封装密钥。
     * @param master 加密主公钥
     * @param identityData 原始标识字节
     * @param keyLengthBytes 密钥字节数
     * @param compressed 是否压缩点
     * @return 需关闭的封装结果
     * @throws SM9Exception 参数无效、密钥已关闭或密钥封装失败
     */
    public static Sm9KemEncapsulation kemEncapsulateForId(SM9EncMasterKey master, byte[] identityData,
                                                           int keyLengthBytes, boolean compressed) {
        SM9Checks.requireNonNull(master, "master");
        byte[] id = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        int flags = SM9V2.length(keyLengthBytes) | (compressed ? 65536 : 0);
        master.readLock().lock();
        try {
            byte[] data = SM9V2.call(12, master.handleLocked(), flags, id, SM9V2.EMPTY);
            int n = compressed ? 33 : 65;
            byte[] secret = null;
            try {
                if (data.length != n + keyLengthBytes) throw new SM9Exception("Invalid KEM output");
                secret = java.util.Arrays.copyOfRange(data, n, data.length);
                return new Sm9KemEncapsulation(java.util.Arrays.copyOf(data, n), secret, true);
            } finally {
                java.util.Arrays.fill(data, (byte) 0);
                if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
            }
        } finally {
            master.readLock().unlock();
        }
    }

    /**
     * 解封密文裸点。KEM 本身不提供消息认证。
     * @param key 接收方加密私钥
     * @param raw 33 或 65 字节裸点，不接受 DER
     * @param keyLengthBytes 约定的 1 至 1024 字节密钥长度
     * @return 调用方使用后须清除的密钥
     * @throws SM9Exception 参数无效或解封失败
     */
    public static byte[] kemDecapsulate(SM9EncKey key, byte[] raw, int keyLengthBytes) {
        SM9Checks.requireNonNull(key, "key");
        return kemDecapsulateForId(key, key.requiredId(), raw, keyLengthBytes);
    }

    /**
     * 按指定原始标识解封密文裸点。KEM 本身不提供消息认证；若私钥已绑定标识，则须与传入标识一致。
     * @param key 接收方加密私钥
     * @param identityData 非空原始用户标识字节
     * @param raw 33 或 65 字节裸点，不接受 DER
     * @param keyLengthBytes 约定的 1 至 1024 字节密钥长度
     * @return 调用方使用后须清除的密钥
     * @throws SM9Exception 参数无效、绑定的标识不一致或解封失败
     */
    public static byte[] kemDecapsulateForId(SM9EncKey key, byte[] identityData, byte[] raw, int keyLengthBytes) {
        SM9Checks.requireNonNull(key, "key");
        SM9V2.pointShape(raw);
        byte[] resolvedId = key.resolveId(identityData);
        key.readLock().lock();
        try {
            return SM9V2.call(13, key.handleLocked(), SM9V2.length(keyLengthBytes), resolvedId, raw);
        } finally {
            key.readLock().unlock();
        }
    }

    /**
     * 创建一次密钥交换会话，双方必须预先约定角色和参数。
     * @param key 本方加密私钥
     * @param peerId 对端标识
     * @param initiator 发起方为 true，响应方为 false
     * @param keyLengthBytes 派生密钥长度，1 至 1024 字节
     * @param confirm 是否进行双向密钥确认
     * @param compressed 是否压缩本方临时点
     * @return 需关闭的交换会话
     * @throws SM9Exception 参数或密钥无效，或后端不支持
     */
    public static SM9KeyExchange keyExchange(SM9EncKey key, String peerId, boolean initiator,
                                              int keyLengthBytes, boolean confirm, boolean compressed) {
        return keyExchangeForId(key, SM9V2.id(peerId), initiator, keyLengthBytes, confirm, compressed);
    }

    /**
     * 使用二进制标识建立一次协商会话。
     * @param key 本方用户解密私钥
     * @param peerIdentityData 对端原始标识
     * @param initiator 是否为发起方
     * @param keyLengthBytes 密钥字节数
     * @param confirm 是否进行密钥确认
     * @param compressed 是否压缩点
     * @return 需关闭的协商会话
     */
    public static SM9KeyExchange keyExchangeForId(SM9EncKey key, byte[] peerIdentityData, boolean initiator,
                                                   int keyLengthBytes, boolean confirm, boolean compressed) {
        SM9Checks.requireNonNull(key, "key");
        byte[] peer = SM9Checks.requireNonEmpty(peerIdentityData, "peerIdentityData").clone();
        key.readLock().lock();
        try {
            return new SM9KeyExchange(key.handleLocked(), key.requiredId(), peer,
                initiator, keyLengthBytes, confirm, compressed);
        } finally {
            key.readLock().unlock();
        }
    }
}
