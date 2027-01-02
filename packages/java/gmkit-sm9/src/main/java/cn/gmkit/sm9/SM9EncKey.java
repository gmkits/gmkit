package cn.gmkit.sm9;

import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * SM9 用户解密私钥。
 * <p>
 * 由 {@link SM9EncMasterKey#extractKey(String)} 派生，或从加密 PEM 文件导入。
 * 解密时需要用户标识（ID），因此该对象同时持有句柄与 ID。使用完毕后应调用
 * {@link #close()} 释放 native 资源（推荐使用 try-with-resources）。
 * 内部通过读写锁协调句柄访问与 {@link #close()}，避免并发释放导致底层悬垂指针或重复释放。
 */
public final class SM9EncKey implements AutoCloseable {

    /**
     * GmSSL 单次 SM9 解密接受的最大 DER 密文字节数。
     */
    public static final int MAX_CIPHERTEXT_SIZE = SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE;

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private final String id;
    private final byte[] binaryId;
    // 仅派生路径的标识已由密钥生成过程确定。PEM 导入时的标识由调用者提供。
    private final boolean derived;

    private long handle;

    private boolean closed;

    SM9EncKey(long handle, String id) {
        this(handle, id, null);
    }

    private SM9EncKey(long handle, String id, byte[] binaryId) {
        this(handle, id, binaryId, false);
    }

    static SM9EncKey derived(long handle, String id, byte[] identityData) {
        return new SM9EncKey(handle, id, id == null ? identityData : null, true);
    }

    private SM9EncKey(long handle, String id, byte[] binaryId, boolean derived) {
        this.handle = handle;
        this.derived = derived;
        this.id = id;
        this.binaryId = binaryId == null ? null : binaryId.clone();
    }

    /**
     * 返回该解密私钥对应的用户标识（ID）。
     *
     * @return 文本标识，使用原始字节派生或按原始字节导入时返回 {@code null}
     */
    public String getId() {
        return id;
    }

    /**
     * 返回派生或导入私钥时指定的原始标识。二进制标识不经 UTF-8 重编码。
     * @return 字节副本，导入时未绑定标识则返回 null
     */
    public byte[] getIdBytes() {
        if (binaryId != null) return binaryId.clone();
        return id == null ? null : SM9Checks.utf8Bytes(id);
    }

    /**
     * 核实解密私钥是否对应指定标识。派生密钥直接比较派生时的标识，导入密钥则由后端用
     * 私钥和内嵌主公钥执行双线性配对核实，独立于导入时提供的标签。调用方仍须确认主公钥可信。
     *
     * @param identityData 非空的原始用户标识字节
     * @return 私钥与指定标识匹配时返回 true
     * @throws SM9Exception 参数无效、密钥已关闭、后端不支持身份核验或核验过程失败
     */
    public boolean matchesIdentity(byte[] identityData) {
        byte[] expected = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        lock.readLock().lock();
        try {
            long current = handleLocked();
            if (derived) return java.util.Arrays.equals(getIdBytes(), expected);
            byte[] result = SM9V2.backend().sm9Call(SM9V2.ENC_KEY_MATCHES_ID, current, 0, expected, SM9V2.EMPTY);
            if (result == null || result.length != 1 || (result[0] != 0 && result[0] != 1)) {
                throw new SM9Exception("SM9 decryption key identity check failed or is unsupported by this backend");
            }
            return result[0] == 1;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 使用该用户解密私钥解密密文。
     *
     * @param ciphertext SM9 密文
     * @return 明文
     * @throws SM9Exception ID/密文无效、密文超过上限、对象已关闭或 native 解密失败时抛出
     */
    public byte[] decrypt(byte[] ciphertext) {
        SM9Checks.requireNonEmpty(ciphertext, "ciphertext");
        if (ciphertext.length > MAX_CIPHERTEXT_SIZE) {
            throw new SM9Exception(SM9Messages.ciphertextTooLong(ciphertext.length, MAX_CIPHERTEXT_SIZE));
        }
        byte[] idBytes = requiredId();
        lock.readLock().lock();
        try {
            byte[] plaintext = SM9Dispatcher.sm9Decrypt(handleLocked(), idBytes, ciphertext);
            if (plaintext == null) {
                throw new SM9Exception(SM9Messages.operationReturnedNull("decrypt"));
            }
            return plaintext;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 将该解密私钥以口令加密为 PEM 文件。
     *
     * @param password 加密口令
     * @param file     输出文件路径
     * @throws SM9Exception 口令/路径为空、对象已关闭或 native 写入失败时抛出
     */
    public void exportEncryptedPrivateKeyInfoPem(String password, String file) {
        SM9Checks.requireNonBlank(password, "password");
        SM9Checks.requireNonBlank(file, "file");
        lock.readLock().lock();
        try {
            int code = SM9Dispatcher.sm9EncKeyInfoEncryptToPem(handleLocked(), password, file);
            if (code != 1) {
                throw new SM9Exception(SM9Messages.pemIo("enc key export", file));
            }
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 核对当前绑定的标识后导出加密 PEM 文件。标识不写入 PEM，需由调用方另行保管。
     * @param password 加密口令
     * @param file 输出文件路径
     * @param expectedId 预期的原始用户标识
     * @throws SM9Exception 未绑定标识、标识不匹配或导出失败
     */
    public void exportEncryptedPrivateKeyInfoPemForId(String password, String file, byte[] expectedId) {
        SM9Checks.requireBoundId(getIdBytes(), expectedId);
        exportEncryptedPrivateKeyInfoPem(password, file);
    }

    /**
     * 从加密 PEM 文件导入用户解密私钥。
     * <p>
     * 不带显式标识参数的 {@link #decrypt(byte[])}、{@link #decrypt(byte[], SM9DecryptOptions)} 和
     * {@link SM9#kemDecapsulate(SM9EncKey, byte[], int)} 要求导入时已绑定非空白标识；
     * 若导入时 {@code id} 传 {@code null}，则须通过显式传入原始标识的 {@link #decryptForId(byte[], byte[], SM9DecryptOptions)}、
     * {@link SM9#kemDecapsulateForId(SM9EncKey, byte[], byte[], int)}（或经 {@code RecipientKey.sm9} 核验归属后）解封。
     *
     * @param password 解密口令
     * @param file     PEM 文件路径
     * @param id       该私钥对应的用户标识（使用隐式身份解密入口时必填）
     * @return 导入的解密私钥
     * @throws SM9Exception native 不可用、参数无效、口令错误或 PEM 读取失败时抛出
     */
    public static SM9EncKey importEncryptedPrivateKeyInfoPem(String password, String file, String id) {
        return new SM9EncKey(importKey(password, file), id);
    }

    /**
     * 从 PEM 文件导入私钥并关联原始标识。文件本身不含标识，调用方需确认密钥归属。
     * @param password 解密口令
     * @param file PEM 文件路径
     * @param identityData 非空原始用户标识
     * @return 需关闭的私钥对象
     * @throws SM9Exception 标识无效或导入失败
     */
    public static SM9EncKey importEncryptedPrivateKeyInfoPemForId(String password, String file,
                                                               byte[] identityData) {
        byte[] id = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        return new SM9EncKey(importKey(password, file), null, id);
    }

    private static long importKey(String password, String file) {
        SM9Dispatcher.requireAvailable();
        SM9Checks.requireNonBlank(password, "password");
        SM9Checks.requireNonBlank(file, "file");
        long handle = SM9Dispatcher.sm9EncKeyInfoDecryptFromPem(password, file);
        if (handle == 0L) {
            throw new SM9Exception(SM9Messages.pemIo("enc key import", file));
        }
        return handle;
    }

    long handleLocked() {
        if (closed || handle == 0L) {
            throw new SM9Exception(SM9Messages.handleClosed("SM9EncKey"));
        }
        return handle;
    }

    /**
     * 释放底层 native 资源。重复调用安全。
     */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            if (!closed && handle != 0L) {
                long toFree = handle;
                handle = 0L;
                closed = true;
                SM9Dispatcher.sm9EncKeyFree(toFree);
            } else {
                handle = 0L;
                closed = true;
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * 将私钥导出为加密的 PEM 字节。
     * @param password 非空加密口令
     * @return 加密 PEM 字节串
     * @throws SM9Exception 口令或密钥无效，或后端不支持
     */
    public byte[] toEncryptedPem(String password) {
        lock.readLock().lock();
        try {
            return SM9V2.exportPem(6, handleLocked(), password, false);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 核对当前绑定的标识后导出加密 PEM 字节，沿用不含标识的既有格式。
     * @param password 加密口令
     * @param expectedId 预期的原始用户标识
     * @return 加密 PEM 字节串
     * @throws SM9Exception 未绑定标识、标识不匹配或导出失败
     */
    public byte[] toEncryptedPemForId(String password, byte[] expectedId) {
        SM9Checks.requireBoundId(getIdBytes(), expectedId);
        return toEncryptedPem(password);
    }

    /**
     * 导入加密 PEM 字节并关联原始标识。调用方需使用独立可信来源确认标识。
     * @param password 解密口令
     * @param pem 加密 PEM 字节串
     * @param identityData 非空原始用户标识
     * @return 需关闭的私钥对象
     * @throws SM9Exception 标识无效或导入失败
     */
    public static SM9EncKey fromEncryptedPemForId(String password, byte[] pem, byte[] identityData) {
        byte[] id = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        return new SM9EncKey(SM9V2.importPem(6, password, pem), null, id);
    }

    /**
     * 从加密 PEM 字节导入私钥。
     * @param password 非空解密口令
     * @param pem 加密 PEM 字节串
     * @param id 密钥所属的用户标识
     * @return 需关闭的私钥对象
     * @throws SM9Exception 口令或 PEM 无效，或后端不支持
     */
    public static SM9EncKey fromEncryptedPem(String password, byte[] pem, String id) {
        SM9Checks.requireNonBlank(id, "id");
        return new SM9EncKey(SM9V2.importPem(6, password, pem), id);
    }

    byte[] requiredId() {
        return binaryId == null ? SM9V2.id(id) : binaryId.clone();
    }

    byte[] resolveId(byte[] identityData) {
        byte[] expected = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        byte[] bound = getIdBytes();
        if (bound != null && !java.util.Arrays.equals(bound, expected)) {
            throw new SM9Exception("SM9 decryption key is bound to a different identity");
        }
        return expected;
    }

    ReentrantReadWriteLock.ReadLock readLock() { return lock.readLock(); }

    /**
     * 认证并解密 IBE 密文。
     * @param ciphertext DER 密文
     * @param options 预先约定的解密参数
     * @return 认证通过的明文
     * @throws SM9Exception 参数无效、认证或解密失败
     */
    public byte[] decrypt(byte[] ciphertext, SM9DecryptOptions options) {
        return decryptForId(ciphertext, requiredId(), options);
    }

    /**
     * 按指定原始标识认证并解密 IBE 密文。若当前私钥已绑定标识，则要求与传入的原始标识一致。
     * @param ciphertext DER 密文
     * @param identityData 非空原始用户标识字节
     * @param options 预先约定的解密参数
     * @return 认证通过的明文
     * @throws SM9Exception 参数无效、绑定的标识不一致、认证或解密失败
     */
    public byte[] decryptForId(byte[] ciphertext, byte[] identityData, SM9DecryptOptions options) {
        if (SM9Checks.requireNonEmpty(ciphertext, "ciphertext").length > SM9.MAX_SINGLE_IBE_CIPHERTEXT_BYTES) {
            throw new SM9Exception("SM9 input too large");
        }
        int flags = SM9Checks.requireNonNull(options, "options").flags();
        byte[] resolvedId = resolveId(identityData);
        lock.readLock().lock();
        try {
            return SM9V2.call(11, handleLocked(), flags, resolvedId, ciphertext);
        } finally {
            lock.readLock().unlock();
        }
    }
}
