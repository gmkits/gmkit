package cn.gmkit.sm9;

import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * SM9 加密主密钥（由 KGC 与加密方使用）。
 * <p>
 * 通过 {@link #generate()} 生成含私有部分的完整主密钥用于派生用户解密私钥；
 * 通过 {@link #importPublicMasterKeyPem(String)} 仅导入公开主密钥用于加密。
 * 使用完毕后应调用 {@link #close()} 释放 native 资源（推荐使用 try-with-resources）。
 *
 * <h2>明文长度限制</h2>
 * SM9 加密单次明文长度上限为 {@value #MAX_PLAINTEXT_SIZE} 字节，超过时
 * {@link #encrypt(byte[], String)} 会抛出 {@link SM9Exception}；更大数据请采用混合加密
 * （例如用 SM4 加密数据、用 SM9 封装 SM4 密钥）。
 * 内部通过读写锁协调句柄访问与 {@link #close()}，避免并发释放导致底层悬垂指针或重复释放。
 */
public final class SM9EncMasterKey implements AutoCloseable {

    /**
     * SM9 加密单次明文的最大字节数。
     */
    public static final int MAX_PLAINTEXT_SIZE = SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE;

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private final boolean publicOnly;

    private long handle;

    private boolean closed;

    SM9EncMasterKey(long handle) {
        this(handle, false);
    }

    SM9EncMasterKey(long handle, boolean publicOnly) {
        this.handle = handle;
        this.publicOnly = publicOnly;
    }

    /**
     * 生成新的 SM9 加密主密钥（含私有部分）。
     *
     * @return 加密主密钥
     * @throws SM9Exception native 不可用或生成操作失败时抛出
     */
    public static SM9EncMasterKey generate() {
        SM9Dispatcher.requireAvailable();
        long handle = SM9Dispatcher.sm9EncMasterKeyGenerate();
        if (handle == 0L) {
            throw new SM9Exception(SM9Messages.operationReturnedNull("enc master key generate"));
        }
        return new SM9EncMasterKey(handle);
    }

    /**
     * 为指定用户标识派生解密私钥。
     *
     * @param id 用户标识（ID）
     * @return 用户解密私钥
     * @throws SM9Exception ID 为空、当前对象已关闭或 native 派生失败时抛出
     */
    public SM9EncKey extractKey(String id) {
        String userId = SM9Checks.requireNonBlank(id, "id");
        return extractKey(userId, SM9Checks.utf8Bytes(userId));
    }

    /**
     * 根据原始标识派生私钥，不经字符集转换。
     * @param identityData 非空标识字节
     * @return 需关闭的私钥
     */
    public SM9EncKey extractKeyForId(byte[] identityData) {
        return extractKey(null, SM9Checks.requireNonEmpty(identityData, "identityData").clone());
    }

    private SM9EncKey extractKey(String userId, byte[] idBytes) {
        lock.readLock().lock();
        try {
            long activeHandle = handleLocked();
            requirePrivateMasterKey("extractKey");
            long keyHandle = SM9Dispatcher.sm9EncMasterKeyExtractKey(activeHandle, idBytes);
            if (keyHandle == 0L) {
                throw new SM9Exception(SM9Messages.operationReturnedNull("enc master key extract"));
            }
            return new SM9EncKey(keyHandle, userId, userId == null ? idBytes : null);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 向指定用户标识加密明文（IBE）。
     *
     * @param plaintext 明文，长度不得超过 {@link #MAX_PLAINTEXT_SIZE}
     * @param id        接收方用户标识
     * @return 密文
     * @throws SM9Exception ID/明文无效、明文超过上限、对象已关闭或 native 加密失败时抛出
     */
    public byte[] encrypt(byte[] plaintext, String id) {
        SM9Checks.requireNonEmpty(plaintext, "plaintext");
        String userId = SM9Checks.requireNonBlank(id, "id");
        if (plaintext.length > MAX_PLAINTEXT_SIZE) {
            throw new SM9Exception(SM9Messages.plaintextTooLong(plaintext.length, MAX_PLAINTEXT_SIZE));
        }
        byte[] idBytes = SM9Checks.utf8Bytes(userId);
        lock.readLock().lock();
        try {
            byte[] ciphertext = SM9Dispatcher.sm9Encrypt(handleLocked(), idBytes, plaintext);
            if (ciphertext == null) {
                throw new SM9Exception(SM9Messages.operationReturnedNull("encrypt"));
            }
            return ciphertext;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 将主密钥（含私有部分）以口令加密导出为 PEM 文件。
     *
     * @param password 加密口令
     * @param file     输出文件路径
     * @throws SM9Exception 口令/路径为空、仅含公开主密钥、对象已关闭或 native 写入失败时抛出
     */
    public void exportEncryptedMasterKeyInfoPem(String password, String file) {
        SM9Checks.requireNonBlank(password, "password");
        SM9Checks.requireNonBlank(file, "file");
        lock.readLock().lock();
        try {
            long activeHandle = handleLocked();
            requirePrivateMasterKey("exportEncryptedMasterKeyInfoPem");
            int code = SM9Dispatcher.sm9EncMasterKeyInfoEncryptToPem(activeHandle, password, file);
            if (code != 1) {
                throw new SM9Exception(SM9Messages.pemIo("enc master key export", file));
            }
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 从加密 PEM 文件导入主密钥（含私有部分）。
     *
     * @param password 解密口令
     * @param file     PEM 文件路径
     * @return 加密主密钥
     * @throws SM9Exception native 不可用、参数无效、口令错误或 PEM 读取失败时抛出
     */
    public static SM9EncMasterKey importEncryptedMasterKeyInfoPem(String password, String file) {
        SM9Dispatcher.requireAvailable();
        SM9Checks.requireNonBlank(password, "password");
        SM9Checks.requireNonBlank(file, "file");
        long handle = SM9Dispatcher.sm9EncMasterKeyInfoDecryptFromPem(password, file);
        if (handle == 0L) {
            throw new SM9Exception(SM9Messages.pemIo("enc master key import", file));
        }
        return new SM9EncMasterKey(handle);
    }

    /**
     * 将公开主密钥导出为 PEM 文件（用于分发给加密方）。
     *
     * @param file 输出文件路径
     * @throws SM9Exception 路径为空、对象已关闭或 native 写入失败时抛出
     */
    public void exportPublicMasterKeyPem(String file) {
        SM9Checks.requireNonBlank(file, "file");
        lock.readLock().lock();
        try {
            int code = SM9Dispatcher.sm9EncMasterPublicKeyToPem(handleLocked(), file);
            if (code != 1) {
                throw new SM9Exception(SM9Messages.pemIo("enc public master key export", file));
            }
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 从 PEM 文件导入公开主密钥（仅含公开部分，用于加密）。
     *
     * @param file PEM 文件路径
     * @return 仅含公开部分的加密主密钥
     * @throws SM9Exception native 不可用、路径无效或 PEM 读取失败时抛出
     */
    public static SM9EncMasterKey importPublicMasterKeyPem(String file) {
        SM9Dispatcher.requireAvailable();
        SM9Checks.requireNonBlank(file, "file");
        long handle = SM9Dispatcher.sm9EncMasterPublicKeyFromPem(file);
        if (handle == 0L) {
            throw new SM9Exception(SM9Messages.pemIo("enc public master key import", file));
        }
        return new SM9EncMasterKey(handle, true);
    }

    long handleLocked() {
        if (closed || handle == 0L) {
            throw new SM9Exception(SM9Messages.handleClosed("SM9EncMasterKey"));
        }
        return handle;
    }

    private void requirePrivateMasterKey(String operation) {
        if (publicOnly) {
            throw new SM9Exception(SM9Messages.publicOnlyMasterKey(operation));
        }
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
                SM9Dispatcher.sm9EncMasterKeyFree(toFree);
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
            requirePrivateMasterKey("toEncryptedPem");
            return SM9V2.exportPem(4, handleLocked(), password, false);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 从加密 PEM 字节导入私钥。
     * @param password 非空解密口令
     * @param pem 加密 PEM 字节串
     * @return 需关闭的私钥对象
     * @throws SM9Exception 口令或 PEM 无效，或后端不支持
     */
    public static SM9EncMasterKey fromEncryptedPem(String password, byte[] pem) {
        return new SM9EncMasterKey(SM9V2.importPem(4, password, pem));
    }

    /**
     * 导出主公钥 PEM 字节。
     * @param compressed 是否压缩公钥点
     * @return 主公钥 PEM 字节串
     * @throws SM9Exception 密钥无效或后端不支持
     */
    public byte[] toPublicPem(boolean compressed) {
        lock.readLock().lock();
        try {
            return SM9V2.exportPem(5, handleLocked(), null, compressed);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 从 PEM 字节导入主公钥。
     * @param pem 主公钥 PEM 字节串
     * @return 只能执行公开操作的主公钥对象
     * @throws SM9Exception PEM 无效或后端不支持
     */
    public static SM9EncMasterKey fromPublicPem(byte[] pem) {
        return new SM9EncMasterKey(SM9V2.importPem(5, null, pem), true);
    }

    ReentrantReadWriteLock.ReadLock readLock() { return lock.readLock(); }

    /**
     * 按指定方案进行 IBE 加密。
     * @param plaintext 1 字节至 16 MiB 明文
     * @param id 接收方标识
     * @param options 加密参数
     * @return DER 密文
     * @throws SM9Exception 参数无效或加密失败
     */
    public byte[] encrypt(byte[] plaintext, String id, SM9EncryptOptions options) {
        return encryptForId(plaintext, SM9V2.id(id), options);
    }

    /**
     * 按原始标识进行 IBE 加密。
     * @param plaintext 1 字节至 16 MiB 明文
     * @param identityData 非空标识字节
     * @param options 加密参数
     * @return DER 密文
     * @throws SM9Exception 参数无效、密钥已关闭或加密失败
     */
    public byte[] encryptForId(byte[] plaintext, byte[] identityData, SM9EncryptOptions options) {
        byte[] idBytes = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        if (SM9Checks.requireNonEmpty(plaintext, "plaintext").length > SM9.MAX_SINGLE_IBE_PLAINTEXT_BYTES) {
            throw new SM9Exception("SM9 input too large");
        }
        int flags = SM9Checks.requireNonNull(options, "options").flags();
        lock.readLock().lock();
        try {
            return SM9V2.call(10, handleLocked(), flags, idBytes, plaintext);
        } finally {
            lock.readLock().unlock();
        }
    }
}
