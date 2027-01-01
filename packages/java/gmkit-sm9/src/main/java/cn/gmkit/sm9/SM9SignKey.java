package cn.gmkit.sm9;

import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * SM9 用户签名私钥。
 * <p>
 * 由 {@link SM9SignMasterKey#extractKey(String)} 派生，或从加密 PEM 文件导入。
 * 持有一个指向 native 资源的句柄，使用完毕后应调用 {@link #close()} 释放（推荐使用
 * try-with-resources）。
 * 内部通过读写锁协调句柄访问与 {@link #close()}，避免并发释放导致底层悬垂指针或重复释放。
 */
public final class SM9SignKey implements AutoCloseable {

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private final String id;
    private final byte[] binaryId;

    private long handle;

    private boolean closed;

    SM9SignKey(long handle, String id) {
        this(handle, id, null);
    }

    SM9SignKey(long handle, String id, byte[] binaryId) {
        this.handle = handle;
        this.id = id;
        this.binaryId = binaryId == null ? null : binaryId.clone();
    }

    /**
     * 返回该签名私钥对应的用户标识（ID）。
     *
     * @return 文本标识，使用原始字节派生、按原始字节导入或未绑定时返回 {@code null}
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
     * 将该签名私钥以口令加密为 PEM 文件。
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
            int code = SM9Dispatcher.sm9SignKeyInfoEncryptToPem(handleLocked(), password, file);
            if (code != 1) {
                throw new SM9Exception(SM9Messages.pemIo("sign key export", file));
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
     * 从加密 PEM 文件导入用户签名私钥。
     *
     * @param password 解密口令
     * @param file     PEM 文件路径
     * @param id       该私钥对应的用户标识，可为 {@code null}
     * @return 导入的签名私钥
     * @throws SM9Exception native 不可用、参数无效、口令错误或 PEM 读取失败时抛出
     */
    public static SM9SignKey importEncryptedPrivateKeyInfoPem(String password, String file, String id) {
        return new SM9SignKey(importKey(password, file), id);
    }

    /**
     * 从 PEM 文件导入私钥并关联原始标识。文件本身不含标识，调用方需确认密钥归属。
     * @param password 解密口令
     * @param file PEM 文件路径
     * @param identityData 非空原始用户标识
     * @return 需关闭的私钥对象
     * @throws SM9Exception 标识无效或导入失败
     */
    public static SM9SignKey importEncryptedPrivateKeyInfoPemForId(String password, String file,
                                                               byte[] identityData) {
        byte[] id = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        return new SM9SignKey(importKey(password, file), null, id);
    }

    private static long importKey(String password, String file) {
        SM9Dispatcher.requireAvailable();
        SM9Checks.requireNonBlank(password, "password");
        SM9Checks.requireNonBlank(file, "file");
        long handle = SM9Dispatcher.sm9SignKeyInfoDecryptFromPem(password, file);
        if (handle == 0L) {
            throw new SM9Exception(SM9Messages.pemIo("sign key import", file));
        }
        return handle;
    }

    ReentrantReadWriteLock.ReadLock readLock() {
        return lock.readLock();
    }

    long handleLocked() {
        if (closed || handle == 0L) {
            throw new SM9Exception(SM9Messages.handleClosed("SM9SignKey"));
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
                SM9Dispatcher.sm9SignKeyFree(toFree);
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
            return SM9V2.exportPem(3, handleLocked(), password, false);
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
    public static SM9SignKey fromEncryptedPemForId(String password, byte[] pem, byte[] identityData) {
        byte[] id = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
        return new SM9SignKey(SM9V2.importPem(3, password, pem), null, id);
    }

    /**
     * 从加密 PEM 字节导入私钥。
     * @param password 非空解密口令
     * @param pem 加密 PEM 字节串
     * @param id 密钥所属的用户标识，未提供时可传 {@code null}
     * @return 需关闭的私钥对象
     * @throws SM9Exception 口令或 PEM 无效，或后端不支持
     */
    public static SM9SignKey fromEncryptedPem(String password, byte[] pem, String id) {
        if (id != null) SM9Checks.requireNonBlank(id, "id");
        return new SM9SignKey(SM9V2.importPem(3, password, pem), id);
    }
}
