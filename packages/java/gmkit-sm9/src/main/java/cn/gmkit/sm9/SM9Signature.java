package cn.gmkit.sm9;

import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * SM9 签名 / 验签上下文，支持流式 {@code update} 处理大数据。
 * <p>
 * 创建时通过 {@code doSign} 指定模式：{@code true} 为签名，{@code false} 为验签。
 * 使用完毕后应调用 {@link #close()} 释放 native 资源（推荐使用 try-with-resources）。
 * 内部使用独占锁串行化状态变更与 {@link #close()}，防止并发释放引发底层悬垂指针。
 *
 * <h2>典型用法</h2>
 * <pre>{@code
 * try (SM9Signature signer = new SM9Signature(true)) {
 *     signer.update(data);
 *     byte[] sig = signer.sign(signKey);
 * }
 * try (SM9Signature verifier = new SM9Signature(false)) {
 *     verifier.update(data);
 *     boolean ok = verifier.verify(sig, masterPublicKey, id);
 * }
 * }</pre>
 */
public final class SM9Signature implements AutoCloseable {

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private long ctx;

    private boolean closed;

    /** 当前上下文模式；true 为签名，false 为验签。 */
    private boolean doSign;

    /** sign/verify 完成后必须 reset 才能再次 update。 */
    private boolean finished;

    /**
     * 创建签名或验签上下文。
     *
     * @param doSign {@code true} 创建签名上下文，{@code false} 创建验签上下文
     * @throws SM9Exception native 不可用或上下文初始化失败时抛出
     */
    public SM9Signature(boolean doSign) {
        SM9Dispatcher.requireAvailable();
        long context = SM9Dispatcher.sm9SignCtxNew();
        if (context == 0L) {
            throw new SM9Exception(SM9Messages.operationReturnedNull("sign ctx new"));
        }
        this.ctx = context;
        this.doSign = doSign;
        try {
            init(context, doSign);
        } catch (RuntimeException ex) {
            SM9Dispatcher.sm9SignCtxFree(context);
            this.ctx = 0L;
            this.closed = true;
            throw ex;
        }
    }

    private void init(long context, boolean doSign) {
        int code = doSign
                ? SM9Dispatcher.sm9SignInit(context)
                : SM9Dispatcher.sm9VerifyInit(context);
        if (code != 1) {
            throw new SM9Exception(SM9Messages.operationFailed(doSign ? "sign init" : "verify init", code));
        }
    }

    /**
     * 重置上下文以复用，重新进入签名或验签模式。
     *
     * @param doSign {@code true} 重置为签名模式，{@code false} 重置为验签模式
     * @throws SM9Exception 上下文已关闭或 native 初始化失败时抛出
     */
    public void reset(boolean doSign) {
        lock.writeLock().lock();
        try {
            ctxLocked();
            // 先初始化新的 native context；失败时保留旧句柄和旧状态，避免半初始化对象继续被使用。
            long next = SM9Dispatcher.sm9SignCtxNew();
            if (next == 0L) {
                throw new SM9Exception(SM9Messages.operationReturnedNull("sign ctx reset"));
            }
            try {
                init(next, doSign);
            } catch (RuntimeException ex) {
                SM9Dispatcher.sm9SignCtxFree(next);
                throw ex;
            }
            long previous = ctx;
            ctx = next;
            SM9Dispatcher.sm9SignCtxFree(previous);
            this.doSign = doSign;
            this.finished = false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * 追加待处理数据。
     *
     * @param data 原始消息字节；允许零长度，不允许 {@code null}
     * @return 当前上下文，便于链式调用
     * @throws SM9Exception 数据为 null、上下文已完成/关闭或 native 更新失败时抛出
     */
    public SM9Signature update(byte[] data) {
        SM9Checks.requireNonNull(data, "data");
        return update(data, 0, data.length);
    }

    /**
     * 追加待处理数据的指定区间。
     *
     * @param data   数据缓冲
     * @param offset 起始偏移，单位 byte，范围 0 到 data.length
     * @param length 长度，单位 byte，允许 0，不得超过 data.length - offset
     * @return 当前上下文，便于链式调用
     * @throws SM9Exception 缓冲区范围无效、上下文已完成/关闭或 native 更新失败时抛出
     */
    public SM9Signature update(byte[] data, int offset, int length) {
        SM9Checks.requireRange(data, offset, length, "data range");
        lock.writeLock().lock();
        try {
            ensureReadyLocked();
            if (length == 0) {
                return this;
            }
            int code = doSign
                    ? SM9Dispatcher.sm9SignUpdate(ctx, data, offset, length)
                    : SM9Dispatcher.sm9VerifyUpdate(ctx, data, offset, length);
            if (code != 1) {
                throw new SM9Exception(SM9Messages.operationFailed(doSign ? "sign update" : "verify update", code));
            }
            return this;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * 使用用户签名私钥完成签名，输出 DER 编码的签名值。
     * 进入完成阶段后，无论成功与否都必须 reset 才可继续使用。
     * 参数或密钥句柄的前置检查失败不进入完成阶段，允许修正参数后重试。
     *
     * @param signKey 用户签名私钥
     * @return 签名值
     * @throws SM9Exception 私钥为空/已关闭、模式错误、上下文已完成/关闭或 native 签名失败时抛出
     */
    public byte[] sign(SM9SignKey signKey) {
        return sign(signKey, false);
    }

    /**
     * 结束分块签名，选择签名点格式。压缩需要能力等级 2。
     * 参数或能力检查失败时保留已输入的数据，进入签名阶段后需先 reset 才能重用。
     *
     * @param signKey 用户签名私钥
     * @param compressed 是否使用压缩点
     * @return DER 编码的签名
     * @throws SM9Exception 上下文、密钥或能力不满足要求，或签名失败
     */
    public byte[] sign(SM9SignKey signKey, boolean compressed) {
        lock.writeLock().lock();
        try {
            ensureModeLocked(true, "sign");
            SM9Checks.requireNonNull(signKey, "signKey");
            signKey.readLock().lock();
            try {
                long keyHandle = signKey.handleLocked();
                // Reject unsupported compression before consuming a v1 context.
                if (compressed) SM9V2.backend();
                finished = true;
                byte[] signature = compressed
                        ? SM9V2.call(14, ctx, 0, java.nio.ByteBuffer.allocate(Long.BYTES).putLong(keyHandle).array(),
                                SM9V2.EMPTY)
                        : SM9Dispatcher.sm9SignFinish(ctx, keyHandle);
                if (signature == null) {
                    throw new SM9Exception(SM9Messages.operationReturnedNull("sign finish"));
                }
                return signature;
            } finally {
                signKey.readLock().unlock();
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * 使用公开主密钥与用户标识完成验签。
     * 进入完成阶段后，即使返回 false，也必须 reset 才可继续使用。
     * 参数或密钥句柄的前置检查失败不进入完成阶段，允许修正参数后重试。
     *
     * @param signature       DER 编码签名字节，不允许 {@code null} 或零长度
     * @param masterPublicKey 公开主密钥
     * @param id              签名者用户标识，按标准 UTF-8 逐字节编码（允许包含内嵌 NUL，不能为空白）
     * @return 验证通过返回 {@code true}；签名不匹配或 DER 解码失败统一返回 {@code false}
     * @throws SM9Exception 参数无效、主公钥已关闭、模式错误或上下文已完成/关闭时抛出
     */
    public boolean verify(byte[] signature, SM9SignMasterKey masterPublicKey, String id) {
        return verifyForId(signature, masterPublicKey, SM9V2.id(id));
    }

    /**
     * 使用原始标识验签。
     * @param signature DER 签名
     * @param masterPublicKey 签名主公钥
     * @param identityData 原始标识字节
     * @return 签名是否有效
     */
    public boolean verifyForId(byte[] signature, SM9SignMasterKey masterPublicKey, byte[] identityData) {
        lock.writeLock().lock();
        try {
            ensureModeLocked(false, "verify");
            SM9Checks.requireNonEmpty(signature, "signature");
            SM9Checks.requireNonNull(masterPublicKey, "masterPublicKey");
            byte[] idBytes = SM9Checks.requireNonEmpty(identityData, "identityData").clone();
            masterPublicKey.readLock().lock();
            try {
                long keyHandle = masterPublicKey.handleLocked();
                finished = true;
                int code = SM9Dispatcher.sm9VerifyFinish(ctx, signature, keyHandle, idBytes);
                return code == 1;
            } finally {
                masterPublicKey.readLock().unlock();
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    private void ensureReadyLocked() {
        ctxLocked();
        if (finished) {
            throw new SM9Exception(SM9Messages.signatureFinished());
        }
    }

    private void ensureModeLocked(boolean requiredMode, String operation) {
        ensureReadyLocked();
        if (doSign != requiredMode) {
            throw new SM9Exception(SM9Messages.wrongSignatureMode(operation, doSign));
        }
    }

    private long ctxLocked() {
        if (closed || ctx == 0L) {
            throw new SM9Exception(SM9Messages.handleClosed("SM9Signature"));
        }
        return ctx;
    }

    /**
     * 释放底层 native 资源。重复调用安全。
     */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            if (!closed && ctx != 0L) {
                long toFree = ctx;
                ctx = 0L;
                closed = true;
                SM9Dispatcher.sm9SignCtxFree(toFree);
            } else {
                ctx = 0L;
                closed = true;
            }
        } finally {
            lock.writeLock().unlock();
        }
    }
}
