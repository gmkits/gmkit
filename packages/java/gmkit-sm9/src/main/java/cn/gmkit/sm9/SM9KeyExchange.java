package cn.gmkit.sm9;

import java.util.Arrays;

/**
 * 单次 SM9 密钥交换会话，身份域固定为 03。双方先交换 {@link #publicPoint()}。
 * 开启确认时，响应方先调用 receive，发起方校验 S1 后回送 S2，响应方再调用 confirm。
 * 必须关闭会话并清除已取出的密钥副本。
 */
public final class SM9KeyExchange implements AutoCloseable {
    private final boolean initiator;
    private final boolean confirm;
    private final int length;
    private long handle;
    private boolean received;
    private byte[] secret;

    SM9KeyExchange(long key, String own, String peer, boolean initiator, int length,
                   boolean confirm, boolean compressed) {
        this.initiator = initiator;
        this.confirm = confirm;
        this.length = SM9V2.length(length);
        int flags = length | (initiator ? 0 : 131072) | (confirm ? 262144 : 0) | (compressed ? 65536 : 0);
        handle = SM9V2.open(20, key, flags, SM9V2.id(own), SM9V2.id(peer));
    }

    private void require(boolean valid) {
        if (!valid || handle == 0) throw new SM9Exception("Invalid SM9 exchange state");
    }

    /**
     * 读取要发送给对端的临时公钥点。
     * @return G1 裸点
     * @throws SM9Exception 会话已关闭或已接收对端数据
     */
    public synchronized byte[] publicPoint() {
        require(!received);
        return SM9V2.call(21, handle, 0, SM9V2.EMPTY, SM9V2.EMPTY);
    }

    /**
     * 处理对端临时点，并在启用确认时生成发往对端的确认值。出错会关闭会话。
     * @param peerPoint 对端 G1 裸点
     * @param s1 开启确认的发起方传入响应方 S1，其他情况传空数组
     * @return 响应方的 S1 或发起方的 S2，未启用确认时为空数组
     * @throws SM9Exception 输入、状态或确认值无效
     */
    public synchronized byte[] receive(byte[] peerPoint, byte[] s1) {
        boolean ok = false;
        try {
            require(!received);
            SM9V2.pointShape(peerPoint);
            require(s1 != null && s1.length == (initiator && confirm ? 32 : 0));
            byte[] reply = SM9V2.call(22, handle, 0, peerPoint, s1);
            received = true;
            if (confirm && !initiator) {
                require(reply.length == 32);
                ok = true;
                return reply;
            }
            try {
                require(reply.length == length + (confirm ? 32 : 0));
                secret = Arrays.copyOf(reply, length);
                byte[] out = Arrays.copyOfRange(reply, length, reply.length);
                ok = true;
                return out;
            } finally {
                Arrays.fill(reply, (byte) 0);
            }
        } finally {
            if (!ok) {
                closeQuietly();
            }
        }
    }

    /**
     * 响应方校验发起方的确认值，失败会关闭会话。
     * @param s2 32 字节确认值
     * @throws SM9Exception 状态或确认值无效
     */
    public synchronized void confirm(byte[] s2) {
        boolean ok = false;
        try {
            require(confirmedResponder() && s2 != null && s2.length == 32);
            secret = SM9V2.call(23, handle, 0, s2, SM9V2.EMPTY);
            require(secret.length == length);
            ok = true;
        } finally {
            if (!ok) {
                closeQuietly();
            }
        }
    }

    private void closeQuietly() {
        try {
            close();
        } catch (Throwable ignored) {
            // 保留原始失败异常。
        }
    }

    private boolean confirmedResponder() {
        return confirm && !initiator && received && secret == null;
    }

    /**
     * 读取已完成交换的会话密钥。
     * @return 会话密钥副本
     * @throws SM9Exception 交换未完成、仍需确认或会话已关闭
     */
    public synchronized byte[] keyBytes() {
        require(secret != null);
        return secret.clone();
    }

    /** 擦除密钥并释放会话句柄，可重复调用。 */
    @Override
    public synchronized void close() {
        if (secret != null) Arrays.fill(secret, (byte) 0);
        secret = null;
        long current = handle;
        handle = 0;
        if (current != 0) SM9V2.backend().sm9Close(current);
    }
}
