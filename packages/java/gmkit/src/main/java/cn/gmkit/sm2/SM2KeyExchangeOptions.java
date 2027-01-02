package cn.gmkit.sm2;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

/**
 * SM2 密钥交换选项。
 * <p>
 * 用于控制协商角色、输出密钥位数、双方用户标识以及确认标签。
 */
public final class SM2KeyExchangeOptions {

    private final boolean initiator;
    private final int keyBits;
    private final String selfId;
    private final String peerId;
    private final byte[] selfIdBytes;
    private final byte[] peerIdBytes;
    private final byte[] confirmationTag;

    private SM2KeyExchangeOptions(Builder builder) {
        this.initiator = builder.initiator;
        this.keyBits = builder.keyBits;
        this.selfIdBytes = Bytes.clone(builder.selfIdBytes);
        this.peerIdBytes = Bytes.clone(builder.peerIdBytes);
        this.selfId = builder.selfIdBytes != null ? null : builder.selfId;
        this.peerId = builder.peerIdBytes != null ? null : builder.peerId;
        this.confirmationTag = Bytes.clone(builder.confirmationTag);
    }

    /**
     * 创建构建器
     *
     * @return 构建器实例
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * 当前参与方是否为协议发起方。
     *
     * @return 发起方返回 {@code true}，响应方返回 {@code false}
     */
    public boolean initiator() {
        return initiator;
    }

    /**
     * 获取派生密钥位数。
     *
     * @return 正整数位数；构建器默认值为 128
     */
    public int keyBits() {
        return keyBits;
    }

    /**
     * 获取己方文本用户标识。
     * <p>
     * 通过字符串入口配置（或沿用默认配置）时返回非空字符串（{@code null} 与空字符串已回退为默认标识）；
     * 通过 {@link Builder#selfIdBytes(byte[])} 显式配置原始字节身份时返回 {@code null}，请改用 {@link #selfIdBytes()} 读取原始字节。
     *
     * @return 己方文本用户标识；通过原始字节配置时返回 {@code null}
     */
    public String selfId() {
        return selfId;
    }

    /**
     * 获取对方文本用户标识。
     * <p>
     * 通过字符串入口配置（或沿用默认配置）时返回非空字符串（{@code null} 与空字符串已回退为默认标识）；
     * 通过 {@link Builder#peerIdBytes(byte[])} 显式配置原始字节身份时返回 {@code null}，请改用 {@link #peerIdBytes()} 读取原始字节。
     *
     * @return 对方文本用户标识；通过原始字节配置时返回 {@code null}
     */
    public String peerId() {
        return peerId;
    }

    /**
     * 获取己方用户标识原始字节。
     * <p>
     * 若通过 {@link Builder#selfIdBytes(byte[])} 显式设置，则原样返回其防御性拷贝（含显式空字节数组）；
     * 否则返回 {@link #selfId()} 的 UTF-8 编码字节。
     *
     * @return 己方用户标识字节数组副本
     */
    public byte[] selfIdBytes() {
        return selfIdBytes != null ? Bytes.clone(selfIdBytes) : SM2Domain.userIdBytes(selfId);
    }

    /**
     * 获取对方用户标识原始字节。
     * <p>
     * 若通过 {@link Builder#peerIdBytes(byte[])} 显式设置，则原样返回其防御性拷贝（含显式空字节数组）；
     * 否则返回 {@link #peerId()} 的 UTF-8 编码字节。
     *
     * @return 对方用户标识字节数组副本
     */
    public byte[] peerIdBytes() {
        return peerIdBytes != null ? Bytes.clone(peerIdBytes) : SM2Domain.userIdBytes(peerId);
    }

    /**
     * 获取发起方 A 用于验证响应方 B 的 S1 确认标签。
     *
     * @return 确认标签的防御性拷贝；未设置时返回 {@code null}
     */
    public byte[] confirmationTag() {
        return Bytes.clone(confirmationTag);
    }

    /**
     * SM2 密钥交换选项构建器。
     */
    public static final class Builder {
        private boolean initiator;
        private int keyBits = 128;
        private String selfId = SM2.DEFAULT_USER_ID;
        private String peerId = SM2.DEFAULT_USER_ID;
        private byte[] selfIdBytes;
        private byte[] peerIdBytes;
        private byte[] confirmationTag;

        private Builder() {
        }

        /**
         * 设置是否为发起方。
         *
         * @param initiator 为 {@code true} 时表示当前一方是协商发起者
         * @return 当前构建器
         */
        public Builder initiator(boolean initiator) {
            this.initiator = initiator;
            return this;
        }

        /**
         * 设置输出密钥位数。
         *
         * @param keyBits 输出密钥位数
         * @return 当前构建器
         */
        public Builder keyBits(int keyBits) {
            this.keyBits = keyBits;
            return this;
        }

        /**
         * 设置己方用户标识。
         *
         * @param selfId 己方用户标识；传入 {@code null} 或空字符串时回退为默认用户标识
         * @return 当前构建器
         */
        public Builder selfId(String selfId) {
            this.selfId = selfId == null || selfId.isEmpty() ? SM2.DEFAULT_USER_ID : selfId;
            this.selfIdBytes = null;
            return this;
        }

        /**
         * 设置己方原始二进制用户标识（支持非 UTF-8 字节及显式 0 字节空标识 {@code new byte[0]}）。
         *
         * @param selfIdBytes 己方原始用户标识字节（长度必须小于 8192 字节，不可为 {@code null}）
         * @return 当前构建器
         * @throws GmkitException 参数为 {@code null} 或长度大于等于 8192 字节时抛出
         */
        public Builder selfIdBytes(byte[] selfIdBytes) {
            byte[] safe = Bytes.requireNonNull(selfIdBytes, "SM2 selfIdBytes");
            if (safe.length >= 8192) {
                throw new GmkitException(Messages.sm2UserIdTooLong());
            }
            this.selfIdBytes = Bytes.clone(safe);
            return this;
        }

        /**
         * 设置对方用户标识。
         *
         * @param peerId 对方用户标识；传入 {@code null} 或空字符串时回退为默认用户标识
         * @return 当前构建器
         */
        public Builder peerId(String peerId) {
            this.peerId = peerId == null || peerId.isEmpty() ? SM2.DEFAULT_USER_ID : peerId;
            this.peerIdBytes = null;
            return this;
        }

        /**
         * 设置对方原始二进制用户标识（支持非 UTF-8 字节及显式 0 字节空标识 {@code new byte[0]}）。
         *
         * @param peerIdBytes 对方原始用户标识字节（长度必须小于 8192 字节，不可为 {@code null}）
         * @return 当前构建器
         * @throws GmkitException 参数为 {@code null} 或长度大于等于 8192 字节时抛出
         */
        public Builder peerIdBytes(byte[] peerIdBytes) {
            byte[] safe = Bytes.requireNonNull(peerIdBytes, "SM2 peerIdBytes");
            if (safe.length >= 8192) {
                throw new GmkitException(Messages.sm2UserIdTooLong());
            }
            this.peerIdBytes = Bytes.clone(safe);
            return this;
        }

        /**
     * 设置响应方 B 返回的 S1，供发起方 A 验证。
         *
         * @param confirmationTag 响应方 B 返回的 S1 确认标签
         * @return 当前构建器
         */
        public Builder confirmationTag(byte[] confirmationTag) {
            this.confirmationTag = Bytes.clone(confirmationTag);
            return this;
        }

        /**
         * 构建不可变的密钥交换选项对象。
         *
         * @return SM2 密钥交换选项
         */
        public SM2KeyExchangeOptions build() {
            return new SM2KeyExchangeOptions(this);
        }
    }
}
