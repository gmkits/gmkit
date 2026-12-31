package cn.gmkit.kdf;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

/**
 * RFC 9106 Argon2id（v0x13）口令硬化与密钥派生不可变配置项。
 */
public final class Argon2idOptions {

    /** 默认迭代时间开销（{@code t = 3}）。 */
    public static final int DEFAULT_TIME_COST = 3;

    /** 默认内存开销（{@code m = 65536 KiB = 64 MiB}）。 */
    public static final int DEFAULT_MEMORY_COST_KIB = 65536;

    /** 默认并行通道数（{@code p = 1}）。 */
    public static final int DEFAULT_PARALLELISM = 1;

    /** 默认派生密钥输出长度（{@code 32} 字节）。 */
    public static final int DEFAULT_TAG_LENGTH = 32;

    private static final Argon2idOptions DEFAULTS = builder().build();

    private final int timeCost;
    private final int memoryCostKiB;
    private final int parallelism;
    private final int tagLength;
    private final byte[] secret;
    private final byte[] associatedData;

    private Argon2idOptions(Builder builder) {
        if (builder.timeCost < 1 || builder.timeCost > 1_000_000) {
            throw new GmkitException(Messages.bilingual(
                "Argon2id timeCost 必须在 1..1000000 之间",
                "Invalid Argon2id timeCost: expected 1..1000000"));
        }
        if (builder.parallelism < 1 || builder.parallelism > 255) {
            throw new GmkitException(Messages.bilingual(
                "Argon2id parallelism 必须在 1..255 之间",
                "Invalid Argon2id parallelism: expected 1..255"));
        }
        int minMemory = 8 * builder.parallelism;
        if (builder.memoryCostKiB < minMemory || builder.memoryCostKiB > 4_194_304) {
            throw new GmkitException(Messages.bilingual(
                "Argon2id memoryCostKiB 必须在 " + minMemory + "..4194304 KiB 之间",
                "Invalid Argon2id memoryCostKiB: expected " + minMemory + "..4194304"));
        }
        if (builder.tagLength < 4 || builder.tagLength > 1024) {
            throw new GmkitException(Messages.bilingual(
                "Argon2id tagLength 必须在 4..1024 字节之间",
                "Invalid Argon2id tagLength: expected 4..1024"));
        }
        this.timeCost = builder.timeCost;
        this.memoryCostKiB = builder.memoryCostKiB;
        this.parallelism = builder.parallelism;
        this.tagLength = builder.tagLength;
        this.secret = Bytes.clone(builder.secret);
        this.associatedData = Bytes.clone(builder.associatedData);
    }

    /**
     * 获取推荐默认配置（{@code t=3, m=65536 KiB, p=1, tagLength=32}）。
     *
     * @return 默认 {@link Argon2idOptions}
     */
    public static Argon2idOptions defaults() {
        return DEFAULTS;
    }

    /**
     * 创建 {@link Argon2idOptions} 构建器。
     *
     * @return 新建构建器实例
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * 获取迭代时间开销 {@code t}。
     *
     * @return 时间开销轮数
     */
    public int timeCost() {
        return timeCost;
    }

    /**
     * 获取以 KiB 为单位的内存开销 {@code m}。
     *
     * @return 内存开销（KiB）
     */
    public int memoryCostKiB() {
        return memoryCostKiB;
    }

    /**
     * 获取并行通道数 {@code p}。
     *
     * @return 并行度
     */
    public int parallelism() {
        return parallelism;
    }

    /**
     * 获取输出字节数。
     *
     * @return 输出派生密钥长度（字节）
     */
    public int tagLength() {
        return tagLength;
    }

    /**
     * 获取可选服务端密钥（pepper / secret）副本。
     *
     * @return 密钥字节副本，未配置时返回 {@code null}
     */
    public byte[] secret() {
        return Bytes.clone(secret);
    }

    /**
     * 获取可选关联数据（associated data）副本。
     *
     * @return 关联数据字节副本，未配置时返回 {@code null}
     */
    public byte[] associatedData() {
        return Bytes.clone(associatedData);
    }

    /**
     * {@link Argon2idOptions} 链式构建器。
     */
    public static final class Builder {
        private int timeCost = DEFAULT_TIME_COST;
        private int memoryCostKiB = DEFAULT_MEMORY_COST_KIB;
        private int parallelism = DEFAULT_PARALLELISM;
        private int tagLength = DEFAULT_TAG_LENGTH;
        private byte[] secret;
        private byte[] associatedData;

        /**
         * 创建默认参数构建器。
         */
        public Builder() {
        }

        /**
         * 设置迭代轮数 {@code t}。
         *
         * @param timeCost 迭代轮数（{@code >= 1}）
         * @return 当前构建器
         */
        public Builder timeCost(int timeCost) {
            this.timeCost = timeCost;
            return this;
        }

        /**
         * 设置内存开销（单位 KiB）。
         *
         * @param memoryCostKiB 内存大小（KiB，{@code >= 8 * parallelism}）
         * @return 当前构建器
         */
        public Builder memoryCostKiB(int memoryCostKiB) {
            this.memoryCostKiB = memoryCostKiB;
            return this;
        }

        /**
         * 设置并行通道数 {@code p}。
         *
         * @param parallelism 并行通道数（{@code 1..255}）
         * @return 当前构建器
         */
        public Builder parallelism(int parallelism) {
            this.parallelism = parallelism;
            return this;
        }

        /**
         * 设置输出字节数。
         *
         * @param tagLength 输出字节数（{@code 4..1024}）
         * @return 当前构建器
         */
        public Builder tagLength(int tagLength) {
            this.tagLength = tagLength;
            return this;
        }

        /**
         * 设置可选服务端胡椒密钥（secret {@code K}）。
         *
         * @param secret 胡椒密钥字节
         * @return 当前构建器
         */
        public Builder secret(byte[] secret) {
            this.secret = Bytes.clone(secret);
            return this;
        }

        /**
         * 设置可选关联上下文数据（associated data {@code X}）。
         *
         * @param associatedData 关联数据字节
         * @return 当前构建器
         */
        public Builder associatedData(byte[] associatedData) {
            this.associatedData = Bytes.clone(associatedData);
            return this;
        }

        /**
         * 校验并构建不可变 {@link Argon2idOptions}。
         *
         * @return 构建完成的 {@link Argon2idOptions}
         * @throws GmkitException 参数违反 RFC 9106 范围约束时抛出
         */
        public Argon2idOptions build() {
            return new Argon2idOptions(this);
        }
    }
}
