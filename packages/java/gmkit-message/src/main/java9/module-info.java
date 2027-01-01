/** GB/T 35275 和 GB/T 47471 消息格式及收发接口。 */
module cn.gmkit.message {
    // 消息 API 直接使用 SM4CipherMode 及 SM9 密钥类型。
    requires transitive cn.gmkit;
    requires transitive cn.gmkit.sm9;
    requires org.bouncycastle.provider;

    exports cn.gmkit.message;
}
