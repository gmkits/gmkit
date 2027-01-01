/**
 * GB/T 35275—2026 和 GB/T 47471—2026 消息容器。
 *
 * <p>从 {@link cn.gmkit.message.GmMessage#parse(byte[])} 读取完整 DER。
 * 格式检查、签名验证、证书或标识的信任判断各自独立。
 * 收发双方应在协议中约定消息类型、签封版本、用户标识和鉴别属性。
 * 用于接收鉴别信封的应用应固定使用
 * {@link cn.gmkit.message.Envelopes#openAuthenticated(cn.gmkit.message.GmMessage, cn.gmkit.message.RecipientKey)}。
 *
 * <p>消息所含公钥或标识本身不能证明来源。SM9 主密钥和用户密钥由调用方持有并关闭。
 */
package cn.gmkit.message;
