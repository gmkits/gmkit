package cn.gmkit.sm9;

/**
 * SM9 模块运行时异常。
 * <p>
 * 无论底层激活 JNI、Project Panama FFM 还是基于 Bouncy Castle 的 Pure-Java 后端，参数错误、后端不可用、加解密失败、
 * 密钥导入导出失败以及底层密码操作失败均统一抛出该异常，便于业务侧集中兜底。
 * <p>
 * 验签输入校验失败、句柄关闭或上下文状态错误会抛出此异常。进入密码验签逻辑后，
 * 签名不匹配、群点非法或 DER 解析失败统一返回 {@code false}；
 * 不能仅凭 {@code false} 区分这些原因。JVM 致命错误（如 {@link OutOfMemoryError}）不会被包装为此异常。
 */
public class SM9Exception extends RuntimeException {

    /**
     * 使用错误消息创建异常。
     *
     * @param message 错误消息
     */
    public SM9Exception(String message) {
        super(message);
    }

    /**
     * 使用错误消息和根因创建异常。
     *
     * @param message 错误消息
     * @param cause   根因异常
     */
    public SM9Exception(String message, Throwable cause) {
        super(message, cause);
    }
}
