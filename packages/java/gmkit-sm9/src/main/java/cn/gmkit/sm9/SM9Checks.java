package cn.gmkit.sm9;

import java.nio.charset.StandardCharsets;

/**
 * SM9 模块内部参数检查工具，统一空值与空白处理并抛出 {@link SM9Exception}。
 */
final class SM9Checks {

    private SM9Checks() {
    }

    static <T> T requireNonNull(T value, String label) {
        if (value == null) {
            throw new SM9Exception(SM9Messages.nullValue(label));
        }
        return value;
    }

    static String requireNonBlank(String value, String label) {
        requireNonNull(value, label);
        boolean hasNonWhitespace = false;
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isWhitespace(value.charAt(i))) {
                hasNonWhitespace = true;
                break;
            }
        }
        if (!hasNonWhitespace) {
            throw new SM9Exception(SM9Messages.blankValue(label));
        }
        // SM9 的 ID、PEM 路径和口令都属于逐字节输入；校验不能静默改变调用方内容，也不误将 '\0' 视为空白剥离。
        return value;
    }

    static byte[] utf8Bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] utf8CString(String value, String label) {
        String checked = requireNonBlank(value, label);
        if (checked.indexOf('\0') >= 0) {
            throw new SM9Exception(SM9Messages.nulCharacter(label));
        }
        return utf8Bytes(checked);
    }

    static byte[] requireNonEmpty(byte[] value, String label) {
        requireNonNull(value, label);
        if (value.length == 0) {
            throw new SM9Exception(SM9Messages.emptyValue(label));
        }
        return value;
    }

    static void requireBoundId(byte[] boundId, byte[] expectedId) {
        if (!java.util.Arrays.equals(boundId, requireNonEmpty(expectedId, "expectedId"))) {
            throw new SM9Exception("SM9 key identity mismatch");
        }
    }

    static byte[] requireRange(byte[] value, int offset, int length, String label) {
        requireNonNull(value, label);
        // 先比较剩余长度，避免 offset + length 在 int 范围内溢出。
        if (offset < 0 || length < 0 || offset > value.length || length > value.length - offset) {
            throw new SM9Exception(SM9Messages.invalidRange(label, offset, length, value.length));
        }
        return value;
    }
}
