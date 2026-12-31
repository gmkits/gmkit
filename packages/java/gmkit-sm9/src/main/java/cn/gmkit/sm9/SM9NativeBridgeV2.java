package cn.gmkit.sm9;

/** Extended JNI ABI. Keep the original bridge and its short names unchanged. */
final class SM9NativeBridgeV2 {
    private SM9NativeBridgeV2() {}

    static native int sm9AbiVersion();
    static native long sm9Open(int op, long handle, int flags, byte[] a, byte[] b);
    static native byte[] sm9Call(int op, long handle, int flags, byte[] a, byte[] b);
    static native void sm9Close(long handle);
}
