package cn.gmkit.sm9;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/** Standalone JVM. Run with node tests/test-jvm.mjs and JDK 22+. */
public final class SM9FfiTest {
    private static native int sm9Panic(long context);

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("SM9 native boundary check failed");
    }

    public static void main(String[] args) throws Throwable {
        System.load(args[0]);
        Linker linker = Linker.nativeLinker();
        MethodHandle panic = linker.downcallHandle(
                SymbolLookup.loaderLookup().find("gmkit_sm9_test_panic").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, JAVA_LONG));

        check(SM9NativeBridgeV2.sm9AbiVersion() == 2);
        byte[] empty = {};
        byte[] id = {123};
        long master = SM9NativeBridge.sm9EncMasterKeyGenerate();
        long user = SM9NativeBridge.sm9EncMasterKeyExtractKey(master, id);
        check(master > 0 && user > 0);
        try {
            check(SM9NativeBridgeV2.sm9Call(12, master, 16, id, null) == null);
            byte[] kem = SM9NativeBridgeV2.sm9Call(12, master, 65536 | 16, id, empty);
            check(kem.length == 33 + 16);
            byte[] raw = java.util.Arrays.copyOf(kem, 33);
            byte[] key = SM9NativeBridgeV2.sm9Call(13, user, 16, id, raw);
            check(java.util.Arrays.equals(key, java.util.Arrays.copyOfRange(kem, 33, 49)));
            long session = SM9NativeBridgeV2.sm9Open(20, user, 16, id, new byte[]{42});
            check(session > 0);
            check(SM9NativeBridgeV2.sm9Call(21, session, 0, empty, empty).length == 65);
            SM9NativeBridgeV2.sm9Close(session);
            check(SM9NativeBridgeV2.sm9Call(21, session, 0, empty, empty) == null);
            for (int op : new int[]{22, 23}) {
                for (byte[] invalid : new byte[][]{null, new byte[33]}) {
                    session = SM9NativeBridgeV2.sm9Open(20, user, 16, id, new byte[]{42});
                    check(session > 0);
                    check(SM9NativeBridgeV2.sm9Call(21, session, 0, empty, invalid) == null);
                    check(SM9NativeBridgeV2.sm9Call(21, session, 0, empty, empty).length == 65);
                    check(SM9NativeBridgeV2.sm9Call(op, session, 0, empty, invalid) == null);
                    check(SM9NativeBridgeV2.sm9Call(21, session, 0, empty, empty) == null);
                }
            }
        } finally {
            SM9NativeBridge.sm9EncKeyFree(user);
            SM9NativeBridge.sm9EncMasterKeyFree(master);
        }
        for (boolean jni : new boolean[]{true, false}) {
            long context = SM9NativeBridge.sm9SignCtxNew();
            check(context > 0);
            try {
                check(SM9NativeBridge.sm9SignInit(context) == 1);
                byte[] data = {1, 2};
                check(SM9NativeBridge.sm9SignUpdate(context, null, 0, 0) == 0);
                check(SM9NativeBridge.sm9SignUpdate(context, data, -1, 0) == 0);
                check(SM9NativeBridge.sm9SignUpdate(context, data, 1, -1) == 0);
                check(SM9NativeBridge.sm9SignUpdate(context, data, Integer.MAX_VALUE, 1) == 0);
                check(SM9NativeBridge.sm9SignUpdate(context, data, 1, Integer.MAX_VALUE) == 0);
                check(SM9NativeBridge.sm9SignUpdate(context, data, data.length, 0) == 1);
                check(SM9NativeBridge.sm9SignUpdate(context, data, 1, 1) == 1);
                check((jni ? sm9Panic(context) : (int) panic.invokeExact(context)) == 0);
                check(SM9NativeBridge.sm9SignUpdate(context, data, 0, 0) == 0);
                check(SM9NativeBridge.sm9SignInit(context) == 0);
            } finally {
                SM9NativeBridge.sm9SignCtxFree(context);
            }
        }
        System.out.println("JNI and C unwind containment passed");
    }
}

// Only the signatures exercised above are required for this isolated process.
final class SM9NativeBridge {
    static native long sm9EncMasterKeyGenerate();
    static native long sm9EncMasterKeyExtractKey(long master, byte[] id);
    static native void sm9EncMasterKeyFree(long master);
    static native void sm9EncKeyFree(long user);
    static native long sm9SignCtxNew();
    static native int sm9SignInit(long context);
    static native int sm9SignUpdate(long context, byte[] data, int offset, int length);
    static native void sm9SignCtxFree(long context);
}

final class SM9NativeBridgeV2 {
    static native int sm9AbiVersion();
    static native long sm9Open(int op, long handle, int flags, byte[] a, byte[] b);
    static native byte[] sm9Call(int op, long handle, int flags, byte[] a, byte[] b);
    static native void sm9Close(long session);
}
