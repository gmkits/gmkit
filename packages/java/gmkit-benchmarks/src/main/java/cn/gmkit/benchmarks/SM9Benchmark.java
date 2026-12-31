package cn.gmkit.benchmarks;

import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9EncKey;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9SignKey;
import cn.gmkit.sm9.SM9SignMasterKey;
import cn.gmkit.sm9.Sm9KemEncapsulation;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/** 复用密钥的 SM9 门面基准。每个工作线程独享句柄，预热前验证操作结果。 */
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class SM9Benchmark {
    private static final String ALICE = "Alice";
    private static final String BOB = "Bob";
    private final byte[] message = new byte[64];
    private SM9SignMasterKey signMaster;
    private SM9SignKey signer;
    private SM9EncMasterKey encMaster;
    private SM9EncKey recipient;
    private byte[] signature;
    private byte[] ciphertext;
    private byte[] encapsulation;

    @Setup
    public void setUp() {
        if (!SM9.isAvailable()) {
            throw new IllegalStateException(SM9.nativeLoadErrorMessage());
        }
        signMaster = SM9.generateSignMasterKey();
        signer = signMaster.extractKey(ALICE);
        encMaster = SM9.generateEncMasterKey();
        recipient = encMaster.extractKey(BOB);
        for (int i = 0; i < message.length; i++) {
            message[i] = (byte) i;
        }
        signature = sign();
        ciphertext = encrypt();
        if (!verify() || !Arrays.equals(message, decrypt())) {
            throw new IllegalStateException("SM9 signature or IBE round trip failed");
        }
        try (Sm9KemEncapsulation kem = SM9.kemEncapsulate(encMaster, BOB, 32)) {
            encapsulation = kem.ciphertextBytes();
            byte[] expected = kem.keyBytes();
            byte[] actual = SM9.kemDecapsulate(recipient, encapsulation, 32);
            try {
                if (!Arrays.equals(expected, actual)) {
                    throw new IllegalStateException("SM9 KEM round trip failed");
                }
            } finally {
                Arrays.fill(expected, (byte) 0);
                Arrays.fill(actual, (byte) 0);
            }
        }
    }

    @TearDown
    public void tearDown() {
        recipient.close();
        encMaster.close();
        signer.close();
        signMaster.close();
    }

    @Benchmark
    public byte[] sign() {
        return SM9.sign(signer, message);
    }

    @Benchmark
    public boolean verify() {
        return SM9.verify(signMaster, ALICE, message, signature);
    }

    @Benchmark
    public byte[] encrypt() {
        return SM9.encrypt(encMaster, BOB, message);
    }

    @Benchmark
    public byte[] decrypt() {
        return SM9.decrypt(recipient, ciphertext);
    }

    @Benchmark
    public byte[] encapsulate() {
        try (Sm9KemEncapsulation kem = SM9.kemEncapsulate(encMaster, BOB, 32)) {
            return kem.ciphertextBytes();
        }
    }

    @Benchmark
    public int decapsulate() {
        byte[] key = SM9.kemDecapsulate(recipient, encapsulation, 32);
        try {
            return key.length;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
