// Offline source-file peer. These deterministic inputs are public test fixtures.
import java.nio.charset.StandardCharsets;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jcajce.spec.AEADParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

public final class Sm4Peer {
    public static void main(String[] args) throws Exception {
        BouncyCastleProvider bc = new BouncyCastleProvider();
        if (!"1.87".equals(bc.getVersionStr())) {
            throw new IllegalStateException("Expected BC 1.87, found " + bc.getVersionStr());
        }
        for (String mode : new String[] {"GCM", "CCM"}) {
            boolean gcm = mode.equals("GCM");
            for (int n = gcm ? 12 : 7; n <= (gcm ? 16 : 13); n++) {
                for (int t = gcm ? 12 : 4; t <= 16; t += gcm ? 1 : 2) {
                    byte[] key = new byte[16];
                    byte[] nonce = new byte[n];
                    Arrays.fill(key, (byte) t);
                    Arrays.fill(nonce, (byte) n);
                    AlgorithmParameterSpec spec = gcm
                        ? new GCMParameterSpec(t * 8, nonce)
                        : new AEADParameterSpec(nonce, t * 8);
                    Cipher cipher = Cipher.getInstance("SM4/" + mode + "/NoPadding", bc);
                    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "SM4"), spec);
                    cipher.updateAAD("record".getBytes(StandardCharsets.US_ASCII));
                    byte[] sealed = cipher.doFinal("message".getBytes(StandardCharsets.US_ASCII));
                    System.out.println(mode + ":" + n + ":" + t + " " + Hex.toHexString(sealed));
                }
            }
        }
    }
}
