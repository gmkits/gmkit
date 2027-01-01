package gmkit.consumer;

import java.util.Arrays;

import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.message.Envelopes;
import cn.gmkit.message.GmMessage;
import cn.gmkit.message.MessageIdentity;
import cn.gmkit.message.Profile;
import cn.gmkit.message.Recipient;
import cn.gmkit.message.RecipientKey;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9EncKey;
import cn.gmkit.sm9.SM9EncMasterKey;

/** A Java 8 source consumer compiled against the release JARs alone. */
public final class MessageConsumer {
    private MessageConsumer() {}

    public static void main(String[] args) {
        byte[] input = {1, 0, -1, 3};
        for (Profile profile : Profile.values()) {
            byte[] wire = GmMessage.digested(profile, input, false).encoded();
            GmMessage parsed = GmMessage.parse(wire);
            if (parsed.profile() != profile || !parsed.verifyDigest(null) || !Arrays.equals(input, parsed.content())) {
                throw new AssertionError("Digest round trip failed for " + profile);
            }
        }

        // Use public types of both transitive dependencies through the message API.
        MessageIdentity id = MessageIdentity.sm9(new byte[]{65, 0, -1}, "20260101000000Z");
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey key = master.extractKeyForId(id.identityData())) {
            byte[] wire = Envelopes.authenticate(SM4CipherMode.GCM, null, input, Recipient.kem(id, master)).encoded();
            byte[] opened = Envelopes.openAuthenticated(GmMessage.parse(wire), RecipientKey.sm9(id, key));
            if (!Arrays.equals(input, opened)) throw new AssertionError("SM9 envelope round trip failed");
        }
    }
}
