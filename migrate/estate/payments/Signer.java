package example.wrenfield.payments;
import java.security.*;
/** Signs outgoing payment instructions. */
class Signer {
    byte[] sign(PrivateKey key, byte[] message) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key); s.update(message);
        return s.sign();
    }
}
