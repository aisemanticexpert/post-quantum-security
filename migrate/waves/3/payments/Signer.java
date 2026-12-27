package example.wrenfield.payments;
import java.security.*;
/** Signs outgoing payment instructions. All partners confirmed the new format in 2029. */
class Signer {
    byte[] sign(PrivateKey key, byte[] message) throws GeneralSecurityException {
        Signature s = Signature.getInstance("ML-DSA-65");
        s.initSign(key); s.update(message);
        return s.sign();
    }
}
