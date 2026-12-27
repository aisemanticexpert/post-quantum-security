package example.wrenfield.payments;
import javax.crypto.Cipher;
/** Nightly file to the old clearing partner. */
class LegacyBatch {
    Cipher cipher() throws Exception { return Cipher.getInstance("DESede/CBC/PKCS5Padding"); }
}
