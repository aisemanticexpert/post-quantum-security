package example.wrenfield.payments;
import javax.crypto.Cipher;
/** Nightly file to the old clearing partner. New format agreed with the partner: AES-256. */
class LegacyBatch {
    Cipher cipher() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
}
