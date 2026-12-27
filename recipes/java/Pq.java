// ML-KEM, ML-DSA and hybrid TLS with the JDK alone.   java Pq.java [host port certificate.pem]
// ML-KEM and ML-DSA need JDK 24, the hybrid groups in TLS need JDK 27.
import java.io.FileInputStream;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.util.*;
import javax.crypto.KEM;
import javax.net.ssl.*;

public class Pq {
    public static void main(String[] a) throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] mine = e.key().getEncoded();
        byte[] theirs = kem.newDecapsulator(kp.getPrivate()).decapsulate(e.encapsulation()).getEncoded();
        System.out.printf("KEM   ciphertext %d bytes, same secret: %b%n", e.encapsulation().length, Arrays.equals(mine, theirs));

        KeyPair sk = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        Signature s = Signature.getInstance("ML-DSA");
        byte[] msg = "release 4.2.0".getBytes();
        s.initSign(sk.getPrivate()); s.update(msg);
        byte[] sig = s.sign();
        s.initVerify(sk.getPublic()); s.update(msg);
        System.out.printf("SIGN  signature %d bytes, verifies: %b%n", sig.length, s.verify(sig));

        SSLParameters p = SSLContext.getDefault().getDefaultSSLParameters();
        System.out.println("TLS   groups offered by default: " + String.join(", ", p.getNamedGroups()));
        if (a.length == 3) for (String group : List.of("X25519MLKEM768", "x25519"))
            try (SSLSocket c = (SSLSocket) trust(a[2]).createSocket(a[0], Integer.parseInt(a[1]))) {
                SSLParameters only = c.getSSLParameters();
                only.setNamedGroups(new String[]{group}); c.setSSLParameters(only);
                c.startHandshake();
                System.out.println("TLS   " + group + ": connected");
            } catch (SSLException x) { System.out.println("TLS   " + group + ": refused"); }
    }
    // Trusts exactly one certificate: the one of the test server.
    static SSLSocketFactory trust(String pem) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null);
        try (var in = new FileInputStream(pem)) {
            ks.setCertificateEntry("test", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory t = TrustManagerFactory.getInstance("PKIX");
        t.init(ks);
        SSLContext c = SSLContext.getInstance("TLSv1.3");
        c.init(null, t.getTrustManagers(), null);
        return c.getSocketFactory();
    }
}
