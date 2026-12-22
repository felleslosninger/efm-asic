package no.difi.asic;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.File;
import java.math.BigInteger;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.net.URISyntaxException;
import java.net.URL;

/**
 * @author steinar
 *         Date: 21.07.15
 *         Time: 18.48
 */
public class TestUtil {

    public static final String KEY_STORE_RESOURCE_NAME = "keystore.jks";
    public static final String BII_SAMPLE_MESSAGE_XML = "bii-trns081.xml";

    /**
     * Provides simple access to the KeyStore file provided as part of the distribution.
     * <p/>
     * The key store provides a private key and a certificate, which is used for testing purposes.
     */
    public static File keyStoreFile() {
        String pathname = "src/test/resources/keystore.jks";


        URL keyStoreResourceURL = TestUtil.class.getClassLoader().getResource(KEY_STORE_RESOURCE_NAME);
        try {
            URI uri = keyStoreResourceURL.toURI();

            File file = new File(uri);
            if (!file.canRead()) {
                throw new IllegalStateException("Unable to locate " + KEY_STORE_RESOURCE_NAME + " in class path");
            }
            return file;

        } catch (URISyntaxException e) {
            throw new IllegalStateException("Unable to convert URL of keystore " + KEY_STORE_RESOURCE_NAME + " into a URI");
        }
    }

    public static String keyStorePassword() {
        return "changeit";
    }

    public static String privateKeyPassword() {
        return "changeit";
    }

    public static String keyPairAlias() {
        return "selfsigned";
    }

    /**
     * Creates a signature helper with a new RSA key and a self-signed certificate, e.g. for an attacker.
     */
    public static SignatureHelper selfSignedSignatureHelper(String subject) throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        X509Certificate certificate = selfSignedCertificate(subject, keyPair);

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("key", keyPair.getPrivate(), "changeit".toCharArray(), new Certificate[]{certificate});
        return new SignatureHelper(keyStore, "key", "changeit");
    }

    public static X509Certificate selfSignedCertificate(String subject, KeyPair keyPair) throws Exception {
        X500Name name = new X500Name(subject);
        Date now = new Date();
        return new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now.getTime()), new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000L), name, keyPair.getPublic())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate())));
    }
}
