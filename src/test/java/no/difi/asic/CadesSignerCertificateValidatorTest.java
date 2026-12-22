package no.difi.asic;

import com.google.common.io.ByteStreams;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

/**
 * MOVE-5644: the certificate of a CAdES signer must be accepted by the configured validator.
 */
public class CadesSignerCertificateValidatorTest {

    private SignatureHelper sender;
    private X509Certificate senderCertificate;
    private byte[] container;

    @BeforeClass
    public void setUp() throws IOException {
        sender = new SignatureHelper(TestUtil.keyStoreFile(), TestUtil.keyStorePassword(), TestUtil.keyPairAlias(), TestUtil.privateKeyPassword());
        senderCertificate = sender.getX509Certificate();

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriterFactory.newFactory(SignatureMethod.CAdES).newContainer(outputStream)
                .add(new ByteArrayInputStream("Hello, world!".getBytes(StandardCharsets.UTF_8)), "document.txt")
                .sign(sender);
        container = outputStream.toByteArray();
    }

    @Test
    public void expectedSignerIsAccepted() throws IOException {
        AsicVerifier verifier = AsicVerifierFactory.newFactory(SignatureMethod.CAdES)
                .setSignerCertificateValidator(SignerCertificateValidator.acceptOnly(senderCertificate))
                .verify(new ByteArrayInputStream(container));
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().size(), 1);
    }

    @Test
    public void containerSignedWithOtherKeyIsRejected() throws Exception {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriterFactory.newFactory(SignatureMethod.CAdES).newContainer(outputStream)
                .add(new ByteArrayInputStream("Hello, world!".getBytes(StandardCharsets.UTF_8)), "document.txt")
                .sign(TestUtil.selfSignedSignatureHelper("CN=attacker"));
        byte[] forged = outputStream.toByteArray();

        // The signature itself is valid ...
        AsicVerifierFactory.newFactory(SignatureMethod.CAdES).verify(new ByteArrayInputStream(forged));

        // ... but not made by the expected sender.
        AsicVerifierFactory factory = AsicVerifierFactory.newFactory(SignatureMethod.CAdES)
                .setSignerCertificateValidator(SignerCertificateValidator.acceptOnly(senderCertificate));
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> factory.verify(new ByteArrayInputStream(forged)));
        Assert.assertTrue(e.getMessage().contains("is not accepted"), e.getMessage());
    }

    @Test
    public void unexpectedSignerIsRejectedByVerifier() {
        AsicVerifierFactory factory = AsicVerifierFactory.newFactory(SignatureMethod.CAdES)
                .setSignerCertificateValidator(rejectAll());
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> factory.verify(new ByteArrayInputStream(container)));
        Assert.assertTrue(e.getMessage().contains("is not accepted"), e.getMessage());
    }

    @Test
    public void unexpectedSignerIsRejectedByReader() throws IOException {
        AsicReader reader = AsicReaderFactory.newFactory(SignatureMethod.CAdES)
                .setSignerCertificateValidator(rejectAll())
                .open(new ByteArrayInputStream(container));
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> {
            while (reader.getNextFile() != null)
                reader.writeFile(ByteStreams.nullOutputStream());
        });
        Assert.assertTrue(e.getMessage().contains("is not accepted"), e.getMessage());
        reader.close();
    }

    @Test(expectedExceptions = NullPointerException.class)
    public void nullValidatorIsRejected() {
        AsicReaderFactory.newFactory().setSignerCertificateValidator(null);
    }

    private static SignerCertificateValidator rejectAll() {
        return certificate -> {
            throw new CertificateException("Unknown sender");
        };
    }
}
