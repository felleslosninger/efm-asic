package no.difi.asic;

import com.google.common.io.ByteStreams;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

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

    @Test
    public void acceptedCertificateIsFoundAmongCertificatesMatchingSubjectKeyIdentifier() throws Exception {
        // Two certificates for the same key, e.g. an old and a renewed one, both match the signer identifier.
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        X509Certificate old = certificateWithSubjectKeyIdentifier("CN=old", keyPair);
        X509Certificate renewed = certificateWithSubjectKeyIdentifier("CN=renewed", keyPair);
        byte[] data = "manifest".getBytes(StandardCharsets.UTF_8);

        // The signature holds the certificates in some order. Whichever comes first, both must be found.
        for (List<X509Certificate> certificates : List.of(List.of(old, renewed), List.of(renewed, old))) {
            byte[] signature = signWithSubjectKeyIdentifier(data, keyPair, certificates);

            for (X509Certificate expected : List.of(old, renewed)) {
                no.difi.commons.asic.jaxb.asic.Certificate signer = SignatureVerifier.validate(data, signature, SignerCertificateValidator.acceptOnly(expected));
                Assert.assertEquals(signer.getCertificate(), expected.getEncoded());
            }

            IllegalStateException e = Assert.expectThrows(IllegalStateException.class,
                    () -> SignatureVerifier.validate(data, signature, SignerCertificateValidator.acceptOnly(senderCertificate)));
            Assert.assertTrue(e.getMessage().contains("is not accepted"), e.getMessage());
        }
    }

    private static X509Certificate certificateWithSubjectKeyIdentifier(String subject, KeyPair keyPair) throws Exception {
        X500Name name = new X500Name(subject);
        Date now = new Date();
        return new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(System.nanoTime()), new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000L), name, keyPair.getPublic())
                        .addExtension(Extension.subjectKeyIdentifier, false, new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic()))
                        .build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate())));
    }

    private static byte[] signWithSubjectKeyIdentifier(byte[] data, KeyPair keyPair, List<X509Certificate> certificates) throws Exception {
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate()),
                        new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic()).getKeyIdentifier()));
        generator.addCertificates(new JcaCertStore(certificates));
        return generator.generate(new CMSProcessableByteArray(data), false).getEncoded();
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
