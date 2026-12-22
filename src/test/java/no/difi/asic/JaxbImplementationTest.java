package no.difi.asic;

import com.google.common.io.ByteStreams;
import jakarta.xml.bind.JAXBContext;
import no.difi.commons.asic.jaxb.xades.QualifyingPropertiesType;
import org.testng.Assert;
import org.testng.SkipException;
import org.testng.annotations.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Containers must be written and read correctly whichever JAXB implementation is in use. Run by the surefire
 * executions for both GlassFish jaxb-runtime and EclipseLink MOXy, selected with the system property
 * {@code jakarta.xml.bind.JAXBContextFactory}, see pom.xml.
 */
public class JaxbImplementationTest {

    private static final byte[] CONTENT = "Hello, world!".getBytes(StandardCharsets.UTF_8);

    @Test
    public void expectedJaxbImplementationIsInUse() throws Exception {
        String factory = System.getProperty("jakarta.xml.bind.JAXBContextFactory");
        if (factory == null)
            // E.g. run from an IDE. Maven selects jaxb-runtime or MOXy, see the surefire executions in pom.xml.
            throw new SkipException("No JAXB implementation selected with jakarta.xml.bind.JAXBContextFactory");

        // E.g. org.eclipse.persistence.jaxb.XMLBindingContextFactory gives org.eclipse.persistence.jaxb.JAXBContext.
        String expectedPrefix = String.join(".", Arrays.copyOf(factory.split("\\."), 2)) + ".";
        String context = JAXBContext.newInstance(QualifyingPropertiesType.class).getClass().getName();
        Assert.assertTrue(context.startsWith(expectedPrefix), String.format("JAXBContext %s is not from %s", context, factory));
    }

    @Test
    public void xadesContainerIsVerified() throws IOException {
        read(SignatureMethod.XAdES, write(SignatureMethod.XAdES));
    }

    @Test
    public void cadesContainerIsVerified() throws IOException {
        read(SignatureMethod.CAdES, write(SignatureMethod.CAdES));
    }

    private static byte[] write(SignatureMethod signatureMethod) throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriter writer = AsicWriterFactory.newFactory(signatureMethod)
                .newContainer(outputStream)
                .add(new ByteArrayInputStream(CONTENT), "document.txt", MimeType.forString("text/plain"));
        if (signatureMethod == SignatureMethod.CAdES)
            writer.setRootEntryName("document.txt");
        writer.sign(TestUtil.keyStoreFile(), TestUtil.keyStorePassword(), TestUtil.keyPairAlias(), TestUtil.privateKeyPassword());
        return outputStream.toByteArray();
    }

    private static void read(SignatureMethod signatureMethod, byte[] container) throws IOException {
        try (AsicReader reader = AsicReaderFactory.newFactory(signatureMethod).open(new ByteArrayInputStream(container))) {
            Assert.assertEquals(reader.getNextFile(), "document.txt");
            Assert.assertEquals(ByteStreams.toByteArray(reader.inputStream()), CONTENT);
            Assert.assertNull(reader.getNextFile());
            Assert.assertEquals(reader.getAsicManifest().getCertificate().size(), 1);
            if (signatureMethod == SignatureMethod.CAdES)
                Assert.assertEquals(reader.getAsicManifest().getRootfile(), "document.txt");
        }
    }
}
