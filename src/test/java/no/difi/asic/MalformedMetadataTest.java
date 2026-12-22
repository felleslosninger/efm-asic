package no.difi.asic;

import com.google.common.io.ByteStreams;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Malformed metadata in META-INF/ must be rejected with {@link IllegalStateException}, not with e.g.
 * NullPointerException or ClassCastException.
 */
public class MalformedMetadataTest {

    private static final String DOCUMENT = "document.txt";
    private static final byte[] DOCUMENT_CONTENT = "Hello, world!".getBytes(StandardCharsets.UTF_8);

    private static final String CADES_MANIFEST = "META-INF/ASiCManifest.xml";
    private static final String XADES_SIGNATURES = "META-INF/signatures.xml";
    private static final String OASIS_MANIFEST = "META-INF/manifest.xml";

    private static final String ASIC = "http://uri.etsi.org/02918/v1.2.1#";
    private static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    private static final String SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    private static final String SIG_REFERENCE = "<SigReference URI=\"META-INF/signature.p7s\" MimeType=\"application/x-pkcs7-signature\"/>";
    private static final String DIGEST_METHOD = "<ds:DigestMethod Algorithm=\"" + SHA256 + "\"/>";
    private static final String DIGEST_VALUE = "<ds:DigestValue>47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</ds:DigestValue>";

    private byte[] cadesContainer;
    private byte[] xadesContainer;

    /**
     * DOCTYPE declaring an external entity {@code &e;} for an existing file, which holds valid base64.
     */
    private String doctype;

    @BeforeClass
    public void setUp() throws IOException {
        cadesContainer = container(SignatureMethod.CAdES);
        xadesContainer = container(SignatureMethod.XAdES);

        Path entityFile = Files.createTempFile("xxe", ".txt");
        entityFile.toFile().deleteOnExit();
        Files.writeString(entityFile, "AAAA");
        doctype = "<!DOCTYPE root [<!ENTITY e SYSTEM \"" + entityFile.toUri() + "\">]>";
    }

    @DataProvider
    public Object[][] malformedCadesManifests() {
        return new Object[][]{
                {"not XML", "not XML at all", "Unable to read"},
                {"empty", "", "Unable to read"},
                {"unknown root element", "<Other xmlns=\"" + ASIC + "\"/>", "Unable to read"},
                {"other root element of the schema", "<SigReference xmlns=\"" + ASIC + "\" URI=\"META-INF/signature.p7s\"/>", "Unexpected root element"},
                {"root element of another schema", "<ds:DigestMethod xmlns:ds=\"" + DS + "\" Algorithm=\"" + SHA256 + "\"/>", null},
                {"no SigReference", manifest("", dataObjectReference("URI=\"" + DOCUMENT + "\"", DIGEST_METHOD + DIGEST_VALUE)), "SigReference"},
                {"no URI", manifest(SIG_REFERENCE, dataObjectReference("", DIGEST_METHOD + DIGEST_VALUE)), "without URI"},
                {"empty URI", manifest(SIG_REFERENCE, dataObjectReference("URI=\"\"", DIGEST_METHOD + DIGEST_VALUE)), "without URI"},
                {"no DigestMethod", manifest(SIG_REFERENCE, dataObjectReference("URI=\"" + DOCUMENT + "\"", DIGEST_VALUE)), "without DigestMethod"},
                {"no Algorithm", manifest(SIG_REFERENCE, dataObjectReference("URI=\"" + DOCUMENT + "\"", "<ds:DigestMethod/>" + DIGEST_VALUE)), "without DigestMethod"},
                {"no DigestValue", manifest(SIG_REFERENCE, dataObjectReference("URI=\"" + DOCUMENT + "\"", DIGEST_METHOD)), "without DigestValue"},
                {"empty DigestValue", manifest(SIG_REFERENCE, dataObjectReference("URI=\"" + DOCUMENT + "\"", DIGEST_METHOD + "<ds:DigestValue></ds:DigestValue>")), "without DigestValue"},
                {"DOCTYPE with external entity", doctype + manifest(SIG_REFERENCE, dataObjectReference("URI=\"" + DOCUMENT + "\"", DIGEST_METHOD + "<ds:DigestValue>&e;</ds:DigestValue>")), "DOCTYPE"},
        };
    }

    @Test(dataProvider = "malformedCadesManifests")
    public void malformedCadesManifestIsRejected(String description, String manifest, String messagePart) {
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class,
                () -> CadesAsicManifest.extractAndVerify(manifest, new ManifestVerifier(MessageDigestAlgorithm.SHA256)));
        assertMessage(e, messagePart);
    }

    @Test(dataProvider = "malformedCadesManifests")
    public void malformedCadesManifestIsRejectedByReader(String description, String manifest, String messagePart) throws IOException {
        assertReaderRejected(SignatureMethod.CAdES, replaceEntry(cadesContainer, CADES_MANIFEST, manifest), messagePart);
    }

    @Test(dataProvider = "malformedCadesManifests")
    public void malformedCadesManifestIsRejectedByCombine(String description, String manifest, String messagePart) throws IOException {
        byte[] container = replaceEntry(cadesContainer, CADES_MANIFEST, manifest);
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class,
                () -> AsicUtils.combine(new ByteArrayOutputStream(), new ByteArrayInputStream(container)));
        assertMessage(e, messagePart);
    }

    @Test
    public void sigReferenceWithoutUriDefaultsToSignatureP7s() {
        String manifest = manifest("<SigReference/>", dataObjectReference("URI=\"" + DOCUMENT + "\"", DIGEST_METHOD + DIGEST_VALUE));
        Assert.assertEquals(CadesAsicManifest.extractAndVerify(manifest, new ManifestVerifier(MessageDigestAlgorithm.SHA256)),
                "META-INF/signature.p7s");
    }

    @DataProvider
    public Object[][] secondManifestPositions() {
        return new Object[][]{{"before the signature", true}, {"after the signature", false}};
    }

    @Test(dataProvider = "secondManifestPositions")
    public void twoCadesManifestsForTheSameSignatureAreRejected(String description, boolean beforeSignature) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> entry : entries(cadesContainer).entrySet()) {
            if (entry.getKey().endsWith(".p7s") && beforeSignature)
                entries.put("META-INF/ASiCManifest2.xml", entry(cadesContainer, CADES_MANIFEST));
            entries.put(entry.getKey(), entry.getValue());
        }
        entries.putIfAbsent("META-INF/ASiCManifest2.xml", entry(cadesContainer, CADES_MANIFEST));

        assertReaderRejected(SignatureMethod.CAdES, zip(entries), "more than one manifest");
    }

    @DataProvider
    public Object[][] malformedXadesSignatures() {
        String signatures = new String(entry(xadesContainer, XADES_SIGNATURES), StandardCharsets.UTF_8);
        return new Object[][]{
                {"not XML", "not XML at all", "Unable to read"},
                {"empty", "", "Unable to read"},
                {"no signature", "<XAdESSignatures xmlns=\"" + ASIC + "\"/>", "No signature"},
                {"unknown root element", "<Other xmlns=\"" + ASIC + "\"/>", "Unexpected root element"},
                {"empty signature", "<XAdESSignatures xmlns=\"" + ASIC + "\"><ds:Signature xmlns:ds=\"" + DS + "\"/></XAdESSignatures>", "Unable to verify"},
                {"no URI", signatures.replaceFirst(" URI=\"[^\"#]*\"", ""), "without URI"},
                {"no DigestMethod", signatures.replaceFirst("<DigestMethod [^>]*/>", ""), null},
                {"no Algorithm", signatures.replaceFirst("<DigestMethod [^>]*/>", "<DigestMethod/>"), null},
                {"no DigestValue", signatures.replaceFirst("<DigestValue>[^<]*</DigestValue>", ""), null},
                {"DigestValue not base64", signatures.replaceFirst("<DigestValue>[^<]*</DigestValue>", "<DigestValue>!!!</DigestValue>"), null},
                {"SignatureValue not base64", signatures.replaceFirst("<SignatureValue>[^<]*</SignatureValue>", "<SignatureValue>!!!</SignatureValue>"), null},
                {"X509Certificate not base64", signatures.replaceFirst("<X509Certificate>[^<]*</X509Certificate>", "<X509Certificate>!!!</X509Certificate>"), null},
                {"X509Certificate not a certificate", signatures.replaceFirst("<X509Certificate>[^<]*</X509Certificate>", "<X509Certificate>AAAA</X509Certificate>"), null},
                {"no SignedInfo", signatures.replaceFirst("(?s)<SignedInfo>.*</SignedInfo>", ""), null},
                {"DOCTYPE with external entity", doctype + signatures.replaceFirst("<\\?xml[^>]*>", "").replaceFirst("<DigestValue>[^<]*</DigestValue>", "<DigestValue>&e;</DigestValue>"), "DOCTYPE"},
                {"no Object", signatures.replaceFirst("(?s)<Object>.*</Object>", ""), null},
                {"reference to unknown ID", signatures.replace("URI=\"#SignedProperties\"", "URI=\"#Unknown\""), null},
                {"reference to XPointer", signatures.replace("URI=\"#SignedProperties\"", "URI=\"#xpointer(/)\""), null},
                {"unknown transform", signatures.replace("<Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>", "<Transform Algorithm=\"urn:unknown\"/>"), null},
                {"unknown digest method", signatures.replaceFirst("<DigestMethod [^>]*/>", "<DigestMethod Algorithm=\"urn:unknown\"/>"), null},
                {"unknown signature method", signatures.replaceFirst("<SignatureMethod [^>]*/>", "<SignatureMethod Algorithm=\"urn:unknown\"/>"), null},
                {"no KeyInfo content", signatures.replaceFirst("(?s)<KeyInfo>.*</KeyInfo>", "<KeyInfo/>"), null},
        };
    }

    @Test(dataProvider = "malformedXadesSignatures")
    public void malformedXadesSignaturesAreRejectedByReader(String description, String signatures, String messagePart) throws IOException {
        assertReaderRejected(SignatureMethod.XAdES, replaceEntry(xadesContainer, XADES_SIGNATURES, signatures), messagePart);
    }

    @DataProvider
    public Object[][] malformedOasisManifests() {
        return new Object[][]{
                {"not XML", "not XML at all", "Unable to read"},
                {"empty", "", "Unable to read"},
                {"unknown root element", "<manifest:other xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"/>", "Unable to read"},
                {"other root element of the schema", "<manifest:file-entry xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:full-path=\"/\" manifest:media-type=\"" + AsicUtils.MIMETYPE_ASICE + "\"/>", "Unexpected root element"},
                {"file-entry without full-path", "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:media-type=\"text/plain\"/></manifest:manifest>", "without full-path"},
                {"DOCTYPE with external entity", doctype + "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"&e;\" manifest:media-type=\"text/plain\"/></manifest:manifest>", "DOCTYPE"},
        };
    }

    @Test(dataProvider = "malformedOasisManifests")
    public void malformedOasisManifestIsRejected(String description, String manifest, String messagePart) {
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class,
                () -> OasisManifest.read(new ByteArrayInputStream(manifest.getBytes(StandardCharsets.UTF_8))));
        assertMessage(e, messagePart);
    }

    @Test(dataProvider = "malformedOasisManifests")
    public void malformedOasisManifestIsRejectedByReader(String description, String manifest, String messagePart) throws IOException {
        assertReaderRejected(SignatureMethod.CAdES, replaceEntry(cadesContainer, OASIS_MANIFEST, manifest), messagePart);
    }

    @Test(dataProvider = "malformedOasisManifests")
    public void malformedOasisManifestIsRejectedByCombine(String description, String manifest, String messagePart) throws IOException {
        byte[] container = replaceEntry(cadesContainer, OASIS_MANIFEST, manifest);
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class,
                () -> AsicUtils.combine(new ByteArrayOutputStream(), new ByteArrayInputStream(container)));
        assertMessage(e, messagePart);
    }

    // --- Helpers ---

    private static String manifest(String sigReference, String dataObjectReference) {
        return "<ASiCManifest xmlns=\"" + ASIC + "\" xmlns:ds=\"" + DS + "\">" + sigReference + dataObjectReference + "</ASiCManifest>";
    }

    private static String dataObjectReference(String attributes, String content) {
        return "<DataObjectReference " + attributes + " MimeType=\"text/plain\">" + content + "</DataObjectReference>";
    }

    private static void assertMessage(IllegalStateException e, String messagePart) {
        Assert.assertNotNull(e.getMessage());
        if (messagePart != null)
            Assert.assertTrue(e.getMessage().contains(messagePart), e.getMessage());
    }

    private static void assertReaderRejected(SignatureMethod signatureMethod, byte[] container, String messagePart) throws IOException {
        try (AsicReader reader = AsicReaderFactory.newFactory(signatureMethod).open(new ByteArrayInputStream(container))) {
            IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> {
                while (reader.getNextFile() != null)
                    reader.writeFile(ByteStreams.nullOutputStream());
            });
            assertMessage(e, messagePart);
        }
    }

    private static byte[] container(SignatureMethod signatureMethod) throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriterFactory.newFactory(signatureMethod).newContainer(outputStream)
                .add(new ByteArrayInputStream(DOCUMENT_CONTENT), DOCUMENT, MimeType.forString("text/plain"))
                .sign(TestUtil.keyStoreFile(), TestUtil.keyStorePassword(), TestUtil.keyPairAlias(), TestUtil.privateKeyPassword());
        return outputStream.toByteArray();
    }

    private static byte[] entry(byte[] container, String name) {
        try {
            return entries(container).get(name);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] replaceEntry(byte[] container, String name, String content) throws IOException {
        Map<String, byte[]> entries = entries(container);
        Assert.assertTrue(entries.containsKey(name), name);
        entries.put(name, content.getBytes(StandardCharsets.UTF_8));
        return zip(entries);
    }

    private static Map<String, byte[]> entries(byte[] container) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        try (ZipInputStream zipInputStream = new ZipInputStream(new ByteArrayInputStream(container))) {
            ZipEntry entry;
            while ((entry = zipInputStream.getNextEntry()) != null)
                entries.put(entry.getName(), ByteStreams.toByteArray(zipInputStream));
        }
        return entries;
    }

    private static byte[] zip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        try (ZipOutputStream zipOutputStream = new ZipOutputStream(outputStream)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                ZipEntry zipEntry = new ZipEntry(entry.getKey());
                if (entry.getKey().equals("mimetype")) {
                    CRC32 crc = new CRC32();
                    crc.update(entry.getValue());
                    zipEntry.setMethod(ZipEntry.STORED);
                    zipEntry.setSize(entry.getValue().length);
                    zipEntry.setCompressedSize(entry.getValue().length);
                    zipEntry.setCrc(crc.getValue());
                }
                zipOutputStream.putNextEntry(zipEntry);
                zipOutputStream.write(entry.getValue());
                zipOutputStream.closeEntry();
            }
        }
        return outputStream.toByteArray();
    }
}
