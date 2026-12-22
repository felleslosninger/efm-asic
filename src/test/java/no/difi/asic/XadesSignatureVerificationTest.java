package no.difi.asic;

import com.google.common.io.ByteStreams;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * MOVE-5644: the XML signature in META-INF/signatures.xml must be verified, and the signer certificate must be
 * accepted by the configured validator.
 */
public class XadesSignatureVerificationTest {

    private static final String SIGNATURES = "META-INF/signatures.xml";
    private static final String DOCUMENT = "document.txt";
    private static final byte[] DOCUMENT_CONTENT = "Hello, world!".getBytes(StandardCharsets.UTF_8);

    private SignatureHelper sender;
    private X509Certificate senderCertificate;
    private SignatureHelper attacker;

    @BeforeClass
    public void setUp() throws Exception {
        sender = new SignatureHelper(TestUtil.keyStoreFile(), TestUtil.keyStorePassword(), TestUtil.keyPairAlias(), TestUtil.privateKeyPassword());
        senderCertificate = sender.getX509Certificate();
        attacker = TestUtil.selfSignedSignatureHelper("CN=attacker");
    }

    // --- Valid containers are accepted as before ---

    @Test
    public void validContainerIsAccepted() throws IOException {
        AsicVerifier verifier = verify(container(sender), SignerCertificateValidator.ACCEPT_ALL);

        Assert.assertEquals(verifier.getAsicManifest().getFile().size(), 1);
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().size(), 1);
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().getFirst().getCertificate(), encoded(senderCertificate));
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().getFirst().getCert(), SIGNATURES);
        Assert.assertEquals(verifier.getAsicManifest().getFile().getFirst().getCertRef(), java.util.List.of(SIGNATURES));
    }

    @Test
    public void validContainerFromExpectedSenderIsAccepted() throws IOException {
        AsicVerifier verifier = verify(container(sender), SignerCertificateValidator.acceptOnly(senderCertificate));
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().size(), 1);
    }

    @Test
    public void validContainerIsReadWithReader() throws IOException {
        AsicReader reader = AsicReaderFactory.newFactory(SignatureMethod.XAdES)
                .setSignerCertificateValidator(SignerCertificateValidator.acceptOnly(senderCertificate))
                .open(new ByteArrayInputStream(container(sender)));
        Assert.assertEquals(reader.getNextFile(), DOCUMENT);
        Assert.assertEquals(ByteStreams.toByteArray(reader.inputStream()), DOCUMENT_CONTENT);
        Assert.assertNull(reader.getNextFile());
        reader.close();
        Assert.assertEquals(reader.getAsicManifest().getCertificate().size(), 1);
    }

    @Test
    public void containerWithManyFilesIsAccepted() throws IOException {
        // The JDK's secure validation mode allows at most 30 references in a signature.
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriter writer = AsicWriterFactory.newFactory(SignatureMethod.XAdES).newContainer(outputStream);
        for (int i = 0; i < 50; i++)
            writer.add(new ByteArrayInputStream(DOCUMENT_CONTENT), "document-" + i + ".txt", MimeType.forString("text/plain"));
        writer.sign(sender);

        AsicVerifier verifier = verify(outputStream.toByteArray(), SignerCertificateValidator.ACCEPT_ALL);
        Assert.assertEquals(verifier.getAsicManifest().getFile().size(), 50);
    }

    // --- Signer certificate not belonging to the expected sender ---

    @Test
    public void containerSignedWithOtherKeyIsRejectedByValidator() throws IOException {
        byte[] container = container(attacker);

        // The signature itself is valid ...
        verify(container, SignerCertificateValidator.ACCEPT_ALL);

        // ... but not made by the expected sender.
        assertRejected(container, SignerCertificateValidator.acceptOnly(senderCertificate), "is not accepted");
        assertReaderRejected(container, SignerCertificateValidator.acceptOnly(senderCertificate), "is not accepted");
    }

    @Test
    public void signaturesOfOtherKeyCopiedIntoContainerAreRejected() throws IOException {
        // Signatures made by the attacker over the same document, put into the sender's container.
        byte[] attackerSignatures = entry(container(attacker), SIGNATURES);
        byte[] forged = replaceEntry(container(sender), SIGNATURES, xml -> attackerSignatures);
        assertRejected(forged, SignerCertificateValidator.acceptOnly(senderCertificate), "is not accepted");
    }

    // --- Invalid signatures ---

    @Test
    public void alteredSignatureValueIsRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> replaceBase64(xml, "SignatureValue"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "is not valid");
        assertReaderRejected(container, SignerCertificateValidator.ACCEPT_ALL, "is not valid");
    }

    @Test
    public void alteredDocumentWithUpdatedDigestIsRejected() throws Exception {
        byte[] newContent = "Pay to attacker".getBytes(StandardCharsets.UTF_8);
        String newDigest = Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(newContent));

        byte[] container = replaceEntry(container(sender), DOCUMENT, content -> newContent);
        container = replaceSignatures(container, xml -> replaceFirstElementText(xml, "DigestValue", newDigest));

        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "is not valid");
    }

    @Test
    public void certificateOfOtherKeyInKeyInfoIsRejected() throws IOException {
        // The sender's signature, but KeyInfo claims the attacker's certificate.
        String attackerCertificate = Base64.getEncoder().encodeToString(encoded(attacker.getX509Certificate()));
        byte[] container = replaceSignatures(container(sender), xml -> replaceAllElementText(xml, "X509Certificate", attackerCertificate));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "is not valid");
    }

    @Test
    public void alteredSignedPropertiesAreRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> replaceFirstElementText(xml, "SigningTime", "2000-01-01T00:00:00Z"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Reference #SignedProperties");
    }

    @Test
    public void signatureWithoutSignatureValueIsRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> replaceFirstElementText(xml, "SignatureValue", ""));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, null);
    }

    @Test
    public void signaturesFileWithoutSignatureIsRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> xml.replaceAll("(?s)<([a-zA-Z0-9]+:)?Signature[\\s>].*</([a-zA-Z0-9]+:)?Signature>", ""));
        Assert.assertFalse(new String(entry(container, SIGNATURES), StandardCharsets.UTF_8).contains("SignatureValue"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "No signature found");
    }

    @Test
    public void signatureWithoutCertificateIsRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> xml.replaceAll("(?s)<([a-zA-Z0-9]+:)?KeyInfo[\\s>].*</([a-zA-Z0-9]+:)?KeyInfo>", ""));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "No signer certificate");
    }

    @Test
    public void duplicateIdsAreRejected() throws IOException {
        // Signature wrapping: a second element with the Id of the signed properties.
        byte[] container = replaceSignatures(container(sender), xml -> xml.replaceFirst("</([a-zA-Z0-9]+:)?Signature>",
                "$0<Wrapper xmlns=\"urn:test\" Id=\"SignedProperties\"/>"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Duplicate ID");
    }

    @Test
    public void doctypeIsRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> xml.replaceFirst("<([a-zA-Z0-9]+:)?XAdESSignatures",
                "<!DOCTYPE x [<!ENTITY e \"e\">]>$0"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Unable to read");
    }

    @Test
    public void unsignedFileIsRejected() throws IOException {
        byte[] container = addEntry(container(sender), "extra.txt", DOCUMENT_CONTENT);
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "File not verified: extra.txt");
    }

    @Test
    public void unsignedFileAddedTwiceIsRejected() throws IOException {
        // Two identical copies of a file must not verify each other.
        byte[] container = addDuplicateEntry(container(sender), "evil.txt", DOCUMENT_CONTENT);
        assertRejected(container, SignerCertificateValidator.acceptOnly(senderCertificate), "Duplicate entry in container: evil.txt");
        assertReaderRejected(container, SignerCertificateValidator.acceptOnly(senderCertificate), "Duplicate entry in container: evil.txt");
    }

    @Test
    public void containerWithOnlyDuplicateFilesIsRejected() throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("mimetype", entry(container(sender), "mimetype"));
        byte[] container = addDuplicateEntry(zip(entries), "evil.txt", DOCUMENT_CONTENT);
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Duplicate entry in container: evil.txt");
    }

    @Test
    public void duplicateSignaturesEntryIsRejected() throws IOException {
        byte[] container = addDuplicateEntry(container(sender), SIGNATURES, entry(container(attacker), SIGNATURES));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Duplicate entry in container: " + SIGNATURES);
    }

    @Test
    public void containerWithoutSignaturesFileIsRejected() throws IOException {
        Map<String, byte[]> entries = entries(container(sender));
        entries.remove(SIGNATURES);
        assertRejected(zip(entries), SignerCertificateValidator.ACCEPT_ALL, "File not verified: " + DOCUMENT);
    }

    @Test
    public void secondSignaturesFileFromOtherSignerIsRejected() throws IOException {
        // Every signature must be accepted, also when another valid signature from the expected sender is present.
        byte[] container = addEntry(container(sender), "META-INF/signatures2.xml", entry(container(attacker), SIGNATURES));
        verify(container, SignerCertificateValidator.ACCEPT_ALL);
        assertRejected(container, SignerCertificateValidator.acceptOnly(senderCertificate), "is not accepted");
    }

    @Test
    public void referenceUrisAreDecoded() {
        Assert.assertEquals(XadesSignatureVerifier.entryNameOf("my+file.txt"), "my file.txt");
        Assert.assertEquals(XadesSignatureVerifier.entryNameOf("dir%2Ffile.txt"), "dir/file.txt");
        Assert.assertEquals(XadesSignatureVerifier.entryNameOf("%C3%A6%C3%B8%C3%A5.txt"), "æøå.txt");
        // Another implementation may write the name unencoded, which is not valid URL encoding.
        Assert.assertEquals(XadesSignatureVerifier.entryNameOf("100%.txt"), "100%.txt");
    }

    @Test
    public void containerWithoutFilesOrSignatureIsRejected() throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("mimetype", entry(container(sender), "mimetype"));
        assertRejected(zip(entries), SignerCertificateValidator.ACCEPT_ALL, "No verified signature in container");
        assertReaderRejected(zip(entries), SignerCertificateValidator.ACCEPT_ALL, "No verified signature in container");
    }

    @Test
    public void signedContainerWithoutFilesIsAccepted() throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriterFactory.newFactory(SignatureMethod.XAdES).newContainer(outputStream).sign(sender);
        AsicVerifier verifier = verify(outputStream.toByteArray(), SignerCertificateValidator.acceptOnly(senderCertificate));
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().size(), 1);
    }

    @Test
    public void duplicateMimetypeIsRejected() throws IOException {
        byte[] container = addDuplicateEntry(container(sender), "mimetype", entry(container(sender), "mimetype"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Duplicate entry in container: mimetype");
    }

    @Test
    public void acceptedCertificateAfterRejectedCertificateForSameKeyIsUsed() throws Exception {
        // KeyInfo holds two certificates for the same key, e.g. an old and a renewed one.
        java.security.KeyPairGenerator keyPairGenerator = java.security.KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        java.security.KeyPair keyPair = keyPairGenerator.generateKeyPair();
        X509Certificate old = TestUtil.selfSignedCertificate("CN=old", keyPair);
        X509Certificate renewed = TestUtil.selfSignedCertificate("CN=renewed", keyPair);

        java.security.KeyStore keyStore = java.security.KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("key", keyPair.getPrivate(), "changeit".toCharArray(), new java.security.cert.Certificate[]{old});
        byte[] container = container(new SignatureHelper(keyStore, "key", "changeit") {
            {
                // KeyInfo is written from the chain, which a key store would not accept with unrelated certificates.
                certificateChain = new java.security.cert.Certificate[]{old, renewed};
            }
        });

        AsicVerifier verifier = verify(container, SignerCertificateValidator.acceptOnly(renewed));
        Assert.assertEquals(verifier.getAsicManifest().getCertificate().getFirst().getCertificate(), encoded(renewed));

        X509Certificate other = attacker.getX509Certificate();
        assertRejected(container, SignerCertificateValidator.acceptOnly(other), "is not accepted");
    }

    @Test
    public void wrongRootElementIsRejected() throws IOException {
        byte[] container = replaceSignatures(container(sender), xml -> xml.replace("XAdESSignatures", "Other"));
        assertRejected(container, SignerCertificateValidator.ACCEPT_ALL, "Unexpected root element");
    }

    @Test
    public void fileNamesNeedingEncodingAreAccepted() throws IOException {
        String[] names = {"my file.txt", "dir/file.txt", "a+b.txt", "æøå.txt", "100%.txt"};

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriter writer = AsicWriterFactory.newFactory(SignatureMethod.XAdES).newContainer(outputStream);
        for (String name : names)
            writer.add(new ByteArrayInputStream(DOCUMENT_CONTENT), name, MimeType.forString("text/plain"));
        writer.sign(sender);

        AsicVerifier verifier = verify(outputStream.toByteArray(), SignerCertificateValidator.acceptOnly(senderCertificate));
        Assert.assertEquals(verifier.getAsicManifest().getFile().stream().map(f -> f.getName()).sorted().toList(),
                java.util.Arrays.stream(names).sorted().toList());
    }

    // --- External reference containers are verified, not only parsed ---

    @Test
    public void externalContainersHaveVerifiedSigner() throws IOException {
        for (String name : new String[]{"/asic-xades-external-sdp.asice", "/asic-xades-external-digidoc4j.asice", "/asic-xades-external-dss.asice"}) {
            try (InputStream inputStream = getClass().getResourceAsStream(name)) {
                AsicVerifier verifier = AsicVerifierFactory.newFactory(SignatureMethod.XAdES).verify(inputStream);
                Assert.assertEquals(verifier.getAsicManifest().getCertificate().size(), 1, name);
            }
        }
    }

    @Test
    public void externalContainerFromOtherSignerIsRejectedByValidator() throws IOException {
        try (InputStream inputStream = getClass().getResourceAsStream("/asic-xades-external-sdp.asice")) {
            AsicVerifierFactory factory = AsicVerifierFactory.newFactory(SignatureMethod.XAdES)
                    .setSignerCertificateValidator(SignerCertificateValidator.acceptOnly(senderCertificate));
            IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> factory.verify(inputStream));
            Assert.assertTrue(e.getMessage().contains("is not accepted"), e.getMessage());
        }
    }

    // --- Helpers ---

    private static AsicVerifier verify(byte[] container, SignerCertificateValidator validator) throws IOException {
        return AsicVerifierFactory.newFactory(SignatureMethod.XAdES)
                .setSignerCertificateValidator(validator)
                .verify(new ByteArrayInputStream(container));
    }

    private static void assertRejected(byte[] container, SignerCertificateValidator validator, String messagePart) {
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> verify(container, validator));
        if (messagePart != null)
            Assert.assertTrue(e.getMessage().contains(messagePart), e.getMessage());
    }

    private static void assertReaderRejected(byte[] container, SignerCertificateValidator validator, String messagePart) throws IOException {
        AsicReader reader = AsicReaderFactory.newFactory(SignatureMethod.XAdES)
                .setSignerCertificateValidator(validator)
                .open(new ByteArrayInputStream(container));
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> {
            while (reader.getNextFile() != null)
                reader.writeFile(ByteStreams.nullOutputStream());
        });
        Assert.assertTrue(e.getMessage().contains(messagePart), e.getMessage());
        reader.close();
    }

    private static byte[] container(SignatureHelper signatureHelper) throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        AsicWriterFactory.newFactory(SignatureMethod.XAdES).newContainer(outputStream)
                .add(new ByteArrayInputStream(DOCUMENT_CONTENT), DOCUMENT, MimeType.forString("text/plain"))
                .sign(signatureHelper);
        return outputStream.toByteArray();
    }

    private static byte[] encoded(X509Certificate certificate) {
        try {
            return certificate.getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Flips the case of one letter in the middle of a base64 value, which changes the decoded bytes.
     */
    private static String replaceBase64(String xml, String element) {
        Matcher matcher = elementText(element).matcher(xml);
        Assert.assertTrue(matcher.find(), element);
        int position = (matcher.start(2) + matcher.end(2)) / 2;
        while (!Character.isLetter(xml.charAt(position)))
            position++;
        char c = xml.charAt(position);
        char flipped = Character.isUpperCase(c) ? Character.toLowerCase(c) : Character.toUpperCase(c);
        return xml.substring(0, position) + flipped + xml.substring(position + 1);
    }

    private static String replaceFirstElementText(String xml, String element, String text) {
        Matcher matcher = elementText(element).matcher(xml);
        Assert.assertTrue(matcher.find(), element);
        return xml.substring(0, matcher.start(2)) + text + xml.substring(matcher.end(2));
    }

    private static String replaceAllElementText(String xml, String element, String text) {
        return elementText(element).matcher(xml).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + text + m.group(3)));
    }

    /**
     * Group 1 is the start tag, group 2 the text content and group 3 the end tag of the element, with any prefix.
     */
    private static Pattern elementText(String element) {
        return Pattern.compile("(<(?:[a-zA-Z0-9]+:)?" + element + "(?:\\s[^>]*)?>)([^<]*)(</(?:[a-zA-Z0-9]+:)?" + element + ">)");
    }

    private static byte[] replaceSignatures(byte[] container, UnaryOperator<String> change) throws IOException {
        return replaceEntry(container, SIGNATURES, content -> {
            String original = new String(content, StandardCharsets.UTF_8);
            String changed = change.apply(original);
            Assert.assertNotEquals(changed, original, "Test did not change signatures.xml");
            return changed.getBytes(StandardCharsets.UTF_8);
        });
    }

    private static byte[] entry(byte[] container, String name) {
        try {
            return entries(container).get(name);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] replaceEntry(byte[] container, String name, UnaryOperator<byte[]> change) throws IOException {
        Map<String, byte[]> entries = entries(container);
        Assert.assertTrue(entries.containsKey(name), name);
        entries.put(name, change.apply(entries.get(name)));
        return zip(entries);
    }

    private static byte[] addEntry(byte[] container, String name, byte[] content) throws IOException {
        Map<String, byte[]> entries = entries(container);
        entries.put(name, content);
        return zip(entries);
    }

    /**
     * Adds an entry twice. A ZipOutputStream refuses duplicate names, so the second entry is written with a
     * placeholder name of the same length, which is then replaced in the local header and central directory.
     */
    private static byte[] addDuplicateEntry(byte[] container, String name, byte[] content) throws IOException {
        String placeholder = name.substring(0, name.length() - 1) + "#";
        Map<String, byte[]> entries = entries(container);
        entries.putIfAbsent(name, content);
        entries.put(placeholder, content);

        byte[] zip = zip(entries);
        byte[] from = placeholder.getBytes(StandardCharsets.UTF_8);
        byte[] to = name.getBytes(StandardCharsets.UTF_8);
        int replaced = 0;
        for (int i = 0; i + from.length <= zip.length; i++) {
            if (java.util.Arrays.equals(zip, i, i + from.length, from, 0, from.length)) {
                System.arraycopy(to, 0, zip, i, to.length);
                replaced++;
            }
        }
        Assert.assertEquals(replaced, 2, "Expected placeholder in local header and central directory");
        return zip;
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
