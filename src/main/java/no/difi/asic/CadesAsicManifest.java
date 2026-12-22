package no.difi.asic;

import jakarta.xml.bind.*;
import no.difi.commons.asic.jaxb.cades.ASiCManifestType;
import no.difi.commons.asic.jaxb.cades.DataObjectReferenceType;
import no.difi.commons.asic.jaxb.cades.ObjectFactory;
import no.difi.commons.asic.jaxb.cades.SigReferenceType;
import no.difi.commons.asic.jaxb.xmldsig.DigestMethodType;
import org.bouncycastle.util.encoders.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;

import javax.xml.transform.dom.DOMSource;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;

class CadesAsicManifest extends AbstractAsicManifest {

    public static final Logger logger = LoggerFactory.getLogger(AbstractAsicManifest.class);

    private static JAXBContext jaxbContext; // Thread safe
    private static ObjectFactory objectFactory = new ObjectFactory();

    static {
        try {
            jaxbContext = JAXBContext.newInstance(ASiCManifestType.class);
        } catch (JAXBException e) {
            throw new IllegalStateException(String.format("Unable to create JAXBContext: %s ", e.getMessage()), e);
        }
    }

    // Automagically generated from XML Schema Definition files
    private ASiCManifestType ASiCManifestType = new ASiCManifestType();
    private boolean rootFilenameIsSet = false;

    public CadesAsicManifest(MessageDigestAlgorithm messageDigestAlgorithm) {
        super(messageDigestAlgorithm);
    }

    @Override
    public void add(String filename, MimeType mimeType) {
        DataObjectReferenceType dataObject = new DataObjectReferenceType();
        dataObject.setURI(filename);
        dataObject.setMimeType(mimeType.toString());
        dataObject.setDigestValue(messageDigest.digest());

        DigestMethodType digestMethodType = new DigestMethodType();
        digestMethodType.setAlgorithm(messageDigestAlgorithm.getUri());
        dataObject.setDigestMethod(digestMethodType);

        ASiCManifestType.getDataObjectReference().add(dataObject);
        logger.debug("Digest: {}", Base64.encode(dataObject.getDigestValue()));
    }

    /**
     * Locates the DataObjectReference for the given file name and sets the attribute Rootfile to Boolean.TRUE
     *
     * @param entryName name of entry for which the attribute <code>Rootfile</code> should be set to "true".
     */
    public void setRootfileForEntry(String entryName) {
        if (rootFilenameIsSet)
            throw new IllegalStateException("Multiple root files are not allowed.");

        for (DataObjectReferenceType dataObject : ASiCManifestType.getDataObjectReference()) {
            if (dataObject.getURI().equals(entryName)) {
                dataObject.setRootfile(true);
                rootFilenameIsSet = true;
                return;
            }
        }
    }

    public void setSignature(String filename, String mimeType) {
        SigReferenceType sigReferenceType = new SigReferenceType();
        sigReferenceType.setURI(filename);
        sigReferenceType.setMimeType(mimeType);
        ASiCManifestType.setSigReference(sigReferenceType);
    }

    public ASiCManifestType getASiCManifestType() {
        return ASiCManifestType;
    }

    public byte[] toBytes() {
        try {
            Marshaller marshaller = jaxbContext.createMarshaller();
            marshaller.setProperty(Marshaller.JAXB_FORMATTED_OUTPUT, Boolean.TRUE);

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            marshaller.marshal(objectFactory.createASiCManifest(ASiCManifestType), baos);
            return baos.toByteArray();
        } catch (JAXBException e) {
            throw new IllegalStateException("Unable to marshall the ASiCManifest into string output", e);
        }
    }

    /**
     * Reads an ASiCManifest and hands the files it declares to the manifest verifier.
     *
     * @return name of the signature file signing the manifest
     * @throws IllegalStateException if the manifest is malformed
     */
    public static String extractAndVerify(String xml, ManifestVerifier manifestVerifier) {
        // Updating namespaces for compatibility with previous releases and other implementations

        xml = xml.replace("http://uri.etsi.org/02918/v1.1.1#", "http://uri.etsi.org/02918/v1.2.1#");
        xml = xml.replace("http://uri.etsi.org/2918/v1.2.1#", "http://uri.etsi.org/02918/v1.2.1#");
        xml = xml.replaceAll("http://www.w3.org/2000/09/xmldsig#sha", "http://www.w3.org/2001/04/xmlenc#sha");

        ASiCManifestType manifest = read(xml);

        if (manifest.getSigReference() == null)
            throw new IllegalStateException("ASiCManifest without SigReference");

        String sigReference = manifest.getSigReference().getURI();
        if (sigReference == null)
            sigReference = "META-INF/signature.p7s";

        // Run through recorded objects
        for (DataObjectReferenceType reference : manifest.getDataObjectReference()) {
            String uri = reference.getURI();
            if (uri == null || uri.isEmpty())
                throw new IllegalStateException("DataObjectReference without URI in ASiCManifest");
            if (reference.getDigestMethod() == null || reference.getDigestMethod().getAlgorithm() == null)
                throw new IllegalStateException(String.format("DataObjectReference without DigestMethod in ASiCManifest: %s", uri));
            if (reference.getDigestValue() == null || reference.getDigestValue().length == 0)
                throw new IllegalStateException(String.format("DataObjectReference without DigestValue in ASiCManifest: %s", uri));

            manifestVerifier.update(uri, reference.getMimeType(), reference.getDigestValue(), reference.getDigestMethod().getAlgorithm(), sigReference);
            if (Boolean.TRUE.equals(reference.isRootfile()))
                manifestVerifier.setRootFilename(uri);
        }

        return sigReference;
    }

    private static ASiCManifestType read(String xml) {
        // Parsed by the library, not by the JAXB implementation, to reject DOCTYPEs (XXE), also with e.g. MOXy.
        Document document = DomUtils.parseUntrusted(new ByteArrayInputStream(xml.getBytes()), "ASiCManifest");

        Object root;
        try {
            Unmarshaller unmarshaller = jaxbContext.createUnmarshaller();
            root = unmarshaller.unmarshal(new DOMSource(document));
        } catch (JAXBException | RuntimeException e) {
            // Also runtime exceptions, as JAXB implementations may throw them for malformed input.
            throw new IllegalStateException(String.format("Unable to read ASiCManifest: %s", AsicUtils.messageOf(e)), e);
        }

        if (JAXBIntrospector.getValue(root) instanceof ASiCManifestType manifest)
            return manifest;
        throw new IllegalStateException(String.format("Unexpected root element in ASiCManifest: %s",
                root instanceof JAXBElement<?> element ? element.getName() : root == null ? null : root.getClass().getSimpleName()));
    }

}
