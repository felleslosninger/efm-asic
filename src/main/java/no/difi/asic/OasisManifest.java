package no.difi.asic;

import jakarta.xml.bind.JAXBContext;
import jakarta.xml.bind.JAXBElement;
import jakarta.xml.bind.JAXBException;
import jakarta.xml.bind.JAXBIntrospector;
import jakarta.xml.bind.Marshaller;
import jakarta.xml.bind.Unmarshaller;
import no.difi.commons.asic.jaxb.opendocument.manifest.FileEntry;
import no.difi.commons.asic.jaxb.opendocument.manifest.Manifest;
import org.w3c.dom.Document;

import javax.xml.transform.dom.DOMSource;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

class OasisManifest {

    private static JAXBContext jaxbContext; // Thread safe

    static {
        try {
            jaxbContext = JAXBContext.newInstance(Manifest.class);
        } catch (JAXBException e) {
            throw new IllegalStateException(String.format("Unable to create JAXBContext: %s ", e.getMessage()), e);
        }
    }

    public static Manifest read(InputStream inputStream) {
        return new OasisManifest(inputStream).getManifest();
    }

    private Manifest manifest = new Manifest();

    public OasisManifest(MimeType mimeType) {
        add("/", mimeType);
    }

    /**
     * @throws IllegalStateException if the manifest is malformed
     */
    public OasisManifest(InputStream inputStream) {
        // Parsed by the library, not by the JAXB implementation, to reject DOCTYPEs (XXE), also with e.g. MOXy.
        Document document = DomUtils.parseUntrusted(inputStream, "OASIS OpenDocument Manifest");

        Object root;
        try {
            Unmarshaller unmarshaller = jaxbContext.createUnmarshaller();
            root = unmarshaller.unmarshal(new DOMSource(document));
        } catch (JAXBException | RuntimeException e) {
            // Also runtime exceptions, as JAXB implementations may throw them for malformed input.
            throw new IllegalStateException(String.format("Unable to read OASIS OpenDocument Manifest: %s", AsicUtils.messageOf(e)), e);
        }

        if (!(JAXBIntrospector.getValue(root) instanceof Manifest read))
            throw new IllegalStateException(String.format("Unexpected root element in OASIS OpenDocument Manifest: %s",
                    root instanceof JAXBElement<?> element ? element.getName() : root == null ? null : root.getClass().getSimpleName()));

        for (FileEntry fileEntry : read.getFileEntry())
            if (fileEntry.getFullPath() == null)
                throw new IllegalStateException("File entry without full-path in OASIS OpenDocument Manifest.");

        manifest = read;
    }

    public void add(String path, MimeType mimeType) {
        FileEntry fileEntry = new FileEntry();
        fileEntry.setMediaType(mimeType.toString());
        fileEntry.setFullPath(path);
        manifest.getFileEntry().add(fileEntry);
    }

    public void append(OasisManifest oasisManifest) {
        for (FileEntry fileEntry : oasisManifest.getManifest().getFileEntry())
            if (!fileEntry.getFullPath().equals("/"))
                manifest.getFileEntry().add(fileEntry);
    }

    public int size() {
        return manifest.getFileEntry().size();
    }

    public Manifest getManifest() {
        return manifest;
    }

    public byte[] toBytes() {
        try {
            Marshaller marshaller = jaxbContext.createMarshaller();
            marshaller.setProperty(Marshaller.JAXB_FORMATTED_OUTPUT, Boolean.TRUE);

            ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
            marshaller.marshal(manifest, byteArrayOutputStream);

            return byteArrayOutputStream.toByteArray();
        } catch (JAXBException e) {
            throw new IllegalStateException("Unable to create OASIS OpenDocument Manifest.", e);
        }
    }

}
