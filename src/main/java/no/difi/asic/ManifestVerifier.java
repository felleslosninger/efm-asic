package no.difi.asic;

import no.difi.commons.asic.jaxb.asic.AsicFile;
import no.difi.commons.asic.jaxb.asic.AsicManifest;
import no.difi.commons.asic.jaxb.asic.Certificate;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

class ManifestVerifier {

    private MessageDigestAlgorithm messageDigestAlgorithm;

    private AsicManifest asicManifest = new AsicManifest();
    private Map<String, AsicFile> asicManifestMap = new HashMap<>();

    /**
     * Files found in the container, with digest calculated from their content.
     */
    private final Set<String> inContainer = new HashSet<>();

    /**
     * Files declared with digest in a signed manifest or signature.
     */
    private final Set<String> declared = new HashSet<>();

    public ManifestVerifier(MessageDigestAlgorithm messageDigestAlgorithm) {
        this.messageDigestAlgorithm = messageDigestAlgorithm;
    }

    /**
     * Records a file found in the container, with the digest calculated from its content.
     *
     * @throws IllegalStateException if the file is found twice, or the digest does not match a declared digest
     */
    public void update(String filename, byte[] digest, String sigReference) {
        if (!inContainer.add(filename))
            throw new IllegalStateException(String.format("Duplicate file in container: %s", filename));

        record(filename, null, digest, sigReference);
    }

    /**
     * Records a file declared in a signed manifest or signature, with its digest.
     * <p>
     * A file is verified only when it is both found in the container and declared, with the same digest.
     *
     * @throws IllegalStateException if the digest algorithm is wrong, or the digest does not match
     */
    public void update(String filename, String mimetype, byte[] digest, String digestAlgorithm, String sigReference) {
        if (messageDigestAlgorithm != null && digestAlgorithm != null && !digestAlgorithm.equals(messageDigestAlgorithm.getUri()))
            throw new IllegalStateException(String.format("Wrong digest method for file %s: %s", filename, digestAlgorithm));

        declared.add(filename);
        record(filename, mimetype, digest, sigReference);
    }

    private void record(String filename, String mimetype, byte[] digest, String sigReference) {
        AsicFile asicFile = asicManifestMap.get(filename);

        if (asicFile == null) {
            asicFile = new AsicFile();
            asicFile.setName(filename);
            asicFile.setDigest(digest);

            asicManifest.getFile().add(asicFile);
            asicManifestMap.put(filename, asicFile);
        } else if (!Arrays.equals(asicFile.getDigest(), digest)) {
            throw new IllegalStateException(String.format("Mismatching digest for file %s", filename));
        }

        asicFile.setVerified(inContainer.contains(filename) && declared.contains(filename));

        if (mimetype != null)
            asicFile.setMimetype(mimetype);
        if (sigReference != null)
            asicFile.getCertRef().add(sigReference);

    }

    public void addCertificate(Certificate certificate) {
        this.asicManifest.getCertificate().add(certificate);
    }

    public void setRootFilename(String filename) {
        asicManifest.setRootfile(filename);
    }

    public void verifyAllVerified() {
        for (AsicFile asicFile : asicManifest.getFile())
            if (!asicFile.isVerified())
                throw new IllegalStateException(String.format("File not verified: %s", asicFile.getName()));
    }

    public AsicManifest getAsicManifest() {
        return asicManifest;
    }
}
