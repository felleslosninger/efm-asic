package no.difi.asic;

import org.bouncycastle.asn1.x500.X500Name;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.AlgorithmMethod;
import javax.xml.crypto.KeySelector;
import javax.xml.crypto.KeySelectorException;
import javax.xml.crypto.KeySelectorResult;
import javax.xml.crypto.XMLCryptoContext;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Verifies the XML signatures in META-INF/*signatures*.xml of an ASiC-E XAdES container.
 * <p>
 * Each signature must verify with the public key of a certificate in its own KeyInfo, every same-document reference
 * (e.g. SignedProperties) must verify, and the signer certificate must be accepted by the
 * {@link SignerCertificateValidator}. Only then are the digests of the signed files handed to the
 * {@link ManifestVerifier}, which compares them with the files in the container.
 * <p>
 * The JDK's secure validation mode is replaced by an equivalent explicit policy, because its limit of 30 references
 * per signature would reject containers with 30 or more files.
 */
final class XadesSignatureVerifier {

    private static final String SECURE_VALIDATION = "org.jcp.xml.dsig.secureValidation";

    private static final Set<String> XADES_SIGNATURES_NAMESPACES = Set.of(
            "http://uri.etsi.org/02918/v1.2.1#",
            "http://uri.etsi.org/02918/v1.1.1#",
            "http://uri.etsi.org/2918/v1.2.1#");

    private static final Set<String> SIGNATURE_METHODS = Set.of(
            SignatureMethod.RSA_SHA224,
            SignatureMethod.RSA_SHA256,
            SignatureMethod.RSA_SHA384,
            SignatureMethod.RSA_SHA512,
            SignatureMethod.SHA224_RSA_MGF1,
            SignatureMethod.SHA256_RSA_MGF1,
            SignatureMethod.SHA384_RSA_MGF1,
            SignatureMethod.SHA512_RSA_MGF1,
            SignatureMethod.RSA_PSS,
            SignatureMethod.ECDSA_SHA224,
            SignatureMethod.ECDSA_SHA256,
            SignatureMethod.ECDSA_SHA384,
            SignatureMethod.ECDSA_SHA512);

    private static final Set<String> DIGEST_METHODS = Set.of(
            DigestMethod.SHA224,
            DigestMethod.SHA256,
            DigestMethod.SHA384,
            DigestMethod.SHA512);

    private static final Set<String> CANONICALIZATION_METHODS = Set.of(
            CanonicalizationMethod.INCLUSIVE,
            CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS,
            CanonicalizationMethod.EXCLUSIVE,
            CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS,
            "http://www.w3.org/2006/12/xml-c14n11",
            "http://www.w3.org/2006/12/xml-c14n11#WithComments");

    /**
     * Used when unmarshalling only, to find the candidate certificates before any key is chosen.
     */
    private static final KeySelector NO_KEY = new KeySelector() {
        @Override
        public KeySelectorResult select(KeyInfo keyInfo, Purpose purpose, AlgorithmMethod method, XMLCryptoContext context) throws KeySelectorException {
            throw new KeySelectorException("No key selected");
        }
    };

    private static final int MAX_TRANSFORMS = 5;
    private static final int MIN_RSA_KEY_SIZE = 1024;
    private static final int MIN_EC_KEY_SIZE = 224;

    private XadesSignatureVerifier() {
    }

    /**
     * @param xml                        content of the signatures file, as found in the container
     * @param entryName                  name of the signatures file in the container
     * @param manifestVerifier           receives the signed files and the signer certificates
     * @param signerCertificateValidator decides whether a signer certificate is accepted
     * @throws IllegalStateException if a signature is missing, invalid or not accepted
     */
    static void verify(byte[] xml, String entryName, ManifestVerifier manifestVerifier,
                       SignerCertificateValidator signerCertificateValidator) {
        Document document = parse(xml, entryName);
        registerIds(document, entryName);

        Element root = document.getDocumentElement();
        if (!"XAdESSignatures".equals(root.getLocalName()) || !XADES_SIGNATURES_NAMESPACES.contains(root.getNamespaceURI()))
            throw new IllegalStateException(String.format("Unexpected root element in %s: {%s}%s",
                    entryName, root.getNamespaceURI(), root.getLocalName()));

        List<Element> signatureElements = signatureElements(root);
        if (signatureElements.isEmpty())
            throw new IllegalStateException(String.format("No signature found in %s", entryName));

        XMLSignatureFactory xmlSignatureFactory = XMLSignatureFactory.getInstance("DOM");

        // Verify every signature before handing any digest to the manifest verifier.
        List<VerifiedSignature> verifiedSignatures = new ArrayList<>();
        for (Element signatureElement : signatureElements)
            verifiedSignatures.add(verifySignature(xmlSignatureFactory, signatureElement, entryName, signerCertificateValidator));

        for (VerifiedSignature verifiedSignature : verifiedSignatures) {
            for (Reference reference : verifiedSignature.fileReferences())
                manifestVerifier.update(entryNameOf(reference.getURI()), null, reference.getDigestValue(),
                        reference.getDigestMethod().getAlgorithm(), entryName);

            manifestVerifier.addCertificate(toCertificate(verifiedSignature.signer(), entryName));
        }
    }

    private static VerifiedSignature verifySignature(XMLSignatureFactory xmlSignatureFactory, Element signatureElement,
                                                     String entryName, SignerCertificateValidator signerCertificateValidator) {
        try {
            XMLSignature unverified = xmlSignatureFactory.unmarshalXMLSignature(validateContext(NO_KEY, signatureElement));
            checkPolicy(unverified, entryName);

            List<X509Certificate> candidates = certificates(unverified.getKeyInfo());
            if (candidates.isEmpty())
                throw new IllegalStateException(String.format("No signer certificate found in KeyInfo of signature in %s", entryName));

            // KeyInfo may hold several certificates for the same key, e.g. renewed or cross-signed ones, so the
            // first certificate that both verifies the signature and is accepted by the validator is the signer.
            CertificateException rejection = null;
            boolean unsupportedKey = false;
            for (X509Certificate candidate : candidates) {
                if (!isAllowedKey(candidate.getPublicKey())) {
                    unsupportedKey = true;
                    continue;
                }

                DOMValidateContext context = validateContext(KeySelector.singletonKeySelector(candidate.getPublicKey()), signatureElement);
                XMLSignature signature = xmlSignatureFactory.unmarshalXMLSignature(context);
                if (!signatureValueIsValid(signature, context))
                    continue;

                List<Reference> fileReferences = new ArrayList<>();
                for (Reference reference : signature.getSignedInfo().getReferences()) {
                    if (reference.getURI().startsWith("#")) {
                        if (!reference.validate(context))
                            throw new IllegalStateException(String.format("Reference %s in %s is not valid", reference.getURI(), entryName));
                    } else {
                        fileReferences.add(reference);
                    }
                }

                try {
                    signerCertificateValidator.validate(candidate);
                } catch (CertificateException e) {
                    rejection = e;
                    continue;
                }

                return new VerifiedSignature(candidate, fileReferences);
            }

            if (rejection != null)
                throw new IllegalStateException(String.format("Signer certificate of signature in %s is not accepted: %s", entryName, rejection.getMessage()), rejection);

            if (unsupportedKey)
                throw new IllegalStateException(String.format("Signature in %s is not valid, or its key is too small or of an unsupported type", entryName));

            throw new IllegalStateException(String.format("Signature in %s is not valid", entryName));
        } catch (MarshalException | XMLSignatureException e) {
            throw new IllegalStateException(String.format("Unable to verify signature in %s: %s", entryName, e.getMessage()), e);
        }
    }

    /**
     * The name of the ZIP entry a reference points to. {@link XadesAsicManifest} encodes names with
     * {@link URLEncoder}, so they are decoded the same way: %XX escapes are decoded and '+' means space.
     * A URI that is not validly encoded (e.g. an unencoded '%' from another implementation) is used as it is.
     */
    static String entryNameOf(String uri) {
        try {
            return URLDecoder.decode(uri, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return uri;
        }
    }

    private static boolean signatureValueIsValid(XMLSignature signature, DOMValidateContext context) {
        try {
            return signature.getSignatureValue().validate(context);
        } catch (XMLSignatureException e) {
            // E.g. a certificate in the chain with a key type not matching the signature method.
            return false;
        }
    }

    private static DOMValidateContext validateContext(KeySelector keySelector, Element signatureElement) {
        DOMValidateContext context = new DOMValidateContext(keySelector, signatureElement);
        // Disabled because of its limit of 30 references, see checkPolicy() and registerIds() for the replacement.
        context.setProperty(SECURE_VALIDATION, Boolean.FALSE);
        return context;
    }

    /**
     * Same restrictions as the JDK's secure validation policy (jdk.xml.dsig.secureValidationPolicy), without
     * the limit on the number of references. Duplicate IDs are rejected by {@link #registerIds(Document, String)}.
     */
    private static void checkPolicy(XMLSignature signature, String entryName) {
        checkAllowed(CANONICALIZATION_METHODS, signature.getSignedInfo().getCanonicalizationMethod().getAlgorithm(), "canonicalization method", entryName);
        checkAllowed(SIGNATURE_METHODS, signature.getSignedInfo().getSignatureMethod().getAlgorithm(), "signature method", entryName);

        for (Reference reference : signature.getSignedInfo().getReferences()) {
            String uri = reference.getURI();
            if (uri == null || uri.isEmpty())
                throw new IllegalStateException(String.format("Reference without URI in %s", entryName));

            checkAllowed(DIGEST_METHODS, reference.getDigestMethod().getAlgorithm(), "digest method", entryName);

            List<Transform> transforms = reference.getTransforms();
            if (!uri.startsWith("#") && !transforms.isEmpty())
                throw new IllegalStateException(String.format("Transforms are not allowed on reference to %s in %s", uri, entryName));
            if (transforms.size() > MAX_TRANSFORMS)
                throw new IllegalStateException(String.format("Too many transforms on reference %s in %s", uri, entryName));
            for (Transform transform : transforms)
                checkAllowed(CANONICALIZATION_METHODS, transform.getAlgorithm(), "transform", entryName);
        }
    }

    private static void checkAllowed(Set<String> allowed, String algorithm, String what, String entryName) {
        if (!allowed.contains(algorithm))
            throw new IllegalStateException(String.format("Unsupported %s in %s: %s", what, entryName, algorithm));
    }

    private static boolean isAllowedKey(PublicKey publicKey) {
        if (publicKey instanceof RSAPublicKey rsa)
            return rsa.getModulus().bitLength() >= MIN_RSA_KEY_SIZE;
        if (publicKey instanceof ECPublicKey ec)
            return ec.getParams().getOrder().bitLength() >= MIN_EC_KEY_SIZE;
        return false;
    }

    private static List<X509Certificate> certificates(KeyInfo keyInfo) {
        List<X509Certificate> certificates = new ArrayList<>();
        if (keyInfo == null)
            return certificates;

        for (Object keyInfoContent : keyInfo.getContent())
            if (keyInfoContent instanceof X509Data x509Data)
                for (Object x509Content : x509Data.getContent())
                    if (x509Content instanceof X509Certificate certificate)
                        certificates.add(certificate);

        return certificates;
    }

    private static List<Element> signatureElements(Element root) {
        List<Element> signatures = new ArrayList<>();
        for (Node node = root.getFirstChild(); node != null; node = node.getNextSibling())
            if (node instanceof Element element
                    && XMLSignature.XMLNS.equals(element.getNamespaceURI())
                    && "Signature".equals(element.getLocalName()))
                signatures.add(element);
        return signatures;
    }

    /**
     * Registers Id attributes, so same-document references (#id) can be resolved, and rejects duplicate IDs to
     * prevent signature wrapping.
     */
    private static void registerIds(Document document, String entryName) {
        Set<String> ids = new HashSet<>();
        NodeList elements = document.getElementsByTagNameNS("*", "*");
        for (int i = 0; i < elements.getLength(); i++) {
            Element element = (Element) elements.item(i);
            NamedNodeMap attributes = element.getAttributes();
            for (int j = 0; j < attributes.getLength(); j++) {
                Attr attribute = (Attr) attributes.item(j);
                if (attribute.getNamespaceURI() != null)
                    continue;

                String name = attribute.getLocalName() != null ? attribute.getLocalName() : attribute.getName();
                if (!"Id".equals(name) && !"ID".equals(name) && !"id".equals(name))
                    continue;

                if (!ids.add(attribute.getValue()))
                    throw new IllegalStateException(String.format("Duplicate ID '%s' in %s", attribute.getValue(), entryName));
                element.setIdAttributeNode(attribute, true);
            }
        }
    }

    private static Document parse(byte[] xml, String entryName) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(null);
            return builder.parse(new ByteArrayInputStream(xml));
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("Unable to configure XML parser", e);
        } catch (SAXException | IOException e) {
            throw new IllegalStateException(String.format("Unable to read %s as XML: %s", entryName, e.getMessage()), e);
        }
    }

    private static no.difi.commons.asic.jaxb.asic.Certificate toCertificate(X509Certificate x509Certificate, String entryName) {
        try {
            no.difi.commons.asic.jaxb.asic.Certificate certificate = new no.difi.commons.asic.jaxb.asic.Certificate();
            certificate.setCertificate(x509Certificate.getEncoded());
            // Same format as for CAdES, see SignatureVerifier.
            certificate.setSubject(X500Name.getInstance(x509Certificate.getSubjectX500Principal().getEncoded()).toString());
            certificate.setCert(entryName);
            return certificate;
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException("Unable to encode signer certificate", e);
        }
    }

    private record VerifiedSignature(X509Certificate signer, List<Reference> fileReferences) {
    }
}
