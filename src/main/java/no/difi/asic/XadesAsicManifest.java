package no.difi.asic;

import no.difi.commons.asic.jaxb.xades.DataObjectFormatType;
import no.difi.commons.asic.jaxb.xades.SignedDataObjectPropertiesType;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.XMLConstants;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static java.util.Arrays.asList;
import static java.util.Collections.singletonList;

class XadesAsicManifest extends AbstractAsicManifest {

    private static final String C14V1 = CanonicalizationMethod.INCLUSIVE;
    private static final String ASIC_NAMESPACE = "http://uri.etsi.org/02918/v1.2.1#";
    private static final String SIGNED_PROPERTIES_TYPE = "http://uri.etsi.org/01903#SignedProperties";

    private static final CreateXadesArtifacts createXAdESArtifacts = new CreateXadesArtifacts();

    private final XMLSignatureFactory xmlSignatureFactory;
    private final SignatureMethod signatureMethod;
    private final CanonicalizationMethod canonicalizationMethod;
    private final Transform canonicalXmlTransform;
    private final DigestMethod digestMethod;
    private final List<Reference> references = new ArrayList<>();
    // \XAdESSignature\Signature\Object\QualifyingProperties\SignedProperties\SignedDataObjectProperties
    private final SignedDataObjectPropertiesType signedDataObjectProperties = new SignedDataObjectPropertiesType();

    public XadesAsicManifest(MessageDigestAlgorithm messageDigestAlgorithm) {
        super(messageDigestAlgorithm);

        xmlSignatureFactory = getSignatureFactory();
        signatureMethod = getSignatureMethod(xmlSignatureFactory);

        try {
            canonicalizationMethod = xmlSignatureFactory.newCanonicalizationMethod(C14V1, (C14NMethodParameterSpec) null);
            canonicalXmlTransform = xmlSignatureFactory.newTransform(C14V1, (TransformParameterSpec) null);
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            throw new IllegalStateException("Kunne ikke initialisere xml-signering", e);
        }

        digestMethod = getDigestMethod(messageDigestAlgorithm);
    }

    private XMLSignatureFactory getSignatureFactory() {
        try {
            return XMLSignatureFactory.getInstance("DOM", "XMLDSig");
        } catch (NoSuchProviderException e) {
            throw new IllegalStateException("Could not find provider for DOM:XMLDSig", e);
        }
    }

    private SignatureMethod getSignatureMethod(XMLSignatureFactory xmlSignatureFactory) {
        try {
            return xmlSignatureFactory.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null);
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            throw new IllegalStateException("Could not get signature method", e);
        }
    }

    private DigestMethod getDigestMethod(MessageDigestAlgorithm messageDigestAlgorithm) {
        try {
            return xmlSignatureFactory.newDigestMethod(messageDigestAlgorithm.getUri(), null);
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            throw new IllegalStateException("Could not create DigestMethod!", e);
        }
    }

    @Override
    public void add(String filename, MimeType mimeType) {
        String id = String.format("ID_%s", references.size());

        references.add(xmlSignatureFactory.newReference(
                encodeFilename(filename),
                digestMethod,
                null,
                null,
                id, messageDigest.digest()));

        // \XAdESSignature\Signature\Object\QualifyingProperties\SignedProperties\SignedDataObjectProperties\DataObjectFormat
        DataObjectFormatType dataObjectFormatType = new DataObjectFormatType();
        dataObjectFormatType.setObjectReference(String.format("#%s", id));
        dataObjectFormatType.setMimeType(mimeType.toString());

        signedDataObjectProperties.getDataObjectFormat().add(dataObjectFormatType);
    }

    private String encodeFilename(String filename) {
        try {
            return URLEncoder.encode(filename, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(String.format("Could not URL encode filename = '%s'", filename), e);
        }
    }

    public byte[] toBytes(SignatureHelper signatureHelper) {
        // Generer XAdES-dokument som skal signeres, informasjon om nøkkel brukt til signering og informasjon om hva som er signert
        XadesArtifacts xadesArtifacts = createXAdESArtifacts.createArtifactsToSign(
                signedDataObjectProperties.getDataObjectFormat(),
                signatureHelper.getX509Certificate());

        // Lag signatur-referanse for XaDES properties
        references.add(xmlSignatureFactory.newReference(
                xadesArtifacts.getSignablePropertiesReferenceUri(),
                digestMethod,
                singletonList(canonicalXmlTransform),
                SIGNED_PROPERTIES_TYPE,
                null
        ));

        KeyInfo keyInfo = keyInfo(signatureHelper.getCertificateChain());
        // \XAdESSignature\Signature\SignedInfo
        SignedInfo signedInfo = xmlSignatureFactory.newSignedInfo(canonicalizationMethod, signatureMethod, references);

        // Imported into the signature document, so the XMLObject moves this element into the signature instead of copying it,
        // and the Id registered below is the one of the element in the signature.
        Document signedDocument = DomUtils.newEmptyXmlDocument();
        Element qualifyingProperties = (Element) signedDocument.importNode(xadesArtifacts.getDocument().getDocumentElement(), true);
        Element signedProperties = findSignedProperties(qualifyingProperties, xadesArtifacts.getSignablePropertiesReferenceUri());

        // Definer signatur over XAdES-dokument
        XMLObject xmlObject = xmlSignatureFactory.newXMLObject(singletonList(new DOMStructure(qualifyingProperties)), null, null, null);
        XMLSignature xmlSignature = xmlSignatureFactory.newXMLSignature(signedInfo, keyInfo, singletonList(xmlObject), "Signature", null);

        DOMSignContext signContext = new DOMSignContext(signatureHelper.keyPair.getPrivate(), addXAdESSignaturesElement(signedDocument));
        // #SignedProperties is digested where it is in the signature, after the Object is added, in the namespace
        // context of its ancestors, as verifiers do. Digesting it apart from the signature gave an invalid digest when
        // inherited namespace declarations differ, e.g. when QualifyingProperties is marshalled by MOXy, which declares
        // no default namespace, so SignedProperties inherits the default namespace of Signature.
        signContext.setIdAttributeNS(signedProperties, null, "Id");

        try {
            xmlSignature.sign(signContext);
        } catch (MarshalException e) {
            throw new IllegalStateException("Could not marshal ASiC-E signature.xml", e);
        } catch (XMLSignatureException e) {
            throw new IllegalStateException("Could not sign ASiC-E", e);
        }

        return DomUtils.serializeToXml(signedDocument);
    }

    public List<Reference> getReferences() {
        return Collections.unmodifiableList(references);
    }

    private static Element findSignedProperties(Element qualifyingProperties, String referenceUri) {
        String id = referenceUri.substring(1);
        for (Node node = qualifyingProperties.getFirstChild(); node != null; node = node.getNextSibling())
            if (node instanceof Element element && "SignedProperties".equals(element.getLocalName()) && id.equals(element.getAttribute("Id")))
                return element;
        throw new IllegalStateException("Didn't find SignedProperties in QualifyingProperties.");
    }

    private static Element addXAdESSignaturesElement(Document doc) {
        Element element = doc.createElementNS(ASIC_NAMESPACE, "XAdESSignatures");
        // Declared in the DOM, as when serialized, so the DOM that is signed has the namespaces that verifiers see.
        element.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, XMLConstants.XMLNS_ATTRIBUTE, ASIC_NAMESPACE);
        return (Element) doc.appendChild(element);
    }

    private KeyInfo keyInfo(final Certificate[] sertifikater) {
        KeyInfoFactory keyInfoFactory = xmlSignatureFactory.getKeyInfoFactory();
        X509Data x509Data = keyInfoFactory.newX509Data(asList(sertifikater));
        return keyInfoFactory.newKeyInfo(singletonList(x509Data));
    }

    /**
     * Verifies the signatures in a XAdES signatures file and hands the signed files to the manifest verifier.
     *
     * @throws IllegalStateException if a signature is missing, invalid or its signer certificate is not accepted
     * @see XadesSignatureVerifier
     */
    public static void extractAndVerify(byte[] xml, String entryName, ManifestVerifier manifestVerifier,
                                        SignerCertificateValidator signerCertificateValidator) {
        XadesSignatureVerifier.verify(xml, entryName, manifestVerifier, signerCertificateValidator);
    }

}
