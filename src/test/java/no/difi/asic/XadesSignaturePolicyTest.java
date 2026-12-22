package no.difi.asic;

import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The JDK's secure validation mode is replaced by an explicit policy in {@link XadesSignatureVerifier}. Each test
 * uses a correctly signed signatures file that breaks one rule of the policy, so it fails because of the policy
 * and not because of a broken signature.
 */
public class XadesSignaturePolicyTest {

    private static final String SIGNATURES = "META-INF/signatures.xml";
    private static final String DOCUMENT = "document.txt";
    private static final byte[] DOCUMENT_CONTENT = "Hello, world!".getBytes(StandardCharsets.UTF_8);

    private static final Map<String, String> JAVA_DIGEST_NAMES = Map.of(
            DigestMethod.SHA1, "SHA-1",
            DigestMethod.SHA256, "SHA-256");

    private final XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");

    private KeyPair keyPair;
    private X509Certificate certificate;

    @BeforeClass
    public void setUp() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        keyPair = keyPairGenerator.generateKeyPair();
        certificate = TestUtil.selfSignedCertificate("CN=signer", keyPair);
    }

    @Test
    public void fixtureFollowingPolicyIsAccepted() throws Exception {
        ManifestVerifier manifestVerifier = verify(sign(SignatureMethod.RSA_SHA256, DigestMethod.SHA256, List.of(), List.of(), keyPair, certificate));

        manifestVerifier.update(DOCUMENT, MessageDigest.getInstance("SHA-256").digest(DOCUMENT_CONTENT), null);
        manifestVerifier.verifyAllVerified();
        Assert.assertEquals(manifestVerifier.getAsicManifest().getCertificate().size(), 1);
    }

    @Test
    public void sha1SignatureMethodIsRejected() throws Exception {
        assertRejected(sign(SignatureMethod.RSA_SHA1, DigestMethod.SHA256, List.of(), List.of(), keyPair, certificate),
                "Unsupported signature method in " + SIGNATURES + ": " + SignatureMethod.RSA_SHA1);
    }

    @Test
    public void sha1DigestMethodIsRejected() throws Exception {
        assertRejected(sign(SignatureMethod.RSA_SHA256, DigestMethod.SHA1, List.of(), List.of(), keyPair, certificate),
                "Unsupported digest method in " + SIGNATURES + ": " + DigestMethod.SHA1);
    }

    @Test
    public void transformOnFileReferenceIsRejected() throws Exception {
        assertRejected(sign(SignatureMethod.RSA_SHA256, DigestMethod.SHA256, List.of(c14n()), List.of(), keyPair, certificate),
                "Transforms are not allowed on reference to " + DOCUMENT);
    }

    @Test
    public void nonCanonicalizationTransformIsRejected() throws Exception {
        Transform base64 = factory.newTransform(Transform.BASE64, (TransformParameterSpec) null);
        assertRejected(sign(SignatureMethod.RSA_SHA256, DigestMethod.SHA256, List.of(), List.of(base64), keyPair, certificate),
                "Unsupported transform in " + SIGNATURES + ": " + Transform.BASE64);
    }

    @Test
    public void tooManyTransformsAreRejected() throws Exception {
        List<Transform> transforms = List.of(c14n(), c14n(), c14n(), c14n(), c14n(), c14n());
        assertRejected(sign(SignatureMethod.RSA_SHA256, DigestMethod.SHA256, List.of(), transforms, keyPair, certificate),
                "Too many transforms on reference #internal");
    }

    @Test
    public void tooSmallRsaKeyIsRejected() throws Exception {
        // Built from a modulus rather than generated, as only the size matters here.
        Assert.assertFalse(XadesSignatureVerifier.isAllowedKey(rsaPublicKey(768)));
        Assert.assertFalse(XadesSignatureVerifier.isAllowedKey(rsaPublicKey(1023)));
        Assert.assertTrue(XadesSignatureVerifier.isAllowedKey(rsaPublicKey(1024)));
        Assert.assertTrue(XadesSignatureVerifier.isAllowedKey(keyPair.getPublic()));
    }

    private static PublicKey rsaPublicKey(int size) throws Exception {
        BigInteger modulus = BigInteger.ONE.shiftLeft(size - 1).setBit(0);
        return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, BigInteger.valueOf(65537)));
    }

    private ManifestVerifier verify(byte[] xml) {
        ManifestVerifier manifestVerifier = new ManifestVerifier(null);
        XadesSignatureVerifier.verify(xml, SIGNATURES, manifestVerifier, SignerCertificateValidator.ACCEPT_ALL);
        return manifestVerifier;
    }

    private void assertRejected(byte[] xml, String messagePart) {
        IllegalStateException e = Assert.expectThrows(IllegalStateException.class, () -> verify(xml));
        Assert.assertTrue(e.getMessage().contains(messagePart), e.getMessage());
    }

    /**
     * Signs a reference to {@link #DOCUMENT} with the given digest method and transforms, and optionally a
     * same-document reference to an element with the given transforms. Digests are given, not calculated, so any
     * transform can be used.
     */
    private byte[] sign(String signatureMethod, String digestMethod, List<Transform> fileTransforms,
                        List<Transform> internalTransforms, KeyPair signingKeyPair, X509Certificate signingCertificate) throws Exception {
        MessageDigest messageDigest = MessageDigest.getInstance(JAVA_DIGEST_NAMES.get(digestMethod));

        List<Reference> references = new ArrayList<>();
        references.add(factory.newReference(DOCUMENT, factory.newDigestMethod(digestMethod, null), fileTransforms,
                null, null, messageDigest.digest(DOCUMENT_CONTENT)));
        if (!internalTransforms.isEmpty())
            references.add(factory.newReference("#internal", factory.newDigestMethod(digestMethod, null), internalTransforms,
                    null, null, messageDigest.digest("internal".getBytes(StandardCharsets.UTF_8))));

        KeyInfoFactory keyInfoFactory = factory.getKeyInfoFactory();
        Document document = DomUtils.newEmptyXmlDocument();
        Element root = (Element) document.appendChild(document.createElementNS("http://uri.etsi.org/02918/v1.2.1#", "XAdESSignatures"));

        factory.newXMLSignature(
                factory.newSignedInfo(
                        factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, (C14NMethodParameterSpec) null),
                        factory.newSignatureMethod(signatureMethod, null),
                        references),
                keyInfoFactory.newKeyInfo(List.of(keyInfoFactory.newX509Data(List.of(signingCertificate)))))
                .sign(new DOMSignContext(signingKeyPair.getPrivate(), root));

        return DomUtils.serializeToXml(document);
    }

    private Transform c14n() throws Exception {
        return factory.newTransform(CanonicalizationMethod.INCLUSIVE, (TransformParameterSpec) null);
    }
}
