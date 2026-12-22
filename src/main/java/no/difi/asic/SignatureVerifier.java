package no.difi.asic;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.util.Store;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collection;

/**
 * Verifies CAdES signatures (META-INF/*.p7s) of ASiC-E containers.
 *
 * @author erlend
 */
public class SignatureVerifier {

    private static final Logger logger = LoggerFactory.getLogger(SignatureVerifier.class);

    private static final JcaSimpleSignerInfoVerifierBuilder jcaSimpleSignerInfoVerifierBuilder =
            new JcaSimpleSignerInfoVerifierBuilder().setProvider(BCHelper.getProvider());

    private static final JcaX509CertificateConverter certificateConverter =
            new JcaX509CertificateConverter().setProvider(BCHelper.getProvider());

    /**
     * Verifies the signature, accepting any signer certificate.
     *
     * @see #validate(byte[], byte[], SignerCertificateValidator)
     */
    public static no.difi.commons.asic.jaxb.asic.Certificate validate(byte[] data, byte[] signature) {
        return validate(data, signature, SignerCertificateValidator.ACCEPT_ALL);
    }

    /**
     * Verifies that every signer in the CMS signature has signed the data, and that each signer certificate is
     * accepted by the validator.
     *
     * @param data                       the signed data, i.e. the ASiC manifest
     * @param signature                  the detached CMS signature
     * @param signerCertificateValidator decides whether a signer certificate is accepted
     * @return the signer certificate
     * @throws IllegalStateException if the signature is invalid or a signer certificate is not accepted
     */
    @SuppressWarnings("unchecked")
    public static no.difi.commons.asic.jaxb.asic.Certificate validate(byte[] data, byte[] signature,
                                                                      SignerCertificateValidator signerCertificateValidator) {
        X509CertificateHolder signer = null;

        try {
            CMSSignedData cmsSignedData = new CMSSignedData(new CMSProcessableByteArray(data), signature);
            Store<X509CertificateHolder> store = cmsSignedData.getCertificates();

            for (SignerInformation signerInformation : cmsSignedData.getSignerInfos().getSigners()) {
                Collection<X509CertificateHolder> matches = store.getMatches(signerInformation.getSID());
                if (matches.isEmpty())
                    throw new IllegalStateException("Signer certificate not found in signature.");

                X509CertificateHolder x509Certificate = matches.iterator().next();
                logger.info(x509Certificate.getSubject().toString());

                if (!signerInformation.verify(jcaSimpleSignerInfoVerifierBuilder.build(x509Certificate)))
                    throw new IllegalStateException("Signature does not match signer certificate.");

                checkSignerCertificate(x509Certificate, signerCertificateValidator);

                if (signer == null)
                    signer = x509Certificate;
            }

            if (signer == null)
                throw new IllegalStateException("No signer found in signature.");

            no.difi.commons.asic.jaxb.asic.Certificate certificate = new no.difi.commons.asic.jaxb.asic.Certificate();
            certificate.setCertificate(signer.getEncoded());
            certificate.setSubject(signer.getSubject().toString());
            return certificate;
        } catch (SignerCertificateNotAcceptedException e) {
            logger.warn(e.getMessage());
            throw new IllegalStateException(e.getMessage(), e);
        } catch (Exception e) {
            logger.warn("Unable to verify signature: {}", e.getMessage());
            throw new IllegalStateException("Unable to verify signature.", e);
        }
    }

    private static void checkSignerCertificate(X509CertificateHolder x509CertificateHolder,
                                               SignerCertificateValidator signerCertificateValidator) throws CertificateException {
        X509Certificate x509Certificate = certificateConverter.getCertificate(x509CertificateHolder);
        try {
            signerCertificateValidator.validate(x509Certificate);
        } catch (CertificateException e) {
            throw new SignerCertificateNotAcceptedException(
                    String.format("Signer certificate is not accepted: %s", e.getMessage()), e);
        }
    }

    private static class SignerCertificateNotAcceptedException extends RuntimeException {
        SignerCertificateNotAcceptedException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
