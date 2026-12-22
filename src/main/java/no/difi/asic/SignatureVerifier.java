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

                X509CertificateHolder accepted = signerCertificate(signerInformation, matches, signerCertificateValidator);
                logger.info(accepted.getSubject().toString());

                if (signer == null)
                    signer = accepted;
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

    /**
     * Several certificates may match the signer identifier, e.g. renewed or cross-signed certificates for the
     * same key when the signer is identified by subject key identifier. The signer certificate is the first one
     * that both verifies the signature and is accepted by the validator.
     */
    private static X509CertificateHolder signerCertificate(SignerInformation signerInformation,
                                                           Collection<X509CertificateHolder> candidates,
                                                           SignerCertificateValidator signerCertificateValidator) throws CertificateException {
        CertificateException rejection = null;

        for (X509CertificateHolder candidate : candidates) {
            if (!verifies(signerInformation, candidate))
                continue;

            X509Certificate x509Certificate = certificateConverter.getCertificate(candidate);
            try {
                signerCertificateValidator.validate(x509Certificate);
                return candidate;
            } catch (CertificateException e) {
                rejection = e;
            }
        }

        if (rejection != null)
            throw new SignerCertificateNotAcceptedException(
                    String.format("Signer certificate is not accepted: %s", rejection.getMessage()), rejection);

        throw new IllegalStateException("Signature does not match signer certificate.");
    }

    private static boolean verifies(SignerInformation signerInformation, X509CertificateHolder certificate) {
        try {
            return signerInformation.verify(jcaSimpleSignerInfoVerifierBuilder.build(certificate));
        } catch (Exception e) {
            // E.g. a key type not matching the signature algorithm.
            logger.debug("Signature not verified with {}: {}", certificate.getSubject(), e.getMessage());
            return false;
        }
    }

    private static class SignerCertificateNotAcceptedException extends RuntimeException {
        SignerCertificateNotAcceptedException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
