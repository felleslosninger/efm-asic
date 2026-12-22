package no.difi.asic;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.List;

/**
 * Decides whether the certificate of a signer of an ASiC container is accepted, e.g. that it belongs to the
 * expected sender and is issued by a trusted CA.
 * <p>
 * The validator is called for each signature (XAdES and CAdES) after the signature itself has been verified
 * with the public key of the certificate. Throw {@link CertificateException} to reject the container.
 * <p>
 * Without a validator, any certificate that verifies the signature is accepted. The signature then only proves
 * that the content has not been altered after signing, not who signed it.
 */
@FunctionalInterface
public interface SignerCertificateValidator {

    /**
     * Accepts any signer certificate. The signature itself is still verified.
     */
    SignerCertificateValidator ACCEPT_ALL = certificate -> {
    };

    /**
     * @param certificate certificate of the signer, whose public key verified the signature
     * @throws CertificateException if the certificate is not accepted
     */
    void validate(X509Certificate certificate) throws CertificateException;

    /**
     * Accepts only the given certificates, compared by their encoded form.
     *
     * @param certificates accepted signer certificates
     * @return validator accepting only the given certificates
     */
    static SignerCertificateValidator acceptOnly(X509Certificate... certificates) {
        return acceptOnly(List.of(certificates));
    }

    /**
     * Accepts only the given certificates, compared by their encoded form.
     *
     * @param certificates accepted signer certificates
     * @return validator accepting only the given certificates
     */
    static SignerCertificateValidator acceptOnly(Collection<X509Certificate> certificates) {
        List<X509Certificate> accepted = List.copyOf(certificates);
        return certificate -> {
            if (!accepted.contains(certificate))
                throw new CertificateException(String.format("Signer certificate is not accepted: %s",
                        certificate.getSubjectX500Principal().getName()));
        };
    }
}
