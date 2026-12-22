# Changelog


# Java 21 releases

# Unreleased

* XAdES: containers written while EclipseLink MOXy is the JAXB implementation now have a valid `SignedProperties` digest. Before, 1.2.0 rejected them when reading ("Reference #SignedProperties ... is not valid"), as MOXy declares no default namespace on `QualifyingProperties`, and the digest was computed apart from the signature, without the namespaces `SignedProperties` inherits there (see [MOVE-5644](https://digdir.atlassian.net/browse/MOVE-5644))
  * Containers already written this way cannot be read with 1.2.0 or later, and must be written again
  * The tests now run with both GlassFish jaxb-runtime and MOXy
* CAdES `ASiCManifest` and OASIS `manifest.xml` with a `DOCTYPE` are now rejected also with EclipseLink MOXy (jaxb-runtime already rejected them). They are now parsed by this library instead of by the JAXB implementation, as MOXy expanded entities and resolved external entities (XXE), before any signature was verified (see [MOVE-5644](https://digdir.atlassian.net/browse/MOVE-5644))
* Malformed metadata now gives `IllegalStateException` with a clear message, instead of `NullPointerException` or `ClassCastException` (see [MOVE-5644](https://digdir.atlassian.net/browse/MOVE-5644)):
  * CAdES `ASiCManifest` with another root element, without `SigReference`, or with a `DataObjectReference` without (or with empty) `URI`, `DigestMethod` (or its `Algorithm`) or `DigestValue`
  * OASIS `manifest.xml` with another root element, or a `file-entry` without `full-path`, also in `AsicUtils.combine()`. A `file-entry` without `full-path` is now also rejected by `AsicReader` / `AsicVerifier`, which accepted it before
  * Two CAdES manifests referring to the same signature

# 1.2.0

* The XML signature in XAdES containers (`META-INF/signatures*.xml`) is now verified when reading with `AsicReader` or `AsicVerifier`. Before, only the file digests were read, so a container with a forged or missing signature was accepted (see [MOVE-5644](https://digdir.atlassian.net/browse/MOVE-5644))
  * Each signature must verify with a certificate in its own `KeyInfo`, and same-document references (e.g. `SignedProperties`) must verify
  * Algorithms are restricted as in the JDK's secure validation mode (no SHA-1 or MD5), but without its limit of 30 files
  * Documents with a `DOCTYPE` or duplicate IDs are rejected
  * Signatures using the non-standard digest URIs `http://www.w3.org/2000/09/xmldsig#sha256` etc. are no longer accepted
  * The signer certificate is now listed in `getAsicManifest().getCertificate()` and as `certRef` of the signed files, as for CAdES
* New `SignerCertificateValidator`, set with `AsicReaderFactory.setSignerCertificateValidator()` / `AsicVerifierFactory.setSignerCertificateValidator()`, to check that a signer (XAdES or CAdES) is the expected sender. Default accepts any signer (see [MOVE-5644](https://digdir.atlassian.net/browse/MOVE-5644))
* CAdES: every signer in a signature must now verify, not only one of them
* A container must now have at least one verified signature, also when it holds no files
* A container with two entries of the same name (including `mimetype`) is now rejected. Before, a file added twice with the same content counted as signed without any signature (see [MOVE-5644](https://digdir.atlassian.net/browse/MOVE-5644))
* XAdES: file references are now URL-decoded, so containers written by this library with file names containing space, `/`, `+`, `%` or non-ASCII characters can be read. A literal `+` in a reference from another implementation is read as space

# 1.0.4

* The ZipBomb limit for each META-INF entry (default 1 GiB) can now be configured with `AsicReaderFactory.setMaxMetadataSize()` / `AsicVerifierFactory.setMaxMetadataSize()` or the system property `no.difi.asic.maxMetadataSize` (see [#56](https://github.com/felleslosninger/efm-asic/issues/56))
* `AsicReaderFactory.open(Path)` and `AsicVerifierFactory.verify(Path)` now close the file if opening or verifying the container fails
* ZipBomb protection now also covers the `mimetype` entry, which is read at most 1 KiB before failing with `IllegalStateException` (see [MOVE-5471](https://digdir.atlassian.net/browse/MOVE-5471))
* ZipBomb protection now also covers manifests read by `AsicUtils.combine()`, which fails with `RuntimeException` when a manifest exceeds the default META-INF limit (1 GiB, or the system property `no.difi.asic.maxMetadataSize`) (see [MOVE-5472](https://digdir.atlassian.net/browse/MOVE-5472))

# 1.0.3

* `AsicReader.inputStream()` now reads in bulk instead of one byte at a time, which made large entries very slow to read (see [MOVE-5350](https://digdir.atlassian.net/browse/MOVE-5350))

# 1.0.2

* Bumped Bouncy Castle (bcpkix-jdk18on) from 1.84 to 1.86, fixing CVE-2026-8763 and CVE-2026-13506 (see [MOVE-5165](https://digdir.atlassian.net/browse/MOVE-5165))

# 1.0.1

* ZipBomb protection was upped to 1 GiB pr META-INF entry (see [MOVE-3770](https://digdir.atlassian.net/browse/MOVE-3770))

# 1.0.0

* Java 21
* Jakarta EE for XML binding
* ZipBomb protection (limits at 1 MiB pr META-INF entry)

# Older Java 8 releases

```
Coordinates                           Last updated
===========                           ============
no.difi.commons:commons-asic:0.12.0   19 Oct 2023 at 12:46 (CEST)
no.difi.commons:commons-asic:0.11.0   25 Mar 2022 at 08:49 (CET)
no.difi.commons:commons-asic:0.10.0   07 Dec 2021 at 12:10 (CET)
no.difi.commons:commons-asic:0.9.5    09 Nov 2021 at 09:46 (CET)
no.difi.commons:commons-asic:0.9.4    30 Jun 2021 at 10:05 (CEST)
no.difi.commons:commons-asic:0.9.3    25 Jul 2017 at 14:13 (CEST)
no.difi.commons:commons-asic:0.9.2    07 Apr 2016 at 14:26 (CEST)
no.difi.commons:commons-asic:0.9.1    31 Jul 2015 at 17:04 (CEST)
no.difi.commons:commons-asic:0.9.0    27 Jul 2015 at 20:15 (CEST)
```

## 0.9.2

* Added wrappers for encryption and decryption content on-fly.
* Remove dependencies commons-codec (now test only) and commons-io, adding Guava.
* Some refactoring.

## 0.9.1

* Some refactoring.

## 0.9.0

* Initial release.