> [!WARNING]
> Please note that this project is in maintenance mode.
> 
> It is currently being maintained for the purpose of eFormidlings use of the advanced signature container (ASiC) format.
>
> Bugs will be fixed and dependencies kept up to date, but no new features will be added.
>
> eFormidling is looking into alternatives and might archive the project in the future.
>
> Alternatives to this project include:
>
> - KS FIKS is maintaining a fork of this libarary at https://github.com/ks-no/asic (also for .NET at https://github.com/ks-no/fiks-asice-dotnet)
> - The Digital Signature Service (part of the Digital Europe eSignature building block) is maintaining a set of libraries for building and validating ASiC (and more) at https://github.com/esig/dss

# Associated Signature Container (ASiC)

An ASiC file is simply a ZIP archive created according to some rules set forth in the specifications. 

The benefits of using containers for message transfer are:
* all files are kept together as a single collection.
* very efficient with regards to space.
* due to the compressed format, communication bandwith is utilized better
* message integrity is provided, using message digests and signatures.
* confidentiality is provied by encryption using AES-256 in GCM mode

This component provides an easy-to-use factory for creating ASiC-E containers.

Conformance is claimed according to 7.2.1 (TBA) and 7.2.2 in
[ETSI TS 102 918 V1.3.1](http://webapp.etsi.org/workprogram/Report_WorkItem.asp?WKI_ID=42455).

## To build from source
Build with Java 21 and a recent Maven 3 version like this :
```
mvn clean install

# For reference - these were my Java and Maven versions

java -version
# openjdk version "21.0.5" 2024-10-15 LTS
# OpenJDK Runtime Environment Temurin-21.0.5+11 (build 21.0.5+11-LTS)
# OpenJDK 64-Bit Server VM Temurin-21.0.5+11 (build 21.0.5+11-LTS, mixed mode, sharing)

mvn -version
# Apache Maven 3.9.9 (8e8579a9e76f7d015ee5ec7bfcdc97d260186937)
```

## Maven Releases
Latest `1.x.y` series is for Java 21+, while the older series based on Java 8 ended with version `0.12.0` release on `19 Oct 2023`.
Newer versions are published to GitHub Packages rather than Maven Central.

<table>
<tr>
<th>1.x.y for Java 21 (in maintenance mode)</th>
<th>0.x.y for Java 8 (no longer maintained)</th>
</tr>
<tr>
<td>

```xml
<dependency>
    <groupId>no.difi.commons</groupId>
    <artifactId>commons-asic</artifactId>
    <version>1.0.1</version>
</dependency>
```

</td>
<td>

```xml
<dependency>
    <groupId>no.difi.commons</groupId>
    <artifactId>commons-asic</artifactId>
    <version>0.12.0</version>
</dependency>
```

</td>
</tr>
</table>

## Important Note about ZipBomb prevention
Starting with version 1.0.0 we have added simple protection against [ZipBomb](https://github.com/felleslosninger/efm-asic/security/advisories/GHSA-rc4q-523c-3qmm).

This has been implemented with a custom `ByteArrayOutputStream` that limits decoding of each file in `META-INF` to 1 GiB by default (see [MaxSizeProtectedOutputStream](src/main/java/no/difi/asic/zipbomb/MaxSizeProtectedOutputStream.java), was 1 MiB in v 1.0.0).

The only use of `MaxSizeProtectedOutputStream` is in the `handleMetadataEntry()` method in [AbstractAsicReader](src/main/java/no/difi/asic/AbstractAsicReader.java).

### Configuring the limit

The limit can be lowered (or raised), which is useful when processing several ASiC files in parallel:

* Per factory, takes precedence over the system property:
  ```java
  AsicReaderFactory.newFactory().setMaxMetadataSize(10L * 1024 * 1024);   // 10 MiB
  AsicVerifierFactory.newFactory().setMaxMetadataSize(10L * 1024 * 1024); // 10 MiB
  ```
  Configure the factory before sharing it between threads.
* Globally, using the system property `no.difi.asic.maxMetadataSize` (in bytes), read each time a container is opened:
  ```
  -Dno.difi.asic.maxMetadataSize=10485760
  ```
  An invalid value makes every `open()`/`verify()` fail with `IllegalArgumentException`.

The limit must be between 1 KiB and 2147483639 bytes (just below 2 GiB, the most a byte array can hold). If nothing is configured, the default is still 1 GiB.

Note that the limit applies to each `META-INF` entry separately, and it is not a bound on memory use. Reading an entry close to the limit can temporarily use several times the limit in heap, so leave room for that when sizing the JVM.

## What does it look like?

In general the archive looks something like depicted below 

```
asic-container.asice: 
   |
   +-- mimetype
   |
   +-- bii-envelope.xml
   |
   +-- bii-document.xml
   |
   +-- META-INF/
          |
          + asicmanifest.xml
          |
          + signature.p7s   
   
```

Consult the [AsicCadesContainerWriterTest](src/test/java/no/difi/asic/AsicWriterTest.java) for sample usage.
Here is a rough sketch on how to do it:
```java
// Creates an ASiC archive after which every entry is read back from the archive.

// Name of the file to hold the the ASiC archive
File archiveOutputFile = new File(System.getProperty("java.io.tmpdir"), "asic-sample-default.zip");

// Creates an AsicWriterFactory with default signature method
AsicWriterFactory asicWriterFactory = AsicWriterFactory.newFactory();

// Creates the actual container with all the data objects (files) and signs it.
AsicWriter asicWriter = asicWriterFactory.newContainer(archiveOutputFile)
        // Adds an ordinary file, using the file name as the entry name
        .add(biiEnvelopeFile)
                // Adds another file, explicitly naming the entry and specifying the MIME type
        .add(biiMessageFile, BII_MESSAGE_XML, MimeType.forString("application/xml"))
                // Signing the contents of the archive, closes it for further changes.
        .sign(keystoreFile, TestUtil.keyStorePassword(), TestUtil.privateKeyPassword());

// Opens the generated archive and reads each entry
AsicReader asicReader = AsicReaderFactory.newFactory().open(archiveOutputFile);

String entryName;

// Iterates over each entry and writes the contents into a file having same name as the entry
while ((entryName = asicReader.getNextFile()) != null) {
    log.debug("Read entry " + entryName);
    
    // Creates file with same name as entry
    File file = new File(entryName);
    // Ensures we don't overwrite anything
    if (file.exists()) {
        throw new IllegalStateException("File already exists");
    }
    asicReader.writeFile(file);
    
    // Removes file immediately, since this is just a test 
    file.delete();  
}
asicReader.close(); 
```

## Security

This library verifies all signatures (CAdES `META-INF/*.p7s` and XAdES `META-INF/signatures*.xml`) when a container is
read with `AsicReader` or `AsicVerifier`. Reading fails with `IllegalStateException` if a signature is invalid, or if a
file in the container is not covered by a valid signature. Note that `AsicReader` only reports this when
`getNextFile()` returns the end of the container, so read all entries before trusting any of them.

A valid signature only proves that the content has not been changed since it was signed, not who signed it. To check
that the signer is the expected sender, set a `SignerCertificateValidator`. It is called with the certificate of each
signer, after the signature has been verified with that certificate:

```java
AsicReaderFactory.newFactory()
        .setSignerCertificateValidator(certificate -> {
            // E.g. validate the chain against trusted CAs and check the organization number of the sender.
            // Throw CertificateException to reject the container.
        });

// Or accept only known certificates:
AsicVerifierFactory.newFactory()
        .setSignerCertificateValidator(SignerCertificateValidator.acceptOnly(expectedCertificate));
```

Without a validator, any certificate is accepted. The certificates of the signers are exposed in `getAsicManifest()`.

`META-INF/manifest.xml` (the OpenDocument manifest, `getOasisManifest()`) is not covered by any signature, so do not
trust the MIME types in it.


## Creating an ASiC-E container manually

This is how you create an ASiC container manually:

1. Create empty directory named `asic-sample`
1. Copy the files `bii-envelope.xml`and `bii-trns081.xml` into `asic-sample`
1. Create the directory `META-INF`:
1. Compute the SHA-256 digest value for the files and save them:
```
openssl dgst -sha256 -binary bii-envelope |base64
openssl dgst -sha256 -binary bii-message |base64

```
1. Create the file `META-INF/asicmanifest.xml`, add an entry for each file and
paste the SHA-256 values computed in the previous step. The file should look something like this:
```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ASiCManifest xmlns="http://uri.etsi.org/02918/v1.2.1#" xmlns:ns2="http://www.w3.org/2000/09/xmldsig#">
    <SigReference URI="META-INF/signature.p7s" MimeType="application/x-pkcs7-signature"/>
    <DataObjectReference URI="bii-trns081.xml" MimeType="application/xml">
        <ns2:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ns2:DigestValue>morANIlh3TGxMUsJWKfICly7YXoduG7LCohAKc2Sip8=</ns2:DigestValue>
    </DataObjectReference>
    <DataObjectReference URI="bii-envelope.xml" MimeType="application/xml">
        <ns2:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ns2:DigestValue>IZ9yiwKHsTWMcyFebi7csqOOIHohy2gPd02VSfbyUCI=</ns2:DigestValue>
    </DataObjectReference>
</ASiCManifest>
```
1. Create the signature, which should be placed into `signature.p7s`. The file `comodo.pem` should
be replaced with the PEM-file holding your private key for the signature, and the certificate to prove it.
```
openssl cms -sign -in META-INF/asicmanifest.xml -binary -outform der -out META-INF/signature.p7s -signer comodo.pem
```

1. Verify the signature:
```
openssl cms -verify -in META-INF/signature.p7s -inform der -content META-INF/asicmanifest.xml -noverify
```
Note! The `-noverify` option omits verifying the certificate chain of trust and should only be used to verify that the files were created properly

1. Create the ZIP-archive using your favourite tool :-)

**Disclaimer:** The procedure liste above works on a Mac or Linux machine with the various tools pre-installed. If you are running on a windows machine
you need to download and install the *openssl* and *base64* tool and adapt the procedure according to your liking.


## Verifying the contents using *openssl*

Here is how to verify the signature using the *openssl(1)* command line tool:

```
openssl cms -verify -in META-INF/signature.p7s -inform der -content META-INF/asicmanifest.xml -noverify
```

The `-noverify` option will allow self signed certificates, and should normally be omitted :-).

## Release

For maintainers: create and manage releases in GitHub at
https://github.com/felleslosninger/efm-asic/releases

## License

This project is licensed under the BSD 3-Clause License. See the [LICENSE](LICENSE) file for details.
