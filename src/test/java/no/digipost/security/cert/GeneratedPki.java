/*
 * Copyright (C) Posten Norge AS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package no.digipost.security.cert;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.security.auth.x500.X500Principal;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;

/**
 * Generates certificates and CRLs for tests, so the tests do not depend on
 * real certificates and revocation lists which expire.
 */
public final class GeneratedPki {

    public static final class Ca {
        public final KeyPair keyPair;
        public final X509Certificate certificate;

        private Ca(KeyPair keyPair, X509Certificate certificate) {
            this.keyPair = keyPair;
            this.certificate = certificate;
        }

        /**
         * A CRL signed by this CA.
         *
         * @param nextUpdate may be {@code null}, as the field is optional in a CRL
         */
        public X509CRL crl(Instant thisUpdate, Instant nextUpdate, BigInteger... revokedSerialNumbers) {
            return crlWithCriticalExtension(thisUpdate, nextUpdate, null, null, revokedSerialNumbers);
        }

        /**
         * A CRL with a critical extension, e.g. issuing distribution point.
         */
        public X509CRL crlWithCriticalExtension(Instant thisUpdate, Instant nextUpdate, ASN1ObjectIdentifier extensionId, ASN1Encodable extensionValue, BigInteger... revokedSerialNumbers) {
            try {
                JcaX509v2CRLBuilder builder = new JcaX509v2CRLBuilder(certificate.getSubjectX500Principal(), Date.from(thisUpdate));
                if (nextUpdate != null) {
                    builder.setNextUpdate(Date.from(nextUpdate));
                }
                if (extensionId != null) {
                    builder.addExtension(extensionId, true, extensionValue);
                }
                for (BigInteger serialNumber : revokedSerialNumbers) {
                    builder.addCRLEntry(serialNumber, Date.from(thisUpdate), 0);
                }
                return new JcaX509CRLConverter().getCRL(builder.build(signer(keyPair)));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    public static Ca selfSignedCa(String commonName, Instant notBefore, Instant notAfter) {
        KeyPair keyPair = newKeyPair();
        return new Ca(keyPair, issue(commonName, keyPair, commonName, keyPair, notBefore, notAfter, BigInteger.ONE, true, true, null, null, false));
    }

    /**
     * A CA which does not have {@code cRLSign} in its key usage, like Digipost Root CA.
     */
    public static Ca selfSignedCaWithoutCrlSign(String commonName, Instant notBefore, Instant notAfter) {
        KeyPair keyPair = newKeyPair();
        return new Ca(keyPair, issue(commonName, keyPair, commonName, keyPair, notBefore, notAfter, BigInteger.ONE, true, false, null, null, false));
    }

    public static X509Certificate issueCertificate(Ca issuer, String commonName, Instant notBefore, Instant notAfter, long serialNumber) {
        return issueCertificate(issuer, commonName, notBefore, notAfter, serialNumber, null);
    }

    /**
     * @param crlUrl the CRL distribution point of the certificate, or {@code null} for none
     */
    public static X509Certificate issueCertificate(Ca issuer, String commonName, Instant notBefore, Instant notAfter, long serialNumber, String crlUrl) {
        return issueCertificate(issuer, commonName, notBefore, notAfter, serialNumber, crlUrl, null);
    }

    /**
     * @param ocspUrl the OCSP responder of the certificate, or {@code null} for none
     */
    public static X509Certificate issueCertificate(Ca issuer, String commonName, Instant notBefore, Instant notAfter, long serialNumber, String crlUrl, String ocspUrl) {
        return issue(commonName, newKeyPair(), issuer.certificate.getSubjectX500Principal().getName(), issuer.keyPair, notBefore, notAfter, BigInteger.valueOf(serialNumber), false, true, crlUrl, ocspUrl, false);
    }

    public static Ca issueIntermediateCa(Ca issuer, String commonName, Instant notBefore, Instant notAfter, long serialNumber) {
        return issueIntermediateCa(issuer, commonName, notBefore, notAfter, serialNumber, null);
    }

    /**
     * @param crlUrl the CRL distribution point of the CA certificate, or {@code null} for none
     */
    public static Ca issueIntermediateCa(Ca issuer, String commonName, Instant notBefore, Instant notAfter, long serialNumber, String crlUrl) {
        KeyPair keyPair = newKeyPair();
        return new Ca(keyPair, issue(commonName, keyPair, issuer.certificate.getSubjectX500Principal().getName(), issuer.keyPair, notBefore, notAfter, BigInteger.valueOf(serialNumber), true, true, crlUrl, null, false));
    }

    /**
     * A delegated OCSP responder: a certificate with the OCSP signing extended key usage.
     */
    public static Ca issueOcspResponder(Ca issuer, String commonName, Instant notBefore, Instant notAfter, long serialNumber) {
        KeyPair keyPair = newKeyPair();
        return new Ca(keyPair, issue(commonName, keyPair, issuer.certificate.getSubjectX500Principal().getName(), issuer.keyPair, notBefore, notAfter, BigInteger.valueOf(serialNumber), false, true, null, null, true));
    }

    private static X509Certificate issue(
            String subjectCn, KeyPair subjectKeys, String issuerDn, KeyPair issuerKeys,
            Instant notBefore, Instant notAfter, BigInteger serialNumber, boolean ca, boolean crlSign, String crlUrl, String ocspUrl, boolean ocspSigning) {
        try {
            X500Principal subject = new X500Principal(subjectCn.contains("=") ? subjectCn : "CN=" + subjectCn);
            X500Principal issuer = new X500Principal(issuerDn.contains("=") ? issuerDn : "CN=" + issuerDn);
            JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    issuer, serialNumber, Date.from(notBefore), Date.from(notAfter), subject, subjectKeys.getPublic());
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? (KeyUsage.keyCertSign | (crlSign ? KeyUsage.cRLSign : 0)) : KeyUsage.digitalSignature));
            if (crlUrl != null) {
                GeneralNames names = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlUrl));
                builder.addExtension(Extension.cRLDistributionPoints, false,
                        new CRLDistPoint(new DistributionPoint[] {new DistributionPoint(new DistributionPointName(names), null, null)}));
            }
            if (ocspSigning) {
                builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning));
            }
            if (ocspUrl != null) {
                builder.addExtension(Extension.authorityInfoAccess, false,
                        new AuthorityInformationAccess(AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl)));
            }
            return new JcaX509CertificateConverter().getCertificate(builder.build(signer(issuerKeys)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static ContentSigner signer(KeyPair keyPair) throws Exception {
        return new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
    }

    private static KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private GeneratedPki() {
    }
}
