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

import no.digipost.security.DigipostSecurity;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

import static java.util.Collections.emptyList;
import static java.util.stream.Collectors.toList;
import static no.digipost.security.DigipostSecurity.describe;
import static no.digipost.security.cert.CertStatus.OK;
import static no.digipost.security.cert.CertStatus.REVOKED;
import static no.digipost.security.cert.CertStatus.UNDECIDED;

/**
 * Checks the revocation status of a certificate against a CRL: first the static CRLs
 * supplied by the caller, then the CRLs at the CRL distribution points of the certificate.
 */
final class CrlChecker {

    private static final Logger LOG = LoggerFactory.getLogger(CrlChecker.class);

    private static final String CRL_DISTRIBUTION_POINTS_OID = "2.5.29.31";
    private static final String DELTA_CRL_INDICATOR_OID = "2.5.29.27";
    private static final String ISSUING_DISTRIBUTION_POINT_OID = "2.5.29.28";
    private static final int CRL_SIGN_KEY_USAGE_BIT = 6;

    /**
     * How long a downloaded CRL is reused before it is downloaded again,
     * as long as it is still current.
     */
    private static final Duration DOWNLOADED_CRL_REUSE = Duration.ofHours(1);

    private static final int MAX_CRL_SIZE_BYTES = 32 * 1024 * 1024;

    /**
     * How long to wait before a CRL download which failed is tried again, so threads which wait
     * for a slow or failing CRL server fail at once, instead of each waiting for its own timeout.
     */
    private static final Duration FAILED_DOWNLOAD_RETRY_DELAY = Duration.ofSeconds(30);

    private final Collection<X509CRL> staticCrls;
    private final CloseableHttpClient client;
    private final Clock clock;
    private final Map<URI, DownloadedCrl> downloadedCrls = new ConcurrentHashMap<>();
    private final Map<URI, Lock> downloadLocks = new ConcurrentHashMap<>();
    private final Map<URI, Instant> failedDownloads = new ConcurrentHashMap<>();

    CrlChecker(Collection<X509CRL> staticCrls, CloseableHttpClient client, Clock clock) {
        this.staticCrls = staticCrls;
        this.client = client;
        this.clock = clock;
    }

    /**
     * @return the status of the certificate according to CRL, where {@code UNDECIDED} means
     *         no usable CRL could be found, or {@link Optional#empty()} if neither a static CRL
     *         nor a CRL distribution point exists for the certificate.
     */
    Optional<CertStatus> check(TrustedCertificateAndIssuer certificateAndIssuer, RevocationPolicy.Enabled policy) {
        List<X509CRL> staticCrlsFromIssuer = staticCrls.stream()
                .filter(crl -> crl.getIssuerX500Principal().equals(certificateAndIssuer.issuer.getSubjectX500Principal()))
                .collect(toList());
        List<URI> distributionPoints = findCrlDistributionPoints(certificateAndIssuer.certificate);
        if (staticCrlsFromIssuer.isEmpty() && distributionPoints.isEmpty()) {
            LOG.debug("No static CRL or CRL distribution point for {}", describe(certificateAndIssuer.certificate));
            return Optional.empty();
        }

        for (X509CRL crl : staticCrlsFromIssuer) {
            Optional<CertStatus> status = statusIn(crl, certificateAndIssuer, policy, true);
            if (status.isPresent()) {
                LOG.debug("{} according to static CRL from {} for {}", status.get(), crl.getIssuerX500Principal(), describe(certificateAndIssuer.certificate));
                return status;
            }
        }
        for (URI distributionPoint : distributionPoints) {
            Optional<CertStatus> status = download(distributionPoint, policy).flatMap(crl -> statusIn(crl, certificateAndIssuer, policy, false));
            if (status.isPresent()) {
                LOG.debug("{} according to CRL from {} for {}", status.get(), distributionPoint, describe(certificateAndIssuer.certificate));
                return status;
            }
        }
        LOG.debug("No usable CRL for {}", describe(certificateAndIssuer.certificate));
        return Optional.of(UNDECIDED);
    }

    private Optional<CertStatus> statusIn(X509CRL crl, TrustedCertificateAndIssuer certificateAndIssuer, RevocationPolicy.Enabled policy, boolean isStatic) {
        X509Certificate issuer = certificateAndIssuer.issuer;
        String crlDescription = (isStatic ? "Static CRL" : "CRL") + " from " + crl.getIssuerX500Principal();
        if (!crl.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
            LOG.warn("{} is not issued by {}", crlDescription, describe(issuer));
            return Optional.empty();
        }
        if (crl.getExtensionValue(DELTA_CRL_INDICATOR_OID) != null) {
            LOG.warn("{} is a delta CRL, which is not supported", crlDescription);
            return Optional.empty();
        }
        if (crl.hasUnsupportedCriticalExtension()) {
            LOG.warn("{} has a critical extension which is not supported", crlDescription);
            return Optional.empty();
        }
        if (!covers(crl, certificateAndIssuer.certificate)) {
            LOG.warn("{} does not cover {}", crlDescription, describe(certificateAndIssuer.certificate));
            return Optional.empty();
        }
        // Digipost Root CA lacks cRLSign, so this is tolerated for static CRLs, which the caller has chosen to trust.
        if (!isStatic && !mayIssueCrls(issuer)) {
            LOG.warn("{} is not usable, because the issuer {} does not have the cRLSign key usage", crlDescription, describe(issuer));
            return Optional.empty();
        }
        try {
            crl.verify(issuer.getPublicKey());
        } catch (GeneralSecurityException e) {
            LOG.warn("{} failed signature validation against {}: {} '{}'", crlDescription, describe(issuer), e.getClass().getSimpleName(), e.getMessage());
            return Optional.empty();
        }
        if (crl.isRevoked(certificateAndIssuer.certificate)) {
            LOG.info("{} lists {} as revoked", crlDescription, describe(certificateAndIssuer.certificate));
            return Optional.of(REVOKED);
        }
        if (!isCurrent(crl, policy)) {
            LOG.warn("{} is not current (thisUpdate {}, nextUpdate {})", crlDescription, crl.getThisUpdate(), crl.getNextUpdate());
            return Optional.empty();
        }
        return Optional.of(OK);
    }

    private boolean isCurrent(X509CRL crl, RevocationPolicy.Enabled policy) {
        return policy.isCurrent(
                crl.getThisUpdate().toInstant(),
                crl.getNextUpdate() != null ? crl.getNextUpdate().toInstant() : null,
                clock.instant());
    }

    private static boolean mayIssueCrls(X509Certificate issuer) {
        boolean[] keyUsage = issuer.getKeyUsage();
        return keyUsage == null || (keyUsage.length > CRL_SIGN_KEY_USAGE_BIT && keyUsage[CRL_SIGN_KEY_USAGE_BIT]);
    }

    private Optional<X509CRL> download(URI uri, RevocationPolicy.Enabled policy) {
        Optional<X509CRL> reusable = reusableDownload(uri, policy);
        if (reusable.isPresent()) {
            LOG.debug("Reusing CRL downloaded from {}", uri);
            return reusable;
        }
        // One download at a time for each CDP, so threads which find the CRL outdated together do not all fetch it.
        Lock lock = downloadLocks.computeIfAbsent(uri, u -> new ReentrantLock());
        lock.lock();
        try {
            reusable = reusableDownload(uri, policy);
            if (reusable.isPresent()) {
                return reusable;
            }
            Instant failed = failedDownloads.get(uri);
            if (failed != null && clock.instant().isBefore(failed.plus(FAILED_DOWNLOAD_RETRY_DELAY))) {
                LOG.debug("Not downloading CRL from {} again yet, the last attempt did not give a current CRL", uri);
                // an outdated CRL can still tell that a certificate is revoked
                return Optional.ofNullable(downloadedCrls.get(uri)).map(previous -> previous.crl);
            }
            return downloadAndStore(uri, policy);
        } finally {
            lock.unlock();
        }
    }

    private Optional<X509CRL> reusableDownload(URI uri, RevocationPolicy.Enabled policy) {
        DownloadedCrl previous = downloadedCrls.get(uri);
        if (previous != null && clock.instant().isBefore(previous.downloaded.plus(DOWNLOADED_CRL_REUSE)) && isCurrent(previous.crl, policy)) {
            return Optional.of(previous.crl);
        }
        return Optional.empty();
    }

    private Optional<X509CRL> downloadAndStore(URI uri, RevocationPolicy.Enabled policy) {
        try {
            byte[] crlBytes = client.execute(ClassicRequestBuilder.get(uri).build(), response -> {
                if (response.getCode() != 200) {
                    throw new IOException("Unexpected HTTP status " + response.getCode());
                }
                return EntityUtils.toByteArray(response.getEntity(), MAX_CRL_SIZE_BYTES);
            });
            X509CRL crl = DigipostSecurity.readCrl(crlBytes);
            LOG.debug("Downloaded CRL from {}, {} bytes", uri, crlBytes.length);
            downloadedCrls.put(uri, new DownloadedCrl(crl, clock.instant()));
            if (isCurrent(crl, policy)) {
                failedDownloads.remove(uri);
            } else {
                LOG.warn("CRL downloaded from {} is not current (thisUpdate {}, nextUpdate {})", uri, crl.getThisUpdate(), crl.getNextUpdate());
                failedDownloads.put(uri, clock.instant());
            }
            return Optional.of(crl);
        } catch (IOException | RuntimeException e) {
            LOG.warn("Failed downloading CRL from {}: {} '{}'", uri, e.getClass().getSimpleName(), e.getMessage());
            failedDownloads.put(uri, clock.instant());
            return Optional.empty();
        }
    }

    /**
     * Whether the CRL is complete for the certificate. A CRL with an issuing distribution point
     * extension may cover only some certificates, and a certificate missing from it is then not known to be good.
     */
    private static boolean covers(X509CRL crl, X509Certificate certificate) {
        byte[] extensionValue = crl.getExtensionValue(ISSUING_DISTRIBUTION_POINT_OID);
        if (extensionValue == null) {
            return true;
        }
        try {
            IssuingDistributionPoint idp = IssuingDistributionPoint.getInstance(JcaX509ExtensionUtils.parseExtensionValue(extensionValue));
            boolean isCa = certificate.getBasicConstraints() >= 0;
            if (idp.isIndirectCRL() || idp.onlyContainsAttributeCerts() || idp.getOnlySomeReasons() != null) {
                return false;
            }
            if ((idp.onlyContainsUserCerts() && isCa) || (idp.onlyContainsCACerts() && !isCa)) {
                return false;
            }
            DistributionPointName name = idp.getDistributionPoint();
            if (name != null) {
                List<URI> certificateDistributionPoints = findCrlDistributionPoints(certificate);
                return name.getType() == DistributionPointName.FULL_NAME
                        && httpUris(GeneralNames.getInstance(name.getName())).stream().anyMatch(certificateDistributionPoints::contains);
            }
            return true;
        } catch (IOException | RuntimeException e) {
            LOG.warn("Error reading issuing distribution point of CRL from {}: {} '{}'", crl.getIssuerX500Principal(), e.getClass().getSimpleName(), e.getMessage());
            return false;
        }
    }

    static List<URI> findCrlDistributionPoints(X509Certificate certificate) {
        byte[] extensionValue = certificate.getExtensionValue(CRL_DISTRIBUTION_POINTS_OID);
        if (extensionValue == null) {
            return emptyList();
        }
        List<URI> uris = new ArrayList<>();
        try {
            CRLDistPoint distributionPoints = CRLDistPoint.getInstance(JcaX509ExtensionUtils.parseExtensionValue(extensionValue));
            for (DistributionPoint distributionPoint : distributionPoints.getDistributionPoints()) {
                DistributionPointName name = distributionPoint.getDistributionPoint();
                if (name != null && name.getType() == DistributionPointName.FULL_NAME) {
                    uris.addAll(httpUris(GeneralNames.getInstance(name.getName())));
                }
            }
        } catch (IOException | RuntimeException e) {
            LOG.warn("Error reading CRL distribution points of {}: {} '{}'", describe(certificate), e.getClass().getSimpleName(), e.getMessage());
        }
        return uris;
    }

    private static List<URI> httpUris(GeneralNames names) {
        List<URI> uris = new ArrayList<>();
        for (GeneralName generalName : names.getNames()) {
            if (generalName.getTagNo() == GeneralName.uniformResourceIdentifier) {
                URI uri = URI.create(((ASN1String) generalName.getName()).getString());
                if ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme())) {
                    uris.add(uri);
                }
            }
        }
        return uris;
    }

    private static final class DownloadedCrl {
        final X509CRL crl;
        final Instant downloaded;

        DownloadedCrl(X509CRL crl, Instant downloaded) {
            this.crl = crl;
            this.downloaded = downloaded;
        }
    }
}
