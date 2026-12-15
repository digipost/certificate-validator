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
import no.digipost.security.DigipostSecurityException;
import no.digipost.security.ocsp.OcspLookup;
import no.digipost.security.ocsp.OcspUtils;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.ssl.TrustStrategy;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.GeneralSecurityException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;
import static java.util.Collections.singletonList;
import static java.util.Objects.requireNonNull;
import static java.time.temporal.ChronoUnit.HOURS;
import static java.time.temporal.ChronoUnit.MINUTES;
import static no.digipost.security.DigipostSecurity.describe;
import static no.digipost.security.cert.CertStatus.OK;
import static no.digipost.security.cert.CertStatus.REVOKED;
import static no.digipost.security.cert.CertStatus.UNDECIDED;
import static no.digipost.security.cert.RevocationReason.resolve;
import static no.digipost.security.cert.RevocationReason.unspecified;
import static org.bouncycastle.cert.ocsp.CertificateStatus.GOOD;


public class CertificateValidator {

    private static final Logger LOG = LoggerFactory.getLogger(CertificateValidator.class);


    private final CertificateValidatorConfig config;
    private final CloseableHttpClient client;
    private final Map<CacheKey, ResultWithTime> cache = new ConcurrentHashMap<>();
    private final Trust trust;
    private final Clock clock;
    private final CrlChecker crlChecker;




    /**
     * Creates a validator using the {@link CertificateValidatorConfig#MOST_STRICT most strict}
     * settings.
     */
    public CertificateValidator(Trust trust, CloseableHttpClient httpClient) {
        this(CertificateValidatorConfig.MOST_STRICT, trust, httpClient);
    }

    public CertificateValidator(CertificateValidatorConfig config, Trust trust, CloseableHttpClient httpClient) {
        this.config = config;
        this.trust = trust;
        this.client = httpClient;
        this.clock = trust.clock;
        this.crlChecker = new CrlChecker(config.staticCrls, httpClient, clock);
    }


    public CertStatus validateCert(Certificate certificate) {
        return validateCert(certificate, emptyList());
    }

    /**
     * Validate a leaf certificate, using the given intermediates as candidates when building
     * the path. The path must still end in a trust anchor in the {@link Trust}. Useful for TLS
     * handshakes and signatures with an embedded chain (ASiC-E).
     *
     * @param certificate the leaf certificate to validate
     * @param intermediates candidates for the intermediate certificates between the leaf and a trust anchor
     */
    public CertStatus validateCert(Certificate certificate, Collection<X509Certificate> intermediates) {
        requireNonNull(intermediates, "intermediates");

        if (!(certificate instanceof X509Certificate)) {
            LOG.warn("Tried to validate a non-" + X509Certificate.class.getSimpleName() + ": " + certificate.getType() + "(" + certificate.getClass().getName() + ")");
            return CertStatus.UNTRUSTED;
        }

        X509Certificate x509Certificate = DigipostSecurity.requireX509(certificate);
        // The result depends on the path, which depends on the intermediates given, so they are part of the key.
        CacheKey cacheKey = new CacheKey(x509Certificate, intermediates);
        final ResultWithTime cachedResult;
        if (cache.containsKey(cacheKey)) {
            cachedResult = cache.get(cacheKey);
            if (!cachedResult.isExpiredAt(clock.instant()) || cachedResult.status == REVOKED) {
                LOG.debug("Cached status {} for {}", cachedResult.status, describe(x509Certificate));
                return cachedResult.status;
            }
        } else {
            cachedResult = null;
        }

        ReviewedCertPath certPath = trust.resolveCertPath(x509Certificate, intermediates);
        if (!certPath.isTrusted()) {
            LOG.debug("No trusted certificate path for {}, with {} candidate intermediates", describe(x509Certificate), intermediates.size());
            return CertStatus.UNTRUSTED;
        }

        if (!(config.revocationPolicy instanceof RevocationPolicy.Enabled)) {
            LOG.debug("Revocation checking is disabled, {} has a trusted certificate path", describe(x509Certificate));
            cache.put(cacheKey, new ResultWithTime(clock.instant(), OK, Duration.ZERO));
            return OK;
        }

        RevocationPolicy.Enabled policy = (RevocationPolicy.Enabled) config.revocationPolicy;
        CertStatus status = checkRevocation(certPath, policy);
        if (status == UNDECIDED && policy.acceptUndecided) {
            LOG.info("Status {} for certificate {} is configured as {}", status, describe(certificate), OK);
            status = OK;
        }
        if (status == UNDECIDED && cachedResult != null && cachedResult.isValidAsStaleValueForFailedResolvingOfNewValue(clock.instant())) {
            if (cachedResult.shouldLogIfUsedAsStaleValue(clock.instant())) {
                LOG.error("Revocation status older than 2 hours: {}", describe(x509Certificate));
            }
            cachedResult.setUnexpiredFrom(clock.instant());
            return cachedResult.status;
        }
        LOG.debug("Status {} for {} using {} on {}", status, describe(x509Certificate), policy.methods, policy.coverage);
        cache.put(cacheKey, new ResultWithTime(clock.instant(), status, policy.staleResultsWindow));
        return status;
    }

    /**
     * An Apache HttpClient {@link TrustStrategy} for TLS. It validates {@code chain[0]} against
     * the {@link Trust}, with the other certificates in the chain as candidate intermediates,
     * before any revocation lookup. It returns {@code false} when the status is {@code OK}, so
     * the trust store validates the chain as well, and throws {@link CertificateException} for
     * {@code REVOKED}, {@code UNDECIDED} and {@code UNTRUSTED}. It shares the cache and the
     * configuration of this validator.
     * <p>
     * The {@code HttpClient} given to this validator is used for OCSP and CRL lookups, and can
     * not be the client which this strategy is configured for.
     * <p>
     * The {@code Trust} and the trust store of the TLS client should be built from the same
     * {@link java.security.KeyStore}, see {@link Trust#anchoredIn(Clock, java.security.KeyStore)}.
     * This is not checked.
     */
    public TrustStrategy asTrustStrategy() {
        return (chain, authType) -> {
            if (chain == null || chain.length == 0) {
                throw new CertificateException("Empty certificate chain");
            }
            CertStatus status;
            try {
                status = validateCert(chain[0], asList(chain).subList(1, chain.length));
            } catch (RuntimeException e) {
                // the TLS stack expects CertificateException for a certificate which can not be validated
                throw new CertificateException("Unable to validate certificate: " + describe(chain[0]), e);
            }
            if (status != OK) {
                throw new CertificateException("Certificate is " + status + ": " + describe(chain[0]));
            }
            return false;
        };
    }

    /**
     * The worst status of the certificates covered by the policy wins: any {@code REVOKED}
     * gives {@code REVOKED}, otherwise any {@code UNDECIDED} gives {@code UNDECIDED}.
     */
    private CertStatus checkRevocation(ReviewedCertPath certPath, RevocationPolicy.Enabled policy) {
        List<TrustedCertificateAndIssuer> certificatesAndIssuers = certPath.getTrustedCertificatesAndIssuers();
        if (policy.coverage == RevocationCoverage.LEAF_ONLY) {
            certificatesAndIssuers = certificatesAndIssuers.subList(0, 1);
        }
        CertStatus result = OK;
        for (TrustedCertificateAndIssuer certificateAndIssuer : certificatesAndIssuers) {
            CertStatus status = checkRevocation(certificateAndIssuer, policy);
            if (status == REVOKED) {
                return REVOKED;
            } else if (status == UNDECIDED) {
                result = UNDECIDED;
            }
        }
        return result;
    }

    /**
     * Uses the revocation methods in order, until one of them gives {@code OK} or {@code REVOKED}.
     */
    private CertStatus checkRevocation(TrustedCertificateAndIssuer certificateAndIssuer, RevocationPolicy.Enabled policy) {
        Supplier<Optional<CertStatus>> ocsp = () -> ocspLookup(certificateAndIssuer, policy);
        Supplier<Optional<CertStatus>> crl = () -> crlChecker.check(certificateAndIssuer, policy);
        List<Supplier<Optional<CertStatus>>> methods;
        switch (policy.methods) {
            case OCSP_THEN_CRL: methods = asList(ocsp, crl); break;
            case CRL_THEN_OCSP: methods = asList(crl, ocsp); break;
            case OCSP_ONLY: methods = singletonList(ocsp); break;
            default: methods = singletonList(crl);
        }
        boolean hasRevocationInfo = false;
        for (Supplier<Optional<CertStatus>> method : methods) {
            Optional<CertStatus> status = method.get();
            LOG.debug("Revocation lookup for {}: {}", certificateAndIssuer, status.map(Object::toString).orElse("no information"));
            if (status.isPresent()) {
                hasRevocationInfo = true;
                if (status.get() != UNDECIDED) {
                    return status.get();
                }
            }
        }
        if (!hasRevocationInfo && policy.acceptMissingRevocationInfo) {
            LOG.info("No revocation information usable by {} for {}, which is configured as {}", policy.methods, certificateAndIssuer, OK);
            return OK;
        }
        return UNDECIDED;
    }

    /**
     * @return the status according to OCSP, or {@link Optional#empty()} if OCSP can not be used for the certificate.
     */
    private Optional<CertStatus> ocspLookup(TrustedCertificateAndIssuer certificateAndIssuer, RevocationPolicy.Enabled policy) {
        Optional<OcspLookup> ocspLookup = certificateAndIssuer.ocspLookupRequest.map(OcspLookup::new);
        if (!ocspLookup.isPresent()) {
            return Optional.empty();
        }
        return Optional.of(ocspLookup
                .flatMap(lookup -> {
                    try {
                        return Optional.of(lookup.executeUsing(client));
                    } catch (RuntimeException e) {
                        LOG.warn("Failed {} for {}: {} '{}'", lookup, certificateAndIssuer, e.getClass().getSimpleName(), e.getMessage());
                        if (LOG.isDebugEnabled()) {
                            LOG.debug(e.getClass().getSimpleName() + ": '" + e.getMessage() + "'", e);
                        }
                        return Optional.empty();
                    }
                })
                .map(ocspResult -> {
                    try {
                        if (!ocspResult.isOkResponse()) {
                            LOG.warn("Unexpected {} for {}.", ocspResult, certificateAndIssuer);
                            return UNDECIDED;
                        }
                        BasicOCSPResp basix;
                        try {
                            basix = ocspResult.getResponseObject();
                        } catch (DigipostSecurityException e) {
                            LOG.warn("OCSP response for {}, error reading the response because {} '{}'", certificateAndIssuer, e.getClass().getSimpleName(), e.getMessage());
                            return UNDECIDED;
                        }

                        X509Certificate ocspSignatureValidationCertificate;
                        Optional<X509Certificate> ocspSigningCertificate = findOcspSigningCertificate(basix, config);
                        if (ocspSigningCertificate.isPresent()) {
                            ocspSignatureValidationCertificate = ocspSigningCertificate.get();
                            // the issuer may be an intermediate which only the caller supplied, so offer it as a candidate
                            if (!trust.resolveCertPath(ocspSignatureValidationCertificate, singletonList(certificateAndIssuer.issuer)).isTrusted()) {
                                LOG.warn("OCSP signing certificate is not trusted: {}", describe(ocspSignatureValidationCertificate));
                                return UNDECIDED;
                            }
                            if (!isIssuedBy(ocspSignatureValidationCertificate, certificateAndIssuer.issuer)) {
                                return UNDECIDED;
                            }
                        } else {
                            ocspSignatureValidationCertificate = certificateAndIssuer.issuer;
                        }

                        if (!config.ocspSignatureValidator.isValidSignature(basix, ocspSignatureValidationCertificate)) {
                            LOG.warn("OCSP response for {} failed signature validation", certificateAndIssuer);
                            return UNDECIDED;
                        }

                        CertificateID requestedCertificateId = ocspLookup.get().certificateId;
                        Instant now = clock.instant();
                        boolean foundRequestedCertificate = false;
                        for (SingleResp cresp : basix.getResponses()) {
                            if (!isSameCertificate(requestedCertificateId, cresp.getCertID())) {
                                continue;
                            }
                            foundRequestedCertificate = true;
                            if (!(cresp.getCertStatus() instanceof RevokedStatus) && !isCurrent(cresp, now, policy)) {
                                return UNDECIDED;
                            }
                            if (cresp.getCertStatus() != GOOD) {
                                if (cresp.getCertStatus() instanceof RevokedStatus) {
                                    RevokedStatus s = (RevokedStatus) cresp.getCertStatus();
                                    RevocationReason reason = Optional.of(s).filter(RevokedStatus::hasRevocationReason).map(r -> resolve(r.getRevocationReason())).orElse(unspecified);
                                    LOG.info("OCSP response for {} returned status revoked: {}, reason: '{}'", certificateAndIssuer, s.getRevocationTime(), reason);
                                    return REVOKED;
                                } else {
                                    LOG.info("OCSP response for {} returned status {}", certificateAndIssuer, cresp.getCertStatus().getClass().getSimpleName());
                                    return UNDECIDED;
                                }
                            }
                        }
                        if (!foundRequestedCertificate) {
                            return UNDECIDED;
                        }
                        LOG.debug("OCSP response for {} returned status GOOD", certificateAndIssuer);
                        return OK;
                    } catch (OCSPException e) {
                        throw new DigipostSecurityException(e);
                    }
                })
                .orElse(UNDECIDED));
    }

    private static Optional<X509Certificate> findOcspSigningCertificate(BasicOCSPResp basix, CertificateValidatorConfig config) {
        if (config.ignoreCustomSigningCertificatesInOcspResponses) {
            return Optional.empty();
        }
        Optional<X509Certificate> ocspSigningCertificate;
        try {
            ocspSigningCertificate = OcspUtils.findOscpSigningCertificate(basix);
        } catch (Exception e) {
            LOG.warn("Unexpected error while loooking for OCSP signing certificate in OCSP-response. {}: '{}'", e.getClass().getSimpleName(), e.getMessage(), e);
            ocspSigningCertificate = Optional.empty();
        }
        return ocspSigningCertificate;
    }

    private static boolean isSameCertificate(CertificateID requested, CertificateID responded) {
        return requested.getHashAlgOID().equals(responded.getHashAlgOID())
                && requested.getSerialNumber().equals(responded.getSerialNumber())
                && Arrays.equals(requested.getIssuerNameHash(), responded.getIssuerNameHash())
                && Arrays.equals(requested.getIssuerKeyHash(), responded.getIssuerKeyHash());
    }

    private static boolean isCurrent(SingleResp response, Instant now, RevocationPolicy.Enabled policy) {
        return policy.isCurrent(response.getThisUpdate().toInstant(), Optional.ofNullable(response.getNextUpdate()).map(Date::toInstant).orElse(null), now);
    }

    private static boolean isIssuedBy(X509Certificate certificate, X509Certificate issuer) {
        if (!certificate.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
            return false;
        }
        try {
            certificate.verify(issuer.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }



    private static final class CacheKey {
        private final X509Certificate certificate;
        private final Set<X509Certificate> intermediates;

        CacheKey(X509Certificate certificate, Collection<X509Certificate> intermediates) {
            this.certificate = certificate;
            this.intermediates = new HashSet<>(intermediates);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof CacheKey
                    && certificate.equals(((CacheKey) other).certificate)
                    && intermediates.equals(((CacheKey) other).intermediates);
        }

        @Override
        public int hashCode() {
            return Objects.hash(certificate, intermediates);
        }
    }

    private static class ResultWithTime {
        public final CertStatus status;

        private final Instant reallyExpires;
        private final Instant warnAfter;
        private volatile Instant expires;

        public ResultWithTime(final Instant validated, final CertStatus status, final Duration staleResultsWindow) {
            this.status = status;
            if (status == UNDECIDED) {
                expires = validated.plus(1, MINUTES);
                reallyExpires = expires;
                warnAfter = expires;
            } else {
                expires = validated.plus(5, MINUTES);
                reallyExpires = validated.plus(staleResultsWindow);
                warnAfter = validated.plus(2, HOURS);
            }
        }

        void setUnexpiredFrom(Instant instant) {
            expires = instant.plus(1, MINUTES);
        }

        boolean isExpiredAt(Instant instant) {
            return !instant.isBefore(expires);
        }

        boolean isValidAsStaleValueForFailedResolvingOfNewValue(Instant instant) {
            return instant.isBefore(reallyExpires);
        }

        boolean shouldLogIfUsedAsStaleValue(Instant instant) {
            return instant.isAfter(warnAfter);
        }
    }
}
