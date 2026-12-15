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

import java.time.Duration;
import java.time.Instant;

import static java.util.Objects.requireNonNull;

/**
 * The rules for how the revocation status of a trusted certificate is established:
 * which revocation methods are used, in which order, for which certificates in the
 * chain, and what is accepted when the status cannot be established.
 * <p>
 * Use {@link #MOST_STRICT} as a starting point and loosen it with the
 * {@code accept…} methods, or use {@link #DISABLED} to make no revocation check.
 */
public abstract class RevocationPolicy {

    /**
     * Makes no revocation check. Every certificate with a trusted path is {@link CertStatus#OK OK}.
     */
    public static final RevocationPolicy DISABLED = new Disabled();

    /**
     * The strictest policy, and the starting point for every other policy that checks revocation:
     * <ul>
     *   <li>methods: {@link RevocationMethods#OCSP_THEN_CRL OCSP_THEN_CRL}</li>
     *   <li>coverage: {@link RevocationCoverage#ALL_EXCEPT_TRUST_ANCHOR ALL_EXCEPT_TRUST_ANCHOR}</li>
     *   <li>missing revocation information gives {@link CertStatus#UNDECIDED UNDECIDED}
     *       (see {@link Enabled#acceptMissingRevocationInfo()})</li>
     *   <li>undecided is not accepted (see {@link Enabled#acceptUndecided()})</li>
     *   <li>stale results are not accepted:
     *       {@link Enabled#acceptStaleResultsFor(Duration) acceptStaleResultsFor(Duration.ZERO)}</li>
     *   <li>max age without nextUpdate: 8 hours (see {@link Enabled#withMaxAgeWithoutNextUpdate(Duration)})</li>
     *   <li>allowed clock skew: 5 minutes (see {@link Enabled#withAllowedClockSkew(Duration)})</li>
     * </ul>
     * Certificates whose chain contains a certificate with no revocation information usable
     * by the chosen methods, such as certificates issued under Digipost API Intermediate CA G1,
     * are {@code UNDECIDED} with this policy until {@link Enabled#acceptMissingRevocationInfo()} is used.
     */
    public static final Enabled MOST_STRICT = new Enabled(
            RevocationMethods.OCSP_THEN_CRL, RevocationCoverage.ALL_EXCEPT_TRUST_ANCHOR,
            false, false, Duration.ZERO, Duration.ofHours(8), Duration.ofMinutes(5));

    private RevocationPolicy() {
    }


    private static final class Disabled extends RevocationPolicy {
        @Override
        public String toString() {
            return "RevocationPolicy.DISABLED";
        }
    }


    /**
     * A policy that checks revocation. Every method returns a new instance.
     */
    public static final class Enabled extends RevocationPolicy {

        final RevocationMethods methods;
        final RevocationCoverage coverage;
        final boolean acceptMissingRevocationInfo;
        final boolean acceptUndecided;
        final Duration staleResultsWindow;
        final Duration maxAgeWithoutNextUpdate;
        final Duration allowedClockSkew;

        private Enabled(
                RevocationMethods methods, RevocationCoverage coverage,
                boolean acceptMissingRevocationInfo, boolean acceptUndecided,
                Duration staleResultsWindow, Duration maxAgeWithoutNextUpdate, Duration allowedClockSkew) {
            this.methods = requireNonNull(methods, "methods");
            this.coverage = requireNonNull(coverage, "coverage");
            this.acceptMissingRevocationInfo = acceptMissingRevocationInfo;
            this.acceptUndecided = acceptUndecided;
            this.staleResultsWindow = requireNonNull(staleResultsWindow, "staleResultsWindow");
            this.maxAgeWithoutNextUpdate = requireNonNull(maxAgeWithoutNextUpdate, "maxAgeWithoutNextUpdate");
            this.allowedClockSkew = requireNonNull(allowedClockSkew, "allowedClockSkew");
            if (staleResultsWindow.isNegative() || maxAgeWithoutNextUpdate.isNegative() || allowedClockSkew.isNegative()) {
                throw new IllegalArgumentException("durations in a revocation policy can not be negative");
            }
        }

        /**
         * Which revocation methods to use, and in which order. Default {@code OCSP_THEN_CRL}.
         */
        public Enabled withMethods(RevocationMethods methods) {
            return new Enabled(methods, coverage, acceptMissingRevocationInfo, acceptUndecided, staleResultsWindow, maxAgeWithoutNextUpdate, allowedClockSkew);
        }

        /**
         * Which certificates in the chain to check. Default {@code ALL_EXCEPT_TRUST_ANCHOR}.
         */
        public Enabled withCoverage(RevocationCoverage coverage) {
            return new Enabled(methods, coverage, acceptMissingRevocationInfo, acceptUndecided, staleResultsWindow, maxAgeWithoutNextUpdate, allowedClockSkew);
        }

        /**
         * Treat a certificate with no revocation information usable by the chosen methods
         * as {@code OK} instead of {@code UNDECIDED}.
         */
        public Enabled acceptMissingRevocationInfo() {
            return new Enabled(methods, coverage, true, acceptUndecided, staleResultsWindow, maxAgeWithoutNextUpdate, allowedClockSkew);
        }

        /**
         * Soft-fail: treat {@code UNDECIDED} as {@code OK}, whatever the reason.
         * {@code REVOKED} is never overridden.
         */
        public Enabled acceptUndecided() {
            return new Enabled(methods, coverage, acceptMissingRevocationInfo, true, staleResultsWindow, maxAgeWithoutNextUpdate, allowedClockSkew);
        }

        /**
         * Reuse an earlier {@code OK} result for the same certificate when a new check is
         * {@code UNDECIDED}, for at most the given time after the result was last established
         * from a current response. {@code Duration.ZERO} turns this off. Default {@code ZERO}.
         */
        public Enabled acceptStaleResultsFor(Duration window) {
            return new Enabled(methods, coverage, acceptMissingRevocationInfo, acceptUndecided, window, maxAgeWithoutNextUpdate, allowedClockSkew);
        }

        /**
         * How long an OCSP response or CRL with no nextUpdate counts as current after its
         * thisUpdate. Default 8 hours.
         */
        public Enabled withMaxAgeWithoutNextUpdate(Duration maxAge) {
            return new Enabled(methods, coverage, acceptMissingRevocationInfo, acceptUndecided, staleResultsWindow, maxAge, allowedClockSkew);
        }

        /**
         * Allowed clock skew when checking thisUpdate and nextUpdate. Default 5 minutes.
         */
        public Enabled withAllowedClockSkew(Duration skew) {
            return new Enabled(methods, coverage, acceptMissingRevocationInfo, acceptUndecided, staleResultsWindow, maxAgeWithoutNextUpdate, skew);
        }

        /**
         * Whether an OCSP response or CRL is current: issued no later than now, and not past
         * its nextUpdate (or thisUpdate plus the max age when it has no nextUpdate), both
         * allowing for clock skew.
         */
        boolean isCurrent(Instant thisUpdate, Instant nextUpdate, Instant now) {
            Instant validUntil = nextUpdate != null ? nextUpdate : thisUpdate.plus(maxAgeWithoutNextUpdate);
            return !thisUpdate.isAfter(now.plus(allowedClockSkew)) && now.isBefore(validUntil.plus(allowedClockSkew));
        }

        @Override
        public String toString() {
            return "RevocationPolicy[methods=" + methods + ", coverage=" + coverage +
                    ", acceptMissingRevocationInfo=" + acceptMissingRevocationInfo + ", acceptUndecided=" + acceptUndecided +
                    ", acceptStaleResultsFor=" + staleResultsWindow + ", maxAgeWithoutNextUpdate=" + maxAgeWithoutNextUpdate +
                    ", allowedClockSkew=" + allowedClockSkew + "]";
        }
    }
}
