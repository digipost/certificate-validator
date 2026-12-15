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

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RevocationPolicyTest {

    @Test
    void mostStrictHasTheDocumentedDefaults() {
        RevocationPolicy.Enabled policy = RevocationPolicy.MOST_STRICT;
        assertAll(
                () -> assertEquals(RevocationMethods.OCSP_THEN_CRL, policy.methods),
                () -> assertEquals(RevocationCoverage.ALL_EXCEPT_TRUST_ANCHOR, policy.coverage),
                () -> assertFalse(policy.acceptMissingRevocationInfo),
                () -> assertFalse(policy.acceptUndecided),
                () -> assertEquals(Duration.ZERO, policy.staleResultsWindow),
                () -> assertEquals(Duration.ofHours(8), policy.maxAgeWithoutNextUpdate),
                () -> assertEquals(Duration.ofMinutes(5), policy.allowedClockSkew));
    }

    @Test
    void withMethodsAndAcceptMethodsReturnNewInstancesAndKeepTheOtherSettings() {
        RevocationPolicy.Enabled policy = RevocationPolicy.MOST_STRICT
                .withMethods(RevocationMethods.CRL_ONLY)
                .withCoverage(RevocationCoverage.LEAF_ONLY)
                .acceptMissingRevocationInfo()
                .acceptUndecided()
                .acceptStaleResultsFor(Duration.ofHours(48))
                .withMaxAgeWithoutNextUpdate(Duration.ofHours(1))
                .withAllowedClockSkew(Duration.ofMinutes(1));
        assertAll(
                () -> assertEquals(RevocationMethods.CRL_ONLY, policy.methods),
                () -> assertEquals(RevocationCoverage.LEAF_ONLY, policy.coverage),
                () -> assertTrue(policy.acceptMissingRevocationInfo),
                () -> assertTrue(policy.acceptUndecided),
                () -> assertEquals(Duration.ofHours(48), policy.staleResultsWindow),
                () -> assertEquals(Duration.ofHours(1), policy.maxAgeWithoutNextUpdate),
                () -> assertEquals(Duration.ofMinutes(1), policy.allowedClockSkew),
                () -> assertEquals(RevocationMethods.OCSP_THEN_CRL, RevocationPolicy.MOST_STRICT.methods));
    }

    @Test
    void rejectsNegativeDurations() {
        assertThrows(IllegalArgumentException.class, () -> RevocationPolicy.MOST_STRICT.acceptStaleResultsFor(Duration.ofSeconds(-1)));
    }
}
