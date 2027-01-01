/*
 * Copyright 2026 SilicaProxy Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.silicaproxy.console;

import com.github.tomakehurst.wiremock.WireMockServer;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;

/**
 * Canned answers of the SilicaProxy API, shaped like the real responses.
 */
public final class ProxyStubs {

    public static final String NOW = Instant.now().truncatedTo(ChronoUnit.MICROS).toString();
    public static final String HOUR_AGO = Instant.now().minus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.HOURS).toString();

    private ProxyStubs() {
    }

    public static void install(WireMockServer w) {
        w.resetAll();
        w.stubFor(get("/api/monitoring/health").willReturn(okJson("""
                {"status":"DEGRADED","components":{
                  "database":{"status":"UP","details":{"activeConnections":3}},
                  "caCertificate":{"status":"UP","details":{"daysRemaining":287}},
                  "osvIncrementalSync":{"status":"DEGRADED","details":{"message":"stale"}}}}""")));
        w.stubFor(get("/api/vulnerabilities/sync/status").willReturn(okJson("""
                {"overallStatus":"SUCCESS","nextSyncTime":"2026-12-01T02:00:00+01:00","jobs":{
                  "osv-npm":{"status":"SUCCESS","lastStartTime":"%s","lastEndTime":"%s","durationMs":1200,"errorMessage":null,
                             "itemsProcessed":10,"nextRunTime":null,"itemsTotal":10,"progressPercent":100.0}},
                 "dataInventory":{"totalVulnerabilities":3,"vulnerabilitiesByEcosystem":{"npm":3},"totalPolicies":1,"policiesByEcosystem":{"npm":1}}}
                """.formatted(NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/actuator/prometheus")).willReturn(aResponse().withStatus(200).withBody("""
                # HELP silicaproxy_upstream_suspended_hosts x
                silicaproxy_upstream_suspended_hosts 1.0
                silicaproxy_external_validation_await_in_progress 2.0
                silicaproxy_controller_security_overhead_seconds{decision="allow",quantile="0.95"} 0.018
                silicaproxy_upstream_throttled_total{host="registry.npmjs.org",origin="RELAY",outcome="RESPONSE"} 4.0
                """)));

        String row = """
                {"id":%d,"timestamp":"%s","packageName":"%s","packageVersion":"%s","ecosystem":"npm","decisionSource":"%s",
                 "verdict":"%s","reason":"because","executionTimeMs":4,"fullUrl":"https://registry.npmjs.org/x","clientIp":"10.0.0.1",
                 "userAgent":"npm/10","clientId":"ci-runner",
                 "validationEvent":%s,"validationVerdict":%s,"validationService":%s,"validationAt":%s}""";
        String rows = "[" + row.formatted(3, NOW, "left-pad", "1.3.0", "REGISTRY_QUARANTINE", "BLOCK", "null", "null", "null", "null") + ","
                + row.formatted(2, NOW, "lodash", "4.17.21", "API_CACHE", "ALLOW", "null", "null", "null", "null") + ","
                + row.formatted(1, NOW, "pending-pkg", "1.0.0", "EXTERNAL_VALIDATION_PENDING", "BLOCK",
                        "\"CALLBACK\"", "\"ALLOWED\"", "\"packagebehaviorguardian\"", "\"" + NOW + "\"") + "]";
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions"))
                .willReturn(okJson("{\"rows\":" + rows + ",\"nextCursor\":\"1700000000000000_1\"}")));
        w.stubFor(get(urlPathMatching("/api/admin/audit/decisions/\\d+"))
                .willReturn(okJson(row.formatted(3, NOW, "left-pad", "1.3.0", "REGISTRY_QUARANTINE", "BLOCK", "null", "null", "null", "null"))));
        w.stubFor(get(urlPathMatching("/api/admin/audit/decisions/1"))
                .willReturn(okJson(row.formatted(1, NOW, "pending-pkg", "1.0.0", "EXTERNAL_VALIDATION_PENDING", "BLOCK",
                        "\"CALLBACK\"", "\"ALLOWED\"", "\"packagebehaviorguardian\"", "\"" + NOW + "\""))));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/events")).willReturn(okJson("""
                [{"occurredAt":"%s","service":"packagebehaviorguardian","mode":"ASYNC","event":"TRIGGER_ERROR","verdict":null,
                  "reason":"HTTP 400 from the service","requestUrl":"https://plugins.gradle.org/m2/x.pom","httpStatus":400,
                  "durationMs":22,"responseExcerpt":"{\\"error\\":\\"artifact host not allowed\\"}","callerIp":null},
                 {"occurredAt":"%s","service":"packagebehaviorguardian","mode":"ASYNC","event":"CALLBACK","verdict":"ALLOWED","reason":null}]
                """.formatted(NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/summary")).willReturn(okJson("""
                {"from":"%s","to":"%s","totals":{"total":3,"allowed":1,"blocked":1,"retryLater":1,"avgMs":4.0,"p95Ms":5.0},
                 "series":[{"start":"%s","allowed":1,"blocked":1,"retryLater":1}],
                 "blocksBySource":[{"key":"REGISTRY_QUARANTINE","detail":"","count":1},{"key":"EXTERNAL_VALIDATION_PENDING","detail":"","count":1}],
                 "topPackages":[{"key":"left-pad","detail":"npm","count":1}],
                 "topClients":[{"key":"ci-runner","detail":"10.0.0.1","count":1}]}
                """.formatted(HOUR_AGO, NOW, HOUR_AGO))));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/versions")).willReturn(okJson("""
                [{"version":"1.3.0","hits":2,"lastSeen":"%s","lastVerdict":"BLOCK","lastSource":"REGISTRY_QUARANTINE","lastReason":"too young"}]
                """.formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/distinct")).willReturn(okJson("""
                [{"packageName":"left-pad","version":"1.3.0","lastVerdict":"ALLOW","lastSource":"API_CACHE","hits":7,"clients":["ci-runner"]}]
                """)));
        w.stubFor(get(urlPathEqualTo("/api/admin/policies")).willReturn(okJson("""
                [{"packageName":"@acme/*","ecosystem":"npm","versionPattern":"*","action":"BLOCK","reason":"Dependency confusion",
                  "updatedBy":"gitops_sync","updatedAt":"%s","expiresAt":null}]""".formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/sync/jobs")).willReturn(okJson("""
                [{"jobId":"gitops-sync","status":"SUCCESS","lastStartTime":"%s","lastEndTime":"%s","durationMs":800,"errorMessage":null,
                  "itemsProcessed":1,"itemsTotal":null,"nextRunTime":null,"lockName":"gitops_sync_lock","lockHeld":false},
                 {"jobId":"osv-npm","status":"FAILED","lastStartTime":"%s","lastEndTime":"%s","durationMs":100,"errorMessage":"boom",
                  "itemsProcessed":0,"itemsTotal":null,"nextRunTime":null,"lockName":"VulnerabilitySyncScheduler_sync","lockHeld":false}]
                """.formatted(NOW, NOW, NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/sync/runs")).willReturn(okJson("""
                [{"id":1,"jobId":"osv-npm","syncType":"OSV_ZIP","ecosystem":"npm","sourceUrl":"https://osv","startedAt":"%s","endedAt":"%s",
                  "durationMs":100,"status":"FAILED","discovered":10,"created":2,"updated":1,"skipped":0,"failed":1,
                  "watermarkFrom":null,"watermarkTo":null,"errorMessage":"boom"}]""".formatted(NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/sync/locks")).willReturn(okJson("""
                [{"name":"gitops_sync_lock","lockUntil":"%s","lockedAt":"%s","lockedBy":"host-1","held":false}]""".formatted(NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/caches")).willReturn(okJson("""
                [{"table":"api_cache","label":"Cache des verdicts API","description":"d","total":10,"expired":2},
                 {"table":"file_digest_index","label":"Index des empreintes","description":"d","total":5,"expired":null}]""")));
        w.stubFor(get(urlPathEqualTo("/api/admin/caches/api-cache/breakdown")).willReturn(okJson("""
                [{"source":"OSV_LIVE","secure":8,"insecure":2,"expired":2}]""")));
        w.stubFor(get(urlPathEqualTo("/api/admin/caches/api-cache/entries")).willReturn(okJson("""
                [{"ecosystem":"npm","packageName":"lodash","version":"4.17.21","secure":true,"source":"OSV_LIVE","expiresAt":"%s"}]
                """.formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/packages/metadata")).willReturn(okJson("""
                {"published":[{"version":"1.3.0","publishedAt":"%s"}],"deprecations":[]}""".formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/vulnerabilities/inventory")).willReturn(okJson("""
                [{"source":"OSV","ecosystem":"npm","total":2,"malware":0},{"source":"OPENSSF","ecosystem":"npm","total":1,"malware":1}]""")));
        String vuln = """
                {"id":"GHSA-TEST","source":"GHSA","ecosystem":"npm","packageName":"lodash","summary":"Prototype pollution","score":7.4,
                 "inheritedScore":false,"publishedAt":"%s","importedAt":"%s"}""".formatted(NOW, NOW);
        w.stubFor(get(urlPathEqualTo("/api/admin/vulnerabilities/search")).willReturn(okJson("[" + vuln + "]")));
        w.stubFor(get(urlPathEqualTo("/api/admin/vulnerabilities/malware")).willReturn(okJson("""
                [{"id":"MAL-2026-1","source":"OPENSSF","ecosystem":"npm","packageName":"evil","summary":"Malware","score":null,
                  "inheritedScore":false,"publishedAt":null,"importedAt":"%s"}]""".formatted(NOW))));
        w.stubFor(get(urlPathMatching("/api/admin/vulnerabilities/advisories/.*")).willReturn(okJson("""
                [{"row":%s,"details":"Long text","affectedVersions":"[\\"4.17.20\\"]","affectedRanges":"[]","relatedIds":"[\\"CVE-2099-1\\"]"}]
                """.formatted(vuln))));
        w.stubFor(get(urlPathEqualTo("/api/admin/vulnerabilities/anomalies")).willReturn(okJson("""
                [{"vulnerabilityId":"GHSA-X","source":"GHSA","packageName":"foo","ecosystem":"npm","suspiciousVersion":"1.0.0 <","detectedAt":"%s","cvssScore":5.0}]
                """.formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/vulnerabilities/failed-advisories")).willReturn(okJson("""
                [{"ecosystem":"npm","advisoryId":"GHSA-FAIL","firstFailedAt":"%s","lastFailedAt":"%s","attempts":3,"lastError":"parse error"}]
                """.formatted(NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/vulnerabilities/severity-mappings")).willReturn(okJson("""
                [{"level":"LOW","minCvss":0.1,"maxCvss":3.9},{"level":"CRITICAL","minCvss":9.0,"maxCvss":10.0}]""")));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/status-counts")).willReturn(okJson("""
                [{"service":"scanner","mode":"ASYNC","status":"PENDING","count":4}]""")));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/summary")).willReturn(okJson("""
                {"from":"%s","to":"%s","rows":[{"service":"scanner","mode":"ASYNC","result":"ALLOWED","count":12}]}
                """.formatted(HOUR_AGO, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/blocked-counts")).willReturn(okJson("""
                [{"service":"scanner","count":1}]""")));
        String entry = """
                {"service":"scanner","ecosystem":"npm","packageName":"pending-pkg","version":"1.0.0","mode":"ASYNC","status":"PENDING",
                 "reason":null,"createdAt":"%s","updatedAt":"%s","expiresAt":"%s"}""".formatted(NOW, NOW, NOW);
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/rejected-callbacks")).willReturn(okJson("""
                [{"occurredAt":"%s","service":"unknown","mode":"UNKNOWN","event":"CALLBACK_REJECTED","verdict":"BLOCKED",
                  "reason":"Unknown callback token","callerIp":"172.31.0.9"}]""".formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/pending")).willReturn(okJson("[" + entry + "]")));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/entries")).willReturn(okJson("[" + entry + "]")));
        w.stubFor(get(urlPathEqualTo("/api/admin/external-validation/verdicts")).willReturn(okJson("""
                [{"service":"scanner","ecosystem":"npm","packageName":"evil","version":"6.6.6","reason":"install script","createdAt":"%s"}]
                """.formatted(NOW))));
        String delivery = """
                {"id":%d,"eventId":"7d2f4a90-3c1e-4b7a-9a55-0f6f2f0f7c11","endpoint":"%s","eventType":"%s","status":"%s","attempts":%d,
                 "nextAttemptAt":%s,"lastError":%s,"createdAt":"%s","updatedAt":"%s"}""";
        String failed = delivery.formatted(12, "purge", "DANGER_ALREADY_DOWNLOADED", "FAILED", 10, "null", "\"HTTP 500\"", NOW, NOW);
        w.stubFor(get(urlPathEqualTo("/api/admin/webhooks/deliveries")).willReturn(okJson("{\"rows\":["
                + delivery.formatted(13, "tickets", "RULE_BLOCKED", "PENDING", 1, "\"" + NOW + "\"", "\"Read timed out\"", NOW, NOW) + ","
                + failed + "," + delivery.formatted(11, "purge", "DANGER_BLOCKED", "SENT", 1, "null", "null", NOW, NOW)
                + "],\"nextCursor\":\"1700000000000000_11\"}")));
        w.stubFor(get(urlPathEqualTo("/api/admin/webhooks/summary")).willReturn(okJson(
                "{\"from\":\"" + HOUR_AGO + "\",\"to\":\"" + NOW + "\",\"rows\":[{\"endpoint\":\"purge\",\"sent\":1,\"failed\":1}]}")));
        w.stubFor(get(urlPathEqualTo("/api/admin/webhooks/deliveries/12")).willReturn(okJson("{\"delivery\":" + failed
                + ",\"payload\":\"{\\\"schemaVersion\\\":\\\"1\\\",\\\"packages\\\":[{\\\"name\\\":\\\"evil\\\"}]}\"}")));
        w.stubFor(post(urlPathEqualTo("/api/webhooks/deliveries/retry")).willReturn(okJson("{\"endpoint\":\"purge\",\"requeued\":2}")));
        w.stubFor(get(urlPathEqualTo("/api/admin/downloads/dangerous")).willReturn(okJson("""
                {"analysis":{"active":true,"inactiveReason":null,"lookbackDays":90,"lastMalwareAnalysisAt":"%s","lastFullAnalysisAt":"%s"},
                 "from":"%s","to":"%s","rows":[
                  {"ecosystem":"npm","packageName":"@acme/evil","version":"6.6.6","malware":true,"advisoryIds":["MAL-2026-1","GHSA-TEST"],
                   "reportedAt":"%s","firstAllowedAt":"%s","lastAllowedAt":"%s","requestCount":28,"clientCount":7,
                   "clients":["ci-runner","c2","c3","c4","c5","c6","c7"]},
                  {"ecosystem":"npm","packageName":"lodash","version":"4.17.20","malware":false,"advisoryIds":["GHSA-TEST"],
                   "reportedAt":"%s","firstAllowedAt":"%s","lastAllowedAt":"%s","requestCount":1,"clientCount":0,"clients":[]}],
                 "truncated":false}""".formatted(NOW, NOW, HOUR_AGO, NOW, NOW, HOUR_AGO, NOW, NOW, NOW, NOW))));
        w.stubFor(get(urlPathEqualTo("/api/admin/config")).willReturn(okJson("""
                {"properties":{"quarantine.enabled":"true","quarantine.default-min-age-days":"7",
                  "quarantine.ecosystems.npm.min-age-days":"14","quarantine.ecosystems.npm.enabled":"true",
                  "severity-threshold.enabled":"true","severity-threshold.default-max-allowed-severity":"MEDIUM",
                  "severity-threshold.default-max-allowed-cvss":"6.9","deprecation.enabled":"true","deprecation.ecosystems.npm":"true",
                  "security.api-auth.key-read":"****","gitops.clone-token":"****",
                  "external-validation.services.scanner.enabled":"true","external-validation.services.scanner.mode":"ASYNC",
                  "external-validation.services.scanner.await-verdict-seconds":"30"}}""")));
        w.stubFor(get(urlPathEqualTo("/api/packages/search")).willReturn(okJson("""
                {"companyPolicies":[],"publicVulnerabilities":[{"id":"GHSA-TEST","source":"GHSA","packageName":"left-pad","ecosystem":"npm",
                  "summary":"bad","cvssScore":7.5,"publishedAt":null,"matchedVersions":["1.3.0"],"affectedRanges":[]}],
                 "apiCacheEntries":[{"packageName":"left-pad","ecosystem":"npm","version":"1.3.0","isSecure":false,"apiSource":"OSV_LIVE",
                  "expiresAt":"%s","expired":false}]}""".formatted(NOW))));
        w.stubFor(get(urlPathEqualTo("/api/policies/evaluate")).willReturn(okJson("""
                {"decision":"NO_MATCH","matchingRules":[]}""")));
        w.stubFor(post("/api/policies/simulate").willReturn(okJson("""
                {"decision":"BLOCKED","matchingRules":[{"packageName":"left-*","versionPattern":"*","policyAction":"BLOCK","reason":"x",
                  "specificity":2,"wins":true}]}""")));
        w.stubFor(delete(urlPathEqualTo("/api/external-validation/cache")).willReturn(okJson("""
                {"externalValidationCache":1,"externalValidationVerdicts":0,"apiCache":1}""")));
        w.stubFor(post("/api/gitops/sync/force").willReturn(aResponse().withStatus(409)
                .withHeader("Content-Type", "application/json").withBody("{\"message\":\"GitOps synchronization already running\"}")));
        w.stubFor(post("/api/vulnerabilities/sync/force").willReturn(aResponse().withStatus(202)
                .withHeader("Content-Type", "application/json").withBody("{\"message\":\"Vulnerability synchronization started\"}")));
        w.stubFor(get("/api/monitoring/ca-cert").willReturn(aResponse().withStatus(200).withBody("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")));
    }

    /**
     * On top of {@link #install} (which answers like a proxy without observation mode) : a proxy in observation mode, whose
     * decisions are a malware, a quarantined version, a first download waiting for its scan and one its scan then refused.
     */
    public static void installObservation(WireMockServer w) {
        w.stubFor(get(urlPathEqualTo("/api/admin/config")).willReturn(okJson("""
                {"properties":{"enforcement.mode":"OBSERVE","quarantine.enabled":"true","quarantine.default-min-age-days":"7"}}""")));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/summary")).willReturn(okJson("""
                {"from":"%s","to":"%s","totals":{"total":9,"allowed":4,"blocked":0,"retryLater":0,"wouldBlock":3,"wouldRetry":2,
                  "avgMs":4.0,"p95Ms":5.0},
                 "series":[{"start":"%s","allowed":4,"blocked":0,"retryLater":0,"wouldBlock":3}],
                 "blocksBySource":[],"topPackages":[],"topClients":[],
                 "wouldBlocksBySource":[{"key":"REGISTRY_QUARANTINE","detail":"","count":2},
                                        {"key":"EXTERNAL_VALIDATION_PENDING","detail":"","count":2},
                                        {"key":"PUBLIC_VULN_MALWARE","detail":"","count":1}],
                 "topWouldBlockPackages":[{"key":"fresh-pkg","detail":"npm","count":2}]}
                """.formatted(HOUR_AGO, NOW, HOUR_AGO))));
        String blocks = "[" + observed(14, "fresh-pkg", "2.0.0", "REGISTRY_QUARANTINE", "=too young", "ci-runner", null) + ","
                + observed(13, "fresh-pkg", "2.0.0", "REGISTRY_QUARANTINE", "=too young", "laptop-7", null) + ","
                + observed(12, "evil", "6.6.6", "PUBLIC_VULN_MALWARE", "Known malware MAL-2026-1", "ci-runner", null) + "]";
        String retries = "[" + observed(11, "waiting-pkg", "1.0.0", "EXTERNAL_VALIDATION_PENDING", "Scan pending", "ci-runner", null) + ","
                + observed(10, "refused-pkg", "3.0.0", "EXTERNAL_VALIDATION_PENDING", "Scan pending", "ci-runner", "BLOCKED") + "]";
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam("verdict", equalTo("WOULD_BLOCK"))
                .willReturn(okJson("{\"rows\":" + blocks + ",\"nextCursor\":null}")));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions")).withQueryParam("verdict", equalTo("WOULD_RETRY"))
                .willReturn(okJson("{\"rows\":" + retries + ",\"nextCursor\":null}")));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions/12"))
                .willReturn(okJson(observed(12, "evil", "6.6.6", "PUBLIC_VULN_MALWARE", "Known malware MAL-2026-1", "ci-runner", null))));
        w.stubFor(get(urlPathEqualTo("/api/admin/audit/decisions/11"))
                .willReturn(okJson(observed(11, "waiting-pkg", "1.0.0", "EXTERNAL_VALIDATION_PENDING", "Scan pending", "ci-runner", null))));
    }

    private static String observed(int id, String pkg, String version, String source, String reason, String client, String scan) {
        return """
                {"id":%d,"timestamp":"%s","packageName":"%s","packageVersion":"%s","ecosystem":"npm","decisionSource":"%s",
                 "verdict":"WOULD_BLOCK","reason":"%s","executionTimeMs":4,"fullUrl":"https://registry.npmjs.org/x","clientIp":"10.0.0.1",
                 "userAgent":"npm/10","clientId":"%s","validationEvent":%s,"validationVerdict":%s,"validationService":%s,"validationAt":%s}"""
                .formatted(id, NOW, pkg, version, source, reason, client, scan == null ? "null" : "\"CALLBACK\"",
                        scan == null ? "null" : "\"" + scan + "\"", scan == null ? "null" : "\"scanner\"",
                        scan == null ? "null" : "\"" + NOW + "\"");
    }
}
