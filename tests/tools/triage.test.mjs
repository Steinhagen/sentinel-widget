import test from "node:test";
import assert from "node:assert/strict";
import {
    compareTrackerVersions,
    compareVersions,
    cveListPath,
    ignoreEntryOf,
    embedVerdicts,
    evaluateRange,
    evaluateRanges,
    isCmsVendor,
    isScopedVendor,
    packageEcosystem,
    packageTokensOf,
    parseCve,
    parseIgnoreText,
    parseRanges,
    parseTrackerVersion,
    parseVersion,
    plausibleScheme,
    summarize,
    tokenMatches,
    tokenRelation,
    tokens,
    verdictFor,
} from "../../tools/triage.mjs";

/** A trimmed CVE-2021-35049 record (Fidelis Network/Deception CommandPost). */
const fidelis = parseCve({
    cveMetadata: { cveId: "CVE-2021-35049" },
    containers: {
        cna: {
            affected: [
                {
                    vendor: "Fidelis Cybersecurity",
                    product: "Fidelis Network",
                    versions: [
                        { version: "Fidelis Network 9.4", status: "affected" },
                        {
                            version: "Fidelis Network",
                            lessThan: "9.3.7",
                            versionType: "custom",
                            status: "affected",
                        },
                    ],
                },
            ],
        },
    },
});

/** CVE-2023-45853: MiniZip in the C zlib library. */
const zlibCve = parseCve({
    cveMetadata: { cveId: "CVE-2023-45853" },
    containers: {
        adp: [{
            affected: [{
                vendor: "zlib",
                product: "zlib",
                versions: [{ version: "0", lessThan: "1.3", status: "affected" }],
            }],
        }],
    },
});

const haskellZlib = {
    id: "CVE-2023-45853",
    package: "zlib",
    version: "0.7.1.1",
    origins: {
        introduced_by: ["haskell-language-server-2.13.0.0"],
        chain: ["haskell-language-server-2.13.0.0", "zlib-0.7.1.1"],
        store_paths: ["/nix/store/i0ann5d1v85kfvsz7jfm6agyqbrymdsq-zlib-0.7.1.1"],
    },
};

/** CVE-2024-13278: the Drupal Diff module, not the Haskell Diff package. */
const drupalDiffCve = parseCve({
    cveMetadata: { cveId: "CVE-2024-13278" },
    containers: {
        cna: {
            affected: [{
                vendor: "Drupal",
                product: "Diff",
                versions: [{
                    version: "0.0.0",
                    lessThan: "1.8.0",
                    status: "affected",
                }],
            }],
        },
    },
});

const haskellDiff = {
    id: "CVE-2024-13278",
    package: "Diff",
    version: "1.0.2",
    origins: {
        introduced_by: ["haskell-language-server-2.13.0.0"],
        chain: ["haskell-language-server-2.13.0.0", "Diff-1.0.2"],
    },
};

/** CVE-2025-45582: GNU Tar through 1.35, not the Hackage tar library. */
const gnuTarCve = parseCve({
    cveMetadata: { cveId: "CVE-2025-45582" },
    containers: {
        cna: {
            affected: [{
                vendor: "GNU",
                product: "Tar",
                versions: [{
                    version: "0",
                    lessThanOrEqual: "1.35",
                    status: "affected",
                }],
            }],
        },
    },
});

const haskellTar = {
    id: "CVE-2025-45582",
    package: "tar",
    version: "0.7.2.0",
    origins: {
        introduced_by: ["haskell-language-server-2.15.0.0"],
        chain: ["haskell-language-server-2.15.0.0", "tar-0.7.2.0"],
    },
};

const gnuTarFinding = {
    id: "CVE-2025-45582",
    package: "gnutar",
    version: "1.35",
    origins: {
        introduced_by: ["kio-extras-kf5-24.02.2"],
        chain: ["kio-extras-kf5-24.02.2", "gnutar-1.35"],
    },
};

const taglibCve = parseCve({
    cveMetadata: { cveId: "CVE-2023-47466" },
    containers: {
        cna: {
            affected: [{
                vendor: "TagLib",
                product: "TagLib",
                versions: [{
                    version: "0",
                    lessThan: "2.0",
                    status: "affected",
                }],
            }],
        },
    },
});

const jqCve = parseCve({
    cveMetadata: { cveId: "CVE-2026-44777" },
    containers: {
        cna: {
            affected: [{
                vendor: "jqlang",
                product: "jq",
                versions: [{
                    version: "<= 1.8.2rc1",
                    status: "affected",
                }],
            }],
        },
    },
});

const jqFinding = {
    id: "CVE-2026-44777",
    package: "jq",
    version: "1.8.2",
    origins: {
        introduced_by: ["jq-1.8.2"],
        chain: ["jq-1.8.2"],
    },
    tracker: {
        found: true,
        status: "published",
        issue: "NIXPKGS-2026-1531",
        issue_state: "closed",
        master_status: "affected",
        master_version: "1.8.1",
    },
};

/** A one-product, one-range CVE record for collision tests. */
function simpleCve(id, vendor, product, version) {
    return parseCve({
        cveMetadata: { cveId: id },
        containers: {
            cna: {
                affected: [{
                    vendor: vendor,
                    product: product,
                    versions: [{
                        version: version,
                        status: "affected",
                    }],
                }],
            },
        },
    });
}

const puppetBoltCve = parseCve({
    cveMetadata: { cveId: "CVE-2023-5214" },
    containers: {
        cna: {
            affected: [{
                vendor: "Puppet",
                product: "Bolt",
                versions: [{
                    version: "0",
                    lessThanOrEqual: "3.27.4",
                    status: "affected",
                }],
            }],
        },
    },
});

const thunderboltBoltCve = parseCve({
    cveMetadata: { cveId: "CVE-2099-5214" },
    containers: {
        cna: {
            affected: [{
                vendor: "freedesktop",
                product: "Bolt",
                versions: [{
                    version: "0",
                    lessThan: "1.0",
                    status: "affected",
                }],
            }],
        },
    },
});

const boltFinding = {
    id: "CVE-2023-5214",
    package: "bolt",
    version: "0.9.8",
    origins: {
        introduced_by: ["bolt-0.9.8"],
        chain: ["bolt-0.9.8"],
    },
};

const puppetBoltFinding = {
    id: "CVE-2023-5214",
    package: "bolt",
    version: "3.27.3",
    origins: {
        introduced_by: ["puppet-bolt-3.27.3"],
        chain: ["puppet-bolt-3.27.3"],
    },
};

const plotlyDashCve = parseCve({
    cveMetadata: { cveId: "CVE-2024-21485" },
    containers: {
        cna: {
            affected: [
                {
                    product: "dash-core-components",
                    versions: [{
                        version: "0",
                        lessThan: "2.13.0",
                        status: "affected",
                    }],
                },
                {
                    product: "dash",
                    versions: [{
                        version: "0",
                        lessThan: "2.15.0",
                        status: "affected",
                    }],
                },
                {
                    product: "dash-html-components",
                    versions: [{
                        version: "0",
                        lessThan: "2.0.16",
                        status: "affected",
                    }],
                },
            ],
        },
    },
});

const dashFinding = {
    id: "CVE-2024-21485",
    package: "dash",
    version: "0.5.13.6",
    origins: {
        introduced_by: ["lutris-0.5.23"],
        chain: ["lutris-0.5.23", "dash-0.5.13.6"],
    },
};

const plotlyDashFinding = {
    id: "CVE-2024-21485",
    package: "dash",
    version: "2.14.0",
    origins: {
        introduced_by: ["python3.14-plotly-dash-2.14.0"],
        chain: ["python3.14-plotly-dash-2.14.0"],
    },
};

/** CVE-2026-111497: Google Brotli, affected through 1.2.0; 1.2.1 is fixed. */
const brotliCve = parseCve({
    cveMetadata: { cveId: "CVE-2026-111497" },
    containers: {
        cna: {
            affected: [{
                vendor: "Google",
                product: "Brotli",
                versions: [
                    { version: "1.0.3", lessThan: "1.0.10", status: "affected" },
                    { version: "1.1.0", lessThan: "1.1.1", status: "affected" },
                    { version: "1.2.0", lessThan: "1.2.1", status: "affected" },
                ],
            }],
        },
    },
});

const brotliFinding = {
    id: "CVE-2026-111497",
    package: "brotli",
    version: "1.2.1",
    tracker: {
        status: "published",
        master_status: "affected",
        fix_state: "fixed",
        fix_branch: "nixos-unstable",
        fix_version: "1.2.1",
        system_channel: "nixos-unstable",
    },
};

/** CVE-2026-33845: the upstream GnuTLS entry has packageName but no vendor/product. */
const gnutlsCve = parseCve({
    cveMetadata: { cveId: "CVE-2026-33845" },
    containers: {
        cna: {
            affected: [{
                packageName: "gnutls",
                versions: [{
                    version: "0",
                    lessThan: "3.8.13",
                    status: "affected",
                }],
            }],
        },
    },
});

const gnutlsFinding = {
    id: "CVE-2026-33845",
    package: "gnutls",
    version: "3.8.13",
    tracker: {
        status: "published",
        master_status: "unknown",
        fix_state: null,
        system_channel: "nixos-unstable",
    },
};

test("tokens strip non-alphanumerics, trailing digits and filler words", () => {
    assert.deepEqual(tokens("Fidelis Cybersecurity"), ["fidelis", "cybersecurity"]);
    assert.deepEqual(tokens("python3.14"), ["python"]);
    assert.deepEqual(tokens("F-Secure Mobile Security"), [
        "secure",
        "mobile",
        "security",
    ]);
    assert.deepEqual(tokens(""), []);
});

test("tokenMatches accepts a known suffix but not an arbitrary word", () => {
    assert.equal(tokenMatches("cpython", "python"), true);
    assert.equal(tokenMatches("network", "networking"), false);
    assert.equal(tokenMatches("safe", "secure"), false);
});

test("tokenRelation distinguishes equal, overlapping and unrelated names", () => {
    assert.equal(tokenRelation(["ffmpeg"], ["ffmpeg"]), "equal");
    assert.equal(tokenRelation(["network"], ["fidelis", "network"]), "overlap");
    assert.equal(tokenRelation(["safe"], ["secure", "security"]), "none");
});

test("package aliases keep kernel and libupnp matches alive", () => {
    assert.deepEqual(packageTokensOf("linux"), ["linux", "kernel"]);
    assert.deepEqual(packageTokensOf("libupnp"), ["libupnp", "pupnp"]);
    assert.deepEqual(packageTokensOf("ffmpeg"), ["ffmpeg"]);
});

test("distribution and platform vendors are recognised", () => {
    assert.equal(isScopedVendor("Red Hat"), true);
    assert.equal(isScopedVendor("Red Hat Hardened Images"), true);
    assert.equal(isScopedVendor("Apple"), true);
    assert.equal(isScopedVendor("F-Secure"), false);
    assert.equal(isScopedVendor(null), false);
});

test("cveListPath buckets identifiers by their numeric prefix", () => {
    assert.equal(
        cveListPath("CVE-2021-35049"),
        "cves/2021/35xxx/CVE-2021-35049.json",
    );
    assert.equal(cveListPath("CVE-2015-4155"), "cves/2015/4xxx/CVE-2015-4155.json");
    assert.equal(cveListPath("CVE-2000-0006"), "cves/2000/0xxx/CVE-2000-0006.json");
    assert.equal(
        cveListPath("CVE-2026-134289"),
        "cves/2026/134xxx/CVE-2026-134289.json",
    );
    assert.equal(cveListPath("OSV-2026-1"), null);
});

test("versions compare numerically and reject unknown suffixes", () => {
    assert.deepEqual(parseVersion("3.2.8.0"), { components: [3, 2, 8, 0] });
    assert.equal(parseVersion("10.6p1"), null);
    assert.equal(parseVersion("Fidelis Network 9.4"), null);
    assert.equal(compareVersions(parseVersion("3.2.8.0"), parseVersion("9.3.7")), -1);
    assert.equal(compareVersions(parseVersion("9.3.7"), parseVersion("9.3.7.0")), 0);
    assert.equal(plausibleScheme(parseVersion("3.2.2.0"), parseVersion("20150422")), false);
});

test("pre-release versions sort below the final release", () => {
    assert.deepEqual(parseVersion("1.8.2rc1"), {
        components: [1, 8, 2],
        prerelease: "rc1",
    });
    assert.equal(compareVersions(
        parseVersion("1.8.2"),
        parseVersion("1.8.2rc1"),
    ), 1);
    assert.equal(compareVersions(
        parseVersion("1.8.2rc1"),
        parseVersion("1.8.2"),
    ), -1);
    assert.equal(compareVersions(
        parseVersion("1.8.2rc1"),
        parseVersion("1.8.2rc2"),
    ), -1);
});

test("tracker versions understand packaging suffixes and p-levels", () => {
    assert.ok(compareTrackerVersions(
        parseTrackerVersion("2.44-79"),
        parseTrackerVersion("2.42-84"),
    ) > 0);
    assert.ok(compareTrackerVersions(
        parseTrackerVersion("10.6p2"),
        parseTrackerVersion("10.2p1"),
    ) > 0);
    assert.ok(compareTrackerVersions(
        parseTrackerVersion("2.44-79"),
        parseTrackerVersion("2.44-84"),
    ) < 0);
    assert.ok(compareTrackerVersions(
        parseTrackerVersion("2.44"),
        parseTrackerVersion("2.44-79"),
    ) < 0);
    assert.ok(compareTrackerVersions(
        parseTrackerVersion("1.8.2"),
        parseTrackerVersion("1.8.2rc1"),
    ) > 0);
    assert.equal(parseTrackerVersion("not a version"), null);
});

test("a comparison operator in the version field becomes a bound", () => {
    const ranges = parseRanges([
        { version: "<= 1.8.2rc1", status: "affected" },
    ]);
    assert.equal(ranges.length, 1);
    assert.equal(ranges[0].endIncluding, "1.8.2rc1");
    assert.equal(evaluateRanges("1.8.1", ranges), "affected");
    assert.equal(evaluateRanges("1.8.2rc1", ranges), "affected");
    assert.equal(evaluateRanges("1.8.2", ranges), "not-affected");
});

test("a version paired with lessThan is the start of a range", () => {
    const ranges = parseRanges([
        { version: "7.1", lessThanOrEqual: "9.0.2", status: "affected" },
        { version: "3.4.8", status: "affected" },
    ]);
    assert.deepEqual(ranges[0], {
        exact: null,
        startIncluding: "7.1",
        startExcluding: null,
        endIncluding: "9.0.2",
        endExcluding: null,
    });
    assert.equal(ranges[1].exact, "3.4.8");
    assert.equal(evaluateRange("9.0.2", ranges[0]), "affected");
    assert.equal(evaluateRange("7.0.0", ranges[0]), "not-affected");
});

test("ranges skip product names and non-affected entries", () => {
    const ranges = parseRanges([
        { version: "Fidelis Network 9.4", status: "affected" },
        { version: "0", status: "unaffected" },
        { lessThan: "9.3.7", status: "affected" },
    ]);
    assert.equal(ranges.length, 1);
    assert.equal(ranges[0].endExcluding, "9.3.7");
});

test("evaluateRanges aggregates affected, unaffected and incomparable data", () => {
    const ranges = parseRanges([{ version: "1.0", lessThan: "2.0", status: "affected" }]);
    assert.equal(evaluateRanges("1.5", ranges), "affected");
    assert.equal(evaluateRanges("2.5", ranges), "not-affected");
    assert.equal(evaluateRanges("1.5", []), "no-ranges");
    assert.equal(
        evaluateRanges("3.2.2.0", parseRanges([{ lessThan: "20150422", status: "affected" }])),
        "unknown",
    );
});

test("parseCve extracts vendor, product and ranges", () => {
    assert.equal(fidelis.id, "CVE-2021-35049");
    assert.equal(fidelis.products.length, 1);
    assert.equal(fidelis.products[0].vendor, "Fidelis Cybersecurity");
    assert.equal(fidelis.products[0].product, "Fidelis Network");
    assert.equal(fidelis.products[0].ranges.length, 1);
});

test("a same-name Haskell package is not confirmed by a product match alone", () => {
    const result = verdictFor(
        { package: "network", version: "3.2.8.0" },
        fidelis,
    );
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["product-only-match"]);
    assert.equal(result.vendor, "Fidelis Cybersecurity");
    assert.equal(result.product, "Fidelis Network");
});

test("a real Fidelis version is confirmed when the range covers it", () => {
    const result = verdictFor(
        { package: "fidelis-network", version: "9.3.0" },
        fidelis,
    );
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("an installed version outside the range is suppressed", () => {
    const result = verdictFor(
        { package: "fidelis-network", version: "9.4.0" },
        fidelis,
    );
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["version-not-affected"]);
});

test("distribution-scoped CVEs stay visible for review", () => {
    const redhat = parseCve({
        cveMetadata: { cveId: "CVE-2026-55654" },
        containers: {
            cna: {
                affected: [
                    {
                        vendor: "Red Hat",
                        product: "Red Hat Enterprise Linux 10",
                        versions: [{ version: "0", status: "affected" }],
                    },
                ],
            },
        },
    });
    const result = verdictFor({ package: "openssh", version: "10.6p1" }, redhat);
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["vendor-scoped-cve"]);
});

test("kernel aliases connect linux to the kernel product", () => {
    const kernel = parseCve({
        cveMetadata: { cveId: "CVE-2026-1" },
        containers: {
            cna: {
                affected: [
                    {
                        vendor: "Linux Kernel",
                        product: "kernel",
                        versions: [{ version: "4.0", lessThan: "6.0", status: "affected" }],
                    },
                ],
            },
        },
    });
    const fixed = verdictFor({ package: "linux", version: "7.3.5" }, kernel);
    assert.equal(fixed.verdict, "suppressed");
    assert.deepEqual(fixed.reasons, ["version-not-affected"]);
    const affected = verdictFor({ package: "linux", version: "5.15.0" }, kernel);
    assert.equal(affected.verdict, "confirmed");
});

test("tracker and OSV verdicts short-circuit the identity checks", () => {
    const published = verdictFor(
        { package: "ffmpeg", version: "1", tracker: { status: "published" } },
        null,
    );
    assert.deepEqual(published, {
        verdict: "confirmed",
        reasons: ["tracker-published"],
        vendor: null,
        product: null,
        identity: null,
    });
    const rejected = verdictFor(
        { package: "ffmpeg", version: "1", tracker: { status: "rejected" } },
        null,
    );
    assert.equal(rejected.verdict, "suppressed");
    const unaffected = verdictFor(
        { package: "ffmpeg", version: "1", tracker: { master_status: "unaffected" } },
        null,
    );
    assert.equal(unaffected.verdict, "suppressed");
    const osv = verdictFor({ package: "openexr", version: "1" }, null, { osv: true });
    assert.deepEqual(osv.reasons, ["osv-advisory"]);
});

test("a curated upstream fixed version clears a distribution-only CVE", () => {
    const p11KitCve = parseCve({
        cveMetadata: { cveId: "CVE-2026-13757" },
        containers: {
            cna: {
                affected: [{
                    vendor: "Red Hat",
                    product: "Red Hat Enterprise Linux 10",
                    versions: [{
                        version: "0:0.26.4-1.el10_2",
                        lessThan: "*",
                        versionType: "rpm",
                        status: "unaffected",
                    }],
                }],
            },
        },
    });
    const fixed = verdictFor({
        id: "CVE-2026-13757",
        package: "p11-kit",
        version: "0.26.5",
        tracker: { status: "published", applicability: "applicable" },
    }, p11KitCve);
    assert.equal(fixed.verdict, "suppressed");
    assert.deepEqual(fixed.reasons, ["version-not-affected"]);

    const affected = verdictFor({
        id: "CVE-2026-13757",
        package: "p11-kit",
        version: "0.26.2",
        tracker: { status: "published", applicability: "applicable" },
    }, p11KitCve);
    assert.equal(affected.verdict, "confirmed");
    assert.deepEqual(affected.reasons, ["tracker-published"]);
});

test("a tracker entry for another package variant is not confirmed", () => {
    const base = {
        package: "openssh",
        version: "10.6p1",
        tracker: {
            status: "published",
            matched_package: null,
            suggestion_packages: ["openssh_gssapi"],
        },
    };
    const notApplicable = verdictFor({ ...base, tracker: {
        ...base.tracker,
        applicability: "not-applicable",
        ignored_packages: ["openssh"],
    } }, null);
    assert.equal(notApplicable.verdict, "suppressed");
    assert.deepEqual(notApplicable.reasons, ["package-not-applicable"]);

    const unknown = verdictFor({ ...base, tracker: {
        ...base.tracker,
        applicability: "unknown",
    } }, null);
    assert.equal(unknown.verdict, "unverified");
    assert.deepEqual(unknown.reasons, ["package-applicability-unknown"]);

    // Old cached status without applicability must not confirm the mismatch.
    const legacy = verdictFor(base, null);
    assert.equal(legacy.verdict, "unverified");
    assert.deepEqual(legacy.reasons, ["package-applicability-unknown"]);

    const matched = verdictFor({ ...base, tracker: {
        ...base.tracker,
        matched_package: "openssh_gssapi",
        applicability: "applicable",
    } }, null);
    assert.equal(matched.verdict, "confirmed");
});

test("missing data is unverified, never suppressed", () => {
    assert.deepEqual(verdictFor({ package: "x", version: "1" }, null), {
        verdict: "unverified",
        reasons: ["no-cve-data"],
        vendor: null,
        product: null,
        identity: null,
    });
    const empty = parseCve({ cveMetadata: { cveId: "CVE-2026-2" }, containers: {} });
    assert.deepEqual(verdictFor({ package: "x", version: "1" }, empty).reasons, [
        "no-affected-data",
    ]);
});

test("a conflicting tracker verdict downgrades an out-of-range match", () => {
    const result = verdictFor(
        {
            package: "fidelis-network",
            version: "9.4.0",
            tracker: { master_status: "affected" },
        },
        fidelis,
    );
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["version-conflict-with-tracker"]);
});

test("summarize counts verdicts and reasons", () => {
    const counts = summarize([
        { verdict: "confirmed", reasons: ["version-in-range"] },
        { verdict: "confirmed", reasons: ["version-in-range"] },
        { verdict: "suppressed", reasons: ["identity-mismatch"] },
        { verdict: "unverified", reasons: [] },
    ]);
    assert.deepEqual(counts.totals, {
        confirmed: 2,
        unverified: 1,
        suppressed: 1,
    });
    assert.equal(counts.reasons["version-in-range"], 2);
    assert.equal(counts.reasons["identity-mismatch"], 1);
});

test("parseIgnoreText reads a dismissal list", () => {
    const parsed = parseIgnoreText(JSON.stringify([
        { cve: "CVE-2021-24028", package: "thrift", reason: "Facebook Thrift" },
        { cve: "CVE-2021-2", package: "network" },
        { cve: "", package: "ignored" },
        { package: "ignored" },
    ]));
    assert.equal(parsed.ok, true);
    assert.equal(parsed.count, 2);
    assert.equal(parsed.byPair["CVE-2021-24028|thrift"].reason, "Facebook Thrift");
    assert.deepEqual(ignoreEntryOf(
        { id: "CVE-2021-24028", package: "thrift" }, parsed), {
        reason: "Facebook Thrift",
    });
    assert.equal(ignoreEntryOf(
        { id: "CVE-2021-24028", package: "apache-thrift" }, parsed), null);
});

test("parseIgnoreText accepts wrapped and bare forms, rejects junk", () => {
    const entry = [{ cve: "CVE-2021-24028", package: "thrift" }];
    assert.equal(parseIgnoreText(JSON.stringify(entry)).ok, true);
    assert.equal(parseIgnoreText(JSON.stringify({ entries: entry })).ok, true);
    assert.equal(parseIgnoreText(JSON.stringify({ ignored: entry })).ok, true);
    assert.equal(parseIgnoreText("").ok, false);
    assert.equal(parseIgnoreText("{ nope").ok, false);
    assert.equal(parseIgnoreText('{"entries": 3}').ok, false);
    assert.equal(parseIgnoreText('{"entries": []}').ok, true);
});

test("a manual dismissal suppresses the pair", () => {
    const ignore = parseIgnoreText(JSON.stringify([
        { cve: "CVE-2021-35049", package: "network", reason: "Fidelis" },
    ]));
    const result = verdictFor(
        { id: "CVE-2021-35049", package: "network", version: "3.2.8.0" },
        fidelis, { ignore });
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["manual-ignore"]);
});

test("a tracker confirmation wins over a manual dismissal", () => {
    const ignore = parseIgnoreText(JSON.stringify([
        { cve: "CVE-2021-35049", package: "network" },
    ]));
    const result = verdictFor(
        {
            id: "CVE-2021-35049",
            package: "network",
            version: "3.2.8.0",
            tracker: { status: "published" },
        },
        fidelis,
        { ignore });
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["tracker-published"]);
});

test("dismissals are scoped to one package", () => {
    const ignore = parseIgnoreText(JSON.stringify([
        { cve: "CVE-2021-35049", package: "other-package" },
    ]));
    const result = verdictFor(
        { id: "CVE-2021-35049", package: "network", version: "3.2.8.0" },
        fidelis, { ignore });
    assert.equal(result.verdict, "unverified");
});

test("embedVerdicts writes the verdicts into the findings", () => {
    const status = {
        vulnerabilities: [
            { id: "CVE-2021-24028", package: "thrift", version: "0.25.0" },
            { id: "CVE-2026-1", package: "ffmpeg", version: "9.0.2" },
            { id: "CVE-2026-2", package: "other", version: "1" },
        ],
    };
    const updated = embedVerdicts(status, [
        {
            id: "CVE-2021-24028",
            package: "thrift",
            version: "0.25.0",
            verdict: "unverified",
            reasons: ["product-only-match"],
            vendor: "Facebook",
            product: "Facebook Thrift",
        },
        {
            id: "CVE-2026-1",
            package: "ffmpeg",
            version: "9.0.2",
            verdict: "confirmed",
            reasons: ["version-in-range"],
        },
    ]);
    assert.equal(updated, 2);
    assert.equal(status.vulnerabilities[0].verdict, "unverified");
    assert.deepEqual(status.vulnerabilities[0].verdict_reasons, ["product-only-match"]);
    assert.equal(status.vulnerabilities[0].verdict_vendor, "Facebook");
    assert.equal(status.vulnerabilities[0].verdict_product, "Facebook Thrift");
    assert.equal(status.vulnerabilities[1].verdict, "confirmed");
    assert.equal("verdict_vendor" in status.vulnerabilities[1], false);
    assert.equal("verdict" in status.vulnerabilities[2], false);
});

test("a Haskell binding is checked against the linked C library version", () => {
    const result = verdictFor(haskellZlib, zlibCve, {
        resolveLibraryVersion: () => "1.3.2",
    });
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["binding-library-unaffected"]);
    assert.equal(result.vendor, "zlib");
    assert.equal(result.product, "zlib");
});

test("a binding with an affected C library stays confirmed", () => {
    const result = verdictFor(haskellZlib, zlibCve, {
        resolveLibraryVersion: () => "1.2.13",
    });
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["binding-library-in-range"]);
});

test("an unknown binding version is unverified", () => {
    const result = verdictFor(haskellZlib, zlibCve, {
        resolveLibraryVersion: () => "",
    });
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["binding-version-unknown"]);
});

test("the 0.x version fallback still recognises the Haskell binding", () => {
    const result = verdictFor({
        id: "CVE-2023-45853",
        package: "zlib",
        version: "0.7.1.1",
    }, zlibCve, {
        resolveLibraryVersion: () => "1.3.2",
    });
    assert.equal(result.verdict, "suppressed");
});

test("the C library finding keeps the normal version gate", () => {
    const result = verdictFor({
        id: "CVE-2023-45853",
        package: "zlib",
        version: "1.2.13",
        origins: {
            introduced_by: ["crossover-26.3.0"],
            chain: ["zlib-1.2.13"],
        },
    }, zlibCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("CMS vendors are recognised", () => {
    assert.equal(isCmsVendor("Drupal"), true);
    assert.equal(isCmsVendor("WordPress Foundation"), true);
    assert.equal(isCmsVendor("Apache"), false);
    assert.equal(isCmsVendor(null), false);
});

test("package ecosystem comes from the origin names", () => {
    assert.equal(packageEcosystem(haskellDiff), "haskell");
    assert.equal(packageEcosystem({
        origins: { introduced_by: ["drupal-diff-1.0.0"] },
    }), "php");
    assert.equal(packageEcosystem({
        origins: { introduced_by: ["ruby-3.3.0"] },
    }), "ruby");
    assert.equal(packageEcosystem({}), "");
});

test("a CMS module name on a Haskell package is suppressed", () => {
    const result = verdictFor(haskellDiff, drupalDiffCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["ecosystem-mismatch"]);
    assert.equal(result.vendor, "Drupal");
    assert.equal(result.product, "Diff");
});

test("an unknown ecosystem keeps a CMS collision for review", () => {
    const result = verdictFor({
        id: "CVE-2024-13278",
        package: "Diff",
        version: "1.0.2",
        origins: {},
    }, drupalDiffCve);
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["cms-module-cve"]);
});

test("a PHP package keeps a CMS collision for review", () => {
    const result = verdictFor(haskellDiff, drupalDiffCve, {
        resolvePackageEcosystem: () => "php",
    });
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["cms-module-cve"]);
});

test("an equal product name from a non-CMS vendor is unchanged", () => {
    const diffProjectCve = parseCve({
        cveMetadata: { cveId: "CVE-2024-99999" },
        containers: {
            cna: {
                affected: [{
                    vendor: "Diff",
                    product: "Diff",
                    versions: [{
                        version: "0.0.0",
                        lessThan: "2.0.0",
                        status: "affected",
                    }],
                }],
            },
        },
    });
    const result = verdictFor({
        id: "CVE-2024-99999",
        package: "Diff",
        version: "1.0.2",
        origins: { introduced_by: ["haskell-language-server-2.13.0.0"] },
    }, diffProjectCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("a Haskell tar package is not GNU Tar", () => {
    const result = verdictFor(haskellTar, gnuTarCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["identity-mismatch"]);
    assert.equal(result.vendor, "GNU");
    assert.equal(result.product, "Tar");
});

test("the GNU tar package is still checked against GNU Tar CVEs", () => {
    const result = verdictFor(gnuTarFinding, gnuTarCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("the Thunderbolt daemon is not Puppet Bolt", () => {
    const result = verdictFor(boltFinding, puppetBoltCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["identity-mismatch"]);
    assert.equal(result.vendor, "Puppet");
    assert.equal(result.product, "Bolt");
});

test("Puppet Bolt itself is still checked against Puppet Bolt CVEs", () => {
    const result = verdictFor(puppetBoltFinding, puppetBoltCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("a Thunderbolt Bolt CVE is still checked", () => {
    const result = verdictFor(boltFinding, thunderboltBoltCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("the POSIX dash shell is not Plotly Dash", () => {
    const result = verdictFor(dashFinding, plotlyDashCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["identity-mismatch"]);
    assert.equal(result.product, "dash");
});

test("Plotly Dash itself is still checked against Plotly Dash CVEs", () => {
    const result = verdictFor(plotlyDashFinding, plotlyDashCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("known same-name packages from other ecosystems are suppressed", () => {
    const origins = {
        qemu: { introduced_by: ["qemu-11.1.2"] },
        crossover: { introduced_by: ["crossover-26.3.0"] },
        haskell: { introduced_by: ["haskell-language-server-2.15.0.0"] },
        go: { introduced_by: ["go-1.27.4"] },
    };
    const cases = [
        {
            name: "C++ snappy vs KnpLabs PHP snappy",
            finding: { id: "CVE-2023-28115", package: "snappy", version: "1.2.2", origins: origins.qemu },
            cve: simpleCve("CVE-2023-28115", "KnpLabs", "snappy", "< 1.4.2"),
        },
        {
            name: "C++ snappy vs KnpLabs PHP snappy (second CVE)",
            finding: { id: "CVE-2023-41330", package: "snappy", version: "1.2.2", origins: origins.qemu },
            cve: simpleCve("CVE-2023-41330", "KnpLabs", "snappy", "< 1.4.3"),
        },
        {
            name: "C zlib vs Ruby zlib gem",
            finding: { id: "CVE-2026-27820", package: "zlib", version: "1.4", origins: origins.crossover },
            cve: simpleCve("CVE-2026-27820", "ruby", "zlib", "< 3.0.1"),
        },
        {
            name: "Haskell zlib binding vs Ruby zlib gem",
            finding: { id: "CVE-2026-27820", package: "zlib", version: "0.7.1.1", origins: origins.haskell },
            cve: simpleCve("CVE-2026-27820", "ruby", "zlib", "< 3.0.1"),
        },
        {
            name: "Haskell filelock vs Python filelock",
            finding: { id: "CVE-2025-68146", package: "filelock", version: "0.1.1.9", origins: origins.haskell },
            cve: simpleCve("CVE-2025-68146", "tox-dev", "filelock", "< 3.20.1"),
        },
        {
            name: "Haskell filelock vs Python filelock (second CVE)",
            finding: { id: "CVE-2026-22701", package: "filelock", version: "0.1.1.9", origins: origins.haskell },
            cve: simpleCve("CVE-2026-22701", "tox-dev", "filelock", "< 3.20.3"),
        },
        {
            name: "Haskell regex vs Rust regex",
            finding: { id: "CVE-2022-24713", package: "regex", version: "1.1.0.2", origins: origins.haskell },
            cve: simpleCve("CVE-2022-24713", "rust-lang", "regex", "< 1.5.5"),
        },
        {
            name: "Go toolchain vs ecies Go module",
            finding: { id: "CVE-2023-49292", package: "go", version: "1.27.4", origins: origins.go },
            cve: simpleCve("CVE-2023-49292", "ecies", "go", "< 2.0.8"),
        },
    ];
    for (const item of cases) {
        const result = verdictFor(item.finding, item.cve);
        assert.equal(result.verdict, "suppressed", item.name);
        assert.deepEqual(result.reasons, ["identity-mismatch"], item.name);
    }
});

test("the package from the CVE's ecosystem is still checked", () => {
    const cases = [
        {
            name: "PHP KnpLabs snappy",
            finding: {
                id: "CVE-2023-28115",
                package: "snappy",
                version: "1.4.1",
                origins: { introduced_by: ["php-8.3.14"] },
            },
            cve: simpleCve("CVE-2023-28115", "KnpLabs", "snappy", "< 1.4.2"),
        },
        {
            name: "Ruby zlib gem",
            finding: {
                id: "CVE-2026-27820",
                package: "zlib",
                version: "3.0.0",
                origins: { introduced_by: ["ruby-3.3.0"] },
            },
            cve: simpleCve("CVE-2026-27820", "ruby", "zlib", "< 3.0.1"),
        },
        {
            name: "Python filelock",
            finding: {
                id: "CVE-2025-68146",
                package: "filelock",
                version: "3.20.0",
                origins: { introduced_by: ["python3.14-filelock-3.20.0"] },
            },
            cve: simpleCve("CVE-2025-68146", "tox-dev", "filelock", "< 3.20.1"),
        },
        {
            name: "Rust regex",
            finding: {
                id: "CVE-2022-24713",
                package: "regex",
                version: "1.5.4",
                origins: {},
            },
            cve: simpleCve("CVE-2022-24713", "rust-lang", "regex", "< 1.5.5"),
        },
        {
            name: "Go toolchain",
            finding: {
                id: "CVE-2099-0001",
                package: "go",
                version: "1.27.4",
                origins: { introduced_by: ["go-1.27.4"] },
            },
            cve: simpleCve("CVE-2099-0001", "golang", "go", "< 1.28"),
        },
    ];
    for (const item of cases) {
        const result = verdictFor(item.finding, item.cve);
        assert.equal(result.verdict, "confirmed", item.name);
        assert.deepEqual(result.reasons, ["version-in-range"], item.name);
    }
});

test("jq 1.8.2 is not affected by a <= 1.8.2rc1 CVE", () => {
    const result = verdictFor(jqFinding, jqCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["version-not-affected"]);
    assert.equal(result.vendor, "jqlang");
    assert.equal(result.product, "jq");
});

test("an open tracker issue keeps the jq version conflict for review", () => {
    const result = verdictFor({
        ...jqFinding,
        tracker: { ...jqFinding.tracker, issue_state: "" },
    }, jqCve);
    assert.equal(result.verdict, "unverified");
    assert.deepEqual(result.reasons, ["version-conflict-with-tracker"]);
});

test("a closed tracker issue older than the installed Nixpkgs version is stale", () => {
    const result = verdictFor({
        id: "CVE-2026-0861",
        package: "glibc",
        version: "2.44-79",
        tracker: {
            found: true,
            status: "published",
            issue_state: "closed",
            master_status: "affected",
            master_version: "2.40-66",
        },
    }, simpleCve("CVE-2026-0861", "The GNU C Library", "glibc", "<= 2.42"));
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["tracker-stale"]);
});

test("an OpenSSH p-level newer than a closed tracker issue is stale", () => {
    const result = verdictFor({
        id: "CVE-2026-3497",
        package: "openssh",
        version: "10.6p2",
        tracker: {
            found: true,
            status: "published",
            issue_state: "closed",
            master_status: "affected",
            master_version: "10.2p1",
        },
    }, simpleCve("CVE-2026-3497", "Ubuntu", "openssh", "< 10.0p1"));
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["tracker-stale"]);
});

test("a closed tracker issue beats a still-affected CVE range", () => {
    const result = verdictFor({
        id: "CVE-2026-0002",
        package: "glibc",
        version: "2.44",
        tracker: {
            found: true,
            status: "published",
            issue_state: "closed",
            master_status: "affected",
            master_version: "2.40-66",
        },
    }, simpleCve("CVE-2026-0002", "The GNU C Library", "glibc", "<= 2.45"));
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["tracker-stale"]);
});

test("an open tracker issue with a newer installed version stays confirmed", () => {
    const result = verdictFor({
        id: "CVE-2026-84243",
        package: "glibc",
        version: "2.44-79",
        tracker: {
            found: true,
            status: "published",
            issue_state: "",
            master_status: "affected",
            master_version: "2.44-57",
        },
    }, simpleCve("CVE-2026-84243", "The GNU C Library", "glibc", "<= 2.45"));
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["tracker-published"]);
});

test("an installed version older than the tracker master is not stale", () => {
    const result = verdictFor({
        id: "CVE-2026-0002",
        package: "glibc",
        version: "2.44-79",
        tracker: {
            found: true,
            status: "published",
            issue_state: "closed",
            master_status: "affected",
            master_version: "2.44-84",
        },
    }, simpleCve("CVE-2026-0002", "The GNU C Library", "glibc", "<= 2.45"));
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["tracker-published"]);
});

test("a closed tracker issue clears a missing CVE record too", () => {
    const result = verdictFor({
        id: "CVE-2026-59850",
        package: "libssh",
        version: "0.12.2",
        tracker: {
            found: true,
            status: "published",
            issue_state: "closed",
            master_status: "unknown",
            master_version: "0.12.0",
        },
    }, null);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["tracker-stale"]);
});

test("a master-only patch does not suppress a finding still affecting the channel", () => {
    const result = verdictFor({
        id: "CVE-2023-47466",
        package: "taglib",
        version: "1.13.1",
        tracker: {
            found: false,
            master_status: "unaffected",
            fix_state: "in-master",
            fix_branch: "master",
            system_channel: "nixos-unstable",
        },
    }, taglibCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["version-in-range"]);
});

test("CVE 5.1 packageName entries become products", () => {
    assert.equal(gnutlsCve.products[0].vendor, null);
    assert.equal(gnutlsCve.products[0].product, "gnutls");
    assert.equal(gnutlsCve.products[0].ranges.length, 1);
    assert.equal(evaluateRanges("3.8.13", gnutlsCve.products[0].ranges),
        "not-affected");
});

test("a tracker fix suppresses an already fixed installed version", () => {
    const result = verdictFor(brotliFinding, brotliCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["tracker-fixed"]);
    assert.equal(result.vendor, "Google");
    assert.equal(result.product, "Brotli");
});

test("a tracker issue on an affected version stays confirmed", () => {
    const result = verdictFor({ ...brotliFinding, version: "1.2.0" }, brotliCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["tracker-published"]);
});

test("a fix on another branch does not cover the system channel", () => {
    const result = verdictFor({
        ...brotliFinding,
        version: "1.2.0",
        tracker: {
            ...brotliFinding.tracker,
            fix_branch: "release-26.05",
        },
    }, brotliCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["tracker-published"]);
});

test("a tracker issue on a version outside the CVE range is suppressed", () => {
    const result = verdictFor(gnutlsFinding, gnutlsCve);
    assert.equal(result.verdict, "suppressed");
    assert.deepEqual(result.reasons, ["version-not-affected"]);
    assert.equal(result.vendor, null);
    assert.equal(result.product, "gnutls");
});

test("an affected gnutls version stays confirmed", () => {
    const result = verdictFor({ ...gnutlsFinding, version: "3.8.12" }, gnutlsCve);
    assert.equal(result.verdict, "confirmed");
    assert.deepEqual(result.reasons, ["tracker-published"]);
});
