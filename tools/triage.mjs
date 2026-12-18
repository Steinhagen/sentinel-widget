#!/usr/bin/env node
/**
 * Sentinel triage — post-process a scan and classify each finding as
 * `confirmed`, `unverified` or `suppressed`.
 *
 * The widget shows what the scanners report; this tool answers a different
 * question: *does the CVE actually describe this package?* It re-derives the
 * identity of every finding from the CVE record (vendor, product, affected
 * version ranges) and only trusts a match when that identity is corroborated.
 *
 * Usage:
 *
 *   node tools/triage.mjs \
 *     --status /var/lib/sentinel/status.json \
 *     --evidence /var/lib/sentinel/evidence.json \
 *     --cache ~/.cache/sentinel-triage \
 *     --fetch --out /tmp/triage.json
 *
 * The CVE metadata comes from the CVE List V5 (the same records vulnix and
 * grype ingest). `--fetch` populates a local cache; later runs work offline.
 *
 * Verdicts:
 *   confirmed    identity or a human/tracker verdict proves the finding
 *   unverified   identity is ambiguous or the CVE carries no usable data
 *   suppressed   the match is provably wrong (other product, other version)
 *
 * This tool never hides anything by itself. It writes a sidecar report; a
 * backend can later adopt the same rules and expose the verdict.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

// ---------------------------------------------------------------------------
// Text and identity
// ---------------------------------------------------------------------------

/** Words that carry no identity in vendor/product names. */
const STOPWORDS = new Set([
    "a",
    "an",
    "and",
    "company",
    "corp",
    "corporation",
    "for",
    "foundation",
    "gmbh",
    "inc",
    "llc",
    "ltd",
    "of",
    "project",
    "software",
    "team",
    "technologies",
    "technology",
    "the",
]);

/**
 * Split a vendor/product/package name into comparable tokens.
 *
 * Digits are stripped from the end (`python3` -> `python`) but the token is
 * kept, so short names such as `xz` still match.
 *
 * @param {string} value
 * @returns {string[]}
 */
export function tokens(value) {
    return String(value || "")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, " ")
        .trim()
        .split(/\s+/)
        .filter(Boolean)
        .map((token) => token.replace(/[0-9]+$/, ""))
        .filter((token) => token.length >= 2 && !STOPWORDS.has(token));
}

/**
 * Whether two tokens are the same identity (`cpython` vs `python`).
 *
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function tokenMatches(a, b) {
    if (a === b) {
        return true;
    }
    const [short, long] = a.length <= b.length ? [a, b] : [b, a];
    return short.length >= 3 && long.endsWith(short);
}

/**
 * Compare two token sets.
 *
 * @param {string[]} left
 * @param {string[]} right
 * @returns {"equal"|"overlap"|"none"}
 */
export function tokenRelation(left, right) {
    const l = new Set(left);
    const r = new Set(right);
    if (l.size === 0 || r.size === 0) {
        return "none";
    }
    let matchedLeft = 0;
    for (const token of l) {
        if ([...r].some((other) => tokenMatches(token, other))) {
            matchedLeft += 1;
        }
    }
    let matchedRight = 0;
    for (const token of r) {
        if ([...l].some((other) => tokenMatches(token, other))) {
            matchedRight += 1;
        }
    }
    if (matchedLeft === 0) {
        return "none";
    }
    if (matchedLeft === l.size && matchedRight === r.size) {
        return "equal";
    }
    return "overlap";
}

/**
 * Whether every token of `wanted` can be found in `available`.
 *
 * @param {string[]} wanted
 * @param {string[]} available
 * @returns {boolean}
 */
export function containsTokens(wanted, available) {
    if (wanted.length === 0) {
        return false;
    }
    return wanted.every((token) =>
        available.some((other) => tokenMatches(token, other)),
    );
}

/**
 * Product names CVE records use for a package under another name.
 *
 * `linux` is reported as "kernel" or "Linux kernel"; `glibc` as "GNU C
 * Library". Expanding the package side keeps these real matches alive.
 */
const PACKAGE_ALIASES = {
    glibc: ["libc"],
    libc: ["glibc"],
    linux: ["kernel"],
    kernel: ["linux"],
    libupnp: ["pupnp"],
    openssl: ["libssl"],
    pupnp: ["libupnp"],
};

/**
 * Language bindings whose package version belongs to the binding, not to the
 * C library named in the CVE. For these, compare the C library version the
 * binding actually links against. Add entries here when a binding package
 * collides with a C library CPE.
 *
 * `ecosystems` identifies the origin packages that use the binding; the
 * version fallback (Hackage zlib is 0.x, the C library is 1.x) covers the
 * cases where the closure walk does not keep the language tool's name.
 */
const LIBRARY_BINDINGS = {
    zlib: { library: "zlib", ecosystems: ["haskell"] },
};

/**
 * Known package-name collisions: two unrelated projects use the same name.
 * The entry describes the CVE's side, so a matching finding for Nixpkgs'
 * package is suppressed. `ecosystem`/`ecosystems`, `excludeEcosystems` and
 * `major` narrow it when another project with the same name exists in another
 * ecosystem or version line.
 */
const PACKAGE_COLLISIONS = {
    bolt: { vendor: "puppet", product: "bolt", major: 0 },
    dash: {
        product: "dash",
        companions: ["dash-core-components", "dash-html-components"],
        major: 0,
    },
    filelock: {
        vendor: "tox-dev",
        product: "filelock",
        excludeEcosystems: ["python"],
    },
    go: { vendor: "ecies", product: "go" },
    regex: { ecosystem: "haskell", vendor: "rust-lang", product: "regex" },
    snappy: {
        vendor: "knplabs",
        product: "snappy",
        excludeEcosystems: ["php"],
    },
    tar: { ecosystem: "haskell", vendor: "gnu", product: "tar" },
    zlib: {
        vendor: "ruby",
        product: "zlib",
        excludeEcosystems: ["ruby"],
    },
};

/**
 * Upstream fixed versions for CVEs whose records contain only distribution
 * versions and no generic upstream range. This is a temporary curated filter:
 * remove an entry once the advisory data (or the Nixpkgs tracker) carries the
 * upstream fixed version. Keyed by `<CVE>|<package>`.
 */
const UPSTREAM_FIX_VERSIONS = {
    "CVE-2026-13757|p11-kit": "0.26.3",
};

/**
 * Vendors whose CVE products are modules of a content management system. A
 * generic module name (`Diff`, `Token`, `Views`) can collide with a package
 * from a completely different ecosystem; see the identity rule in
 * verdictFor().
 */
const CMS_VENDORS = new Set([
    "craftcms",
    "concretecms",
    "drupal",
    "joomla",
    "moodle",
    "silverstripe",
    "typo3",
    "wordpress",
]);

/**
 * Linux distribution vendors. Their CVEs describe a component *as shipped in
 * the distribution*, so a product mismatch with the component name proves
 * nothing: keep the finding for review instead of suppressing it.
 */
const DISTRIBUTIONS = new Set([
    "almalinux",
    "alpine",
    "amazon",
    "arch",
    "centos",
    "canonical",
    "debian",
    "fedora",
    "gentoo",
    "oracle",
    "redhat",
    "rocky",
    "suse",
    "ubuntu",
]);

/**
 * Platform vendors whose CVEs describe a component *inside* their operating
 * system (`Apple: macOS`, `Google: Android`). Same treatment as distributions.
 */
const PLATFORMS = new Set(["apple", "google", "microsoft", "nvidia"]);

/**
 * Expand package tokens with their aliases.
 *
 * @param {string} value
 * @returns {string[]}
 */
export function packageTokensOf(value) {
    const base = tokens(value);
    const expanded = [...base];
    for (const token of base) {
        for (const alias of PACKAGE_ALIASES[token] ?? []) {
            if (!expanded.includes(alias)) {
                expanded.push(alias);
            }
        }
    }
    return expanded;
}

/**
 * Whether a vendor ships components inside its own distribution or platform.
 *
 * @param {string|null} vendor
 * @returns {boolean}
 */
export function isScopedVendor(vendor) {
    const joined = tokens(vendor || "").join("");
    return [...DISTRIBUTIONS, ...PLATFORMS].some(
        (name) => joined === name || joined.startsWith(name),
    );
}

/**
 * Whether the vendor publishes CMS modules (Drupal, WordPress, …).
 *
 * @param {string|null} vendor
 * @returns {boolean}
 */
export function isCmsVendor(vendor) {
    const joined = tokens(vendor || "").join("");
    return [...CMS_VENDORS].some(
        (name) => joined === name || joined.startsWith(name),
    );
}

/** @param {unknown} value */
function stringOf(value) {
    return value === null || value === undefined ? "" : String(value);
}

/** @param {unknown} value */
function cleanIdentity(value) {
    const text = String(value ?? "").trim();
    if (text === "" || /^(n\/?a|unknown|\*|-)$/i.test(text)) {
        return null;
    }
    return text;
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

/**
 * Parse a dotted numeric version, optionally with a common pre-release
 * marker such as `1.8.2rc1`. Unknown suffixes such as OpenSSH's `p1` stay
 * uncomparable. The `prerelease` property is omitted when there is none so
 * plain versions keep their original shape.
 *
 * @param {unknown} value
 * @returns {{components: number[], prerelease?: string}|null}
 */
export function parseVersion(value) {
    const text = String(value ?? "").trim();
    const match = /^(\d+(?:\.\d+)*)(?:[._-]?(alpha|beta|pre|preview|rc)(\d*))?$/i
        .exec(text);
    if (!match) {
        return null;
    }
    const version = { components: match[1].split(".").map(Number) };
    if (match[2]) {
        version.prerelease = `${match[2].toLowerCase()}${match[3] || ""}`;
    }
    return version;
}

/**
 * Order two pre-release markers. A final release sorts after its own
 * pre-releases; the named stages follow the usual alpha < beta < pre < rc
 * order.
 */
function comparePrereleases(left, right) {
    if (!left && !right) {
        return 0;
    }
    if (!left) {
        return 1;
    }
    if (!right) {
        return -1;
    }
    const stages = { alpha: 1, beta: 2, pre: 3, preview: 4, rc: 5 };
    const parse = (value) => {
        const match = /^(alpha|beta|pre|preview|rc)(\d*)$/.exec(value);
        return match
            ? {
                rank: stages[match[1]],
                number: match[2] ? Number(match[2]) : 0,
            }
            : { rank: Number.MAX_SAFE_INTEGER, number: 0 };
    };
    const a = parse(left);
    const b = parse(right);
    if (a.rank !== b.rank) {
        return a.rank < b.rank ? -1 : 1;
    }
    if (a.number !== b.number) {
        return a.number < b.number ? -1 : 1;
    }
    return 0;
}

/**
 * Compare two parsed versions.
 *
 * @param {{components: number[], prerelease?: string}} left
 * @param {{components: number[], prerelease?: string}} right
 * @returns {number}
 */
export function compareVersions(left, right) {
    const length = Math.max(left.components.length, right.components.length);
    for (let index = 0; index < length; ++index) {
        const a = left.components[index] ?? 0;
        const b = right.components[index] ?? 0;
        if (a !== b) {
            return a < b ? -1 : 1;
        }
    }
    return comparePrereleases(left.prerelease, right.prerelease);
}

const TRACKER_REVISION_RE = /^(\d+(?:\.\d+)*)-(\d+)$/;
const TRACKER_OPENSSH_RE = /^(\d+(?:\.\d+)*)p(\d+)$/i;

/**
 * Parse a version for tracker staleness checks. Unlike parseVersion(), this
 * accepts the Nixpkgs package revision suffix (glibc `2.44-79`) and the
 * OpenSSH patch level (`10.6p2`). It deliberately stays out of CVE range
 * comparisons: the suffix is a packaging/rebuild marker, not an upstream
 * version bound.
 *
 * @param {unknown} value
 * @returns {{components: number[], prerelease: string, suffixKind: string, suffixNumber: number}|null}
 */
export function parseTrackerVersion(value) {
    const strict = parseVersion(value);
    if (strict) {
        return {
            components: strict.components,
            prerelease: strict.prerelease ?? "",
            suffixKind: "",
            suffixNumber: 0,
        };
    }
    const text = String(value ?? "").trim();
    const revision = TRACKER_REVISION_RE.exec(text);
    if (revision) {
        return {
            components: revision[1].split(".").map(Number),
            prerelease: "",
            suffixKind: "revision",
            suffixNumber: Number(revision[2]),
        };
    }
    const openssh = TRACKER_OPENSSH_RE.exec(text);
    if (openssh) {
        return {
            components: openssh[1].split(".").map(Number),
            prerelease: "",
            suffixKind: "patch",
            suffixNumber: Number(openssh[2]),
        };
    }
    return null;
}

/**
 * Compare two tracker versions. A final release sorts after its pre-release,
 * and a packaging suffix (Nixpkgs revision or OpenSSH patch level) sorts after
 * the plain release. This is used for stale-tracker decisions, not for CVE
 * affected-version gates.
 *
 * @param {{components: number[], prerelease?: string, suffixKind?: string, suffixNumber?: number}} left
 * @param {{components: number[], prerelease?: string, suffixKind?: string, suffixNumber?: number}} right
 * @returns {number}
 */
export function compareTrackerVersions(left, right) {
    const length = Math.max(left.components.length, right.components.length);
    for (let index = 0; index < length; ++index) {
        const a = left.components[index] ?? 0;
        const b = right.components[index] ?? 0;
        if (a !== b) {
            return a < b ? -1 : 1;
        }
    }
    const rank = (version) => (
        version.prerelease ? 0 : (version.suffixKind ? 2 : 1)
    );
    const leftRank = rank(left);
    const rightRank = rank(right);
    if (leftRank !== rightRank) {
        return leftRank < rightRank ? -1 : 1;
    }
    if (leftRank === 0) {
        return comparePrereleases(left.prerelease, right.prerelease);
    }
    if (leftRank === 2) {
        if (left.suffixKind !== right.suffixKind) {
            return left.suffixKind < right.suffixKind ? -1 : 1;
        }
        if ((left.suffixNumber ?? 0) !== (right.suffixNumber ?? 0)) {
            return (left.suffixNumber ?? 0) < (right.suffixNumber ?? 0) ? -1 : 1;
        }
    }
    return 0;
}

/**
 * Names of the packages that pulled a finding into the closure.
 *
 * @param {any} finding
 * @returns {string[]}
 */
function originNamesOf(finding) {
    const origins = finding?.origins ?? {};
    const names = [];
    for (const value of origins.introduced_by ?? []) {
        names.push(String(value));
    }
    for (const value of origins.chain ?? []) {
        names.push(String(value));
    }
    return names;
}

const HASKELL_ORIGIN_RE = /(^|-)haskell-language-server(-|$)|(^|-)ghc(-|$)/;

/**
 * Whether the finding is the language binding, not the C library itself.
 *
 * @param {any} finding
 * @param {{library: string, ecosystems?: string[]}} binding
 * @returns {boolean}
 */
function isLanguageBinding(finding, binding) {
    if (!finding || !binding) {
        return false;
    }
    if (stringOf(finding.package) !== binding.library) {
        return false;
    }
    if (!(binding.ecosystems ?? []).includes("haskell")) {
        return false;
    }
    if (originNamesOf(finding).some((name) => HASKELL_ORIGIN_RE.test(name))) {
        return true;
    }
    // Hackage's zlib uses the 0.x line while the C library uses 1.x. Keep
    // this fallback for closures where the Haskell tool is not the origin.
    return binding.library === "zlib"
        && /^0\./.test(stringOf(finding.version));
}

/**
 * The binding table entry for this finding and CVE product, if any.
 *
 * @param {any} finding
 * @param {AffectedProduct|undefined} product
 * @returns {{library: string, ecosystems?: string[]}|null}
 */
function bindingFor(finding, product) {
    const binding = LIBRARY_BINDINGS[stringOf(finding?.package)];
    if (!binding || !product) {
        return null;
    }
    if (tokens(product.product).join("") !== binding.library) {
        return null;
    }
    const vendor = tokens(product.vendor).join("");
    if (vendor.length > 0 && vendor !== binding.library) {
        return null;
    }
    return isLanguageBinding(finding, binding) ? binding : null;
}

const STORE_PATH_RE = /^\/nix\/store\/[a-z0-9]{32}-(.+?)-([0-9][^/]*)$/;
const PLAIN_VERSION_RE = /^[0-9]+(?:\.[0-9]+)*$/;
const libraryVersionCache = new Map();

/** Store paths attached to a finding by the backend's origin pass. */
function storePathsOf(finding) {
    return Array.isArray(finding?.origins?.store_paths)
        ? finding.origins.store_paths
        : [];
}

/**
 * The C library version a binding links against, read from the direct
 * references of the finding's store paths (for example Hackage zlib 0.7.1.1
 * references zlib 1.3.2). Returns "" when it cannot be resolved.
 *
 * @param {any} finding
 * @param {string} library
 * @returns {string}
 */
export function linkedLibraryVersion(finding, library) {
    for (const storePath of storePathsOf(finding)) {
        const key = `${library}|${storePath}`;
        if (libraryVersionCache.has(key)) {
            const cached = libraryVersionCache.get(key);
            if (cached.length > 0) {
                return cached;
            }
            continue;
        }
        if (!existsSync(storePath)) {
            libraryVersionCache.set(key, "");
            continue;
        }
        let output = "";
        try {
            output = execFileSync(process.env.SENTINEL_NIX_STORE || "nix-store",
                ["-q", "--references", storePath], {
                    encoding: "utf8",
                    timeout: 5000,
                    maxBuffer: 4 * 1024 * 1024,
                });
        } catch (error) {
            libraryVersionCache.set(key, "");
            continue;
        }
        const versions = [];
        for (const line of output.split("\n")) {
            const ref = line.trim();
            if (ref.length === 0 || ref === storePath) {
                continue;
            }
            const match = STORE_PATH_RE.exec(ref);
            if (!match || match[1] !== library) {
                continue;
            }
            if (!PLAIN_VERSION_RE.test(match[2])) {
                continue;
            }
            versions.push(match[2]);
        }
        let selected = "";
        for (const version of versions) {
            const parsed = parseVersion(version);
            const current = selected.length > 0 ? parseVersion(selected) : null;
            if (selected.length === 0
                    || (parsed && current && compareVersions(parsed, current) > 0)) {
                selected = version;
            }
        }
        libraryVersionCache.set(key, selected);
        if (selected.length > 0) {
            return selected;
        }
    }
    return "";
}

const ECOSYSTEM_ORIGINS = [
    {
        ecosystem: "haskell",
        pattern: /(^|-)haskell-language-server(-|$)|(^|-)ghc(-|$)/,
    },
    {
        ecosystem: "php",
        pattern: /(^|-)(craftcms|concretecms|drupal|joomla|moodle|silverstripe|typo3|wordpress|php)(-|$)/,
    },
    {
        ecosystem: "python",
        pattern: /(^|-)python[0-9.]*(-|$)/,
    },
    {
        ecosystem: "ruby",
        pattern: /(^|-)ruby[0-9.]*(-|$)/,
    },
    {
        ecosystem: "node",
        pattern: /(^|-)node(js)?(-|$)/,
    },
];

/** Ecosystem inferred from a package's store path directory layout. */
function storeEcosystem(storePath) {
    if (existsSync(path.join(storePath, "share", "php"))) {
        return "php";
    }
    const lib = path.join(storePath, "lib");
    if (!existsSync(lib)) {
        return "";
    }
    let entries = [];
    try {
        entries = readdirSync(lib);
    } catch (error) {
        return "";
    }
    if (entries.some((name) => /^ghc-/.test(name))) {
        return "haskell";
    }
    if (entries.some((name) => /^python/.test(name))) {
        return "python";
    }
    if (entries.includes("php") || entries.includes("drupal")) {
        return "php";
    }
    if (entries.includes("ruby")) {
        return "ruby";
    }
    if (entries.includes("node_modules")) {
        return "node";
    }
    return "";
}

/**
 * The package's ecosystem, from the origin names first and the store path
 * layout second. Returns "" when it cannot be determined.
 *
 * @param {any} finding
 * @returns {string}
 */
export function packageEcosystem(finding) {
    for (const name of originNamesOf(finding)) {
        for (const candidate of ECOSYSTEM_ORIGINS) {
            if (candidate.pattern.test(name)) {
                return candidate.ecosystem;
            }
        }
    }
    for (const storePath of storePathsOf(finding)) {
        const ecosystem = storeEcosystem(storePath);
        if (ecosystem.length > 0) {
            return ecosystem;
        }
    }
    return "";
}

/**
 * The ecosystem with an optional test/integration resolver applied.
 *
 * @param {any} finding
 * @param {{resolvePackageEcosystem?: (finding: any) => string}} [options]
 * @returns {string}
 */
function ecosystemOf(finding, options = {}) {
    try {
        return String(options.resolvePackageEcosystem
            ? (options.resolvePackageEcosystem(finding) ?? "")
            : packageEcosystem(finding));
    } catch (error) {
        return "";
    }
}

/** Whether this finding is a known package-name collision. */
function packageCollision(finding, product, products, options) {
    const collision = PACKAGE_COLLISIONS[stringOf(finding?.package)];
    if (!collision) {
        return false;
    }
    const ecosystem = (collision.ecosystem !== undefined
        || collision.ecosystems
        || collision.excludeEcosystems)
        ? ecosystemOf(finding, options) : "";
    if (collision.ecosystem !== undefined
            && ecosystem !== collision.ecosystem) {
        return false;
    }
    if (Array.isArray(collision.ecosystems)
            && !collision.ecosystems.includes(ecosystem)) {
        return false;
    }
    if (Array.isArray(collision.excludeEcosystems)
            && collision.excludeEcosystems.includes(ecosystem)) {
        return false;
    }
    if (collision.major !== undefined) {
        const version = parseVersion(finding?.version);
        if (!version || version.components[0] !== collision.major) {
            return false;
        }
    }
    if (collision.vendor
            && !containsTokens(tokens(collision.vendor),
                tokens(product?.vendor || ""))) {
        return false;
    }
    if (!containsTokens(tokens(collision.product),
            tokens(product?.product || ""))) {
        return false;
    }
    if (Array.isArray(collision.companions) && collision.companions.length > 0) {
        const found = collision.companions.some((name) =>
            (products || []).some((entry) =>
                containsTokens(tokens(name), tokens(entry?.product || ""))));
        if (!found) {
            return false;
        }
    }
    return true;
}

/**
 * @typedef {object} VersionRange
 * @property {string|null} exact
 * @property {string|null} startIncluding
 * @property {string|null} startExcluding
 * @property {string|null} endIncluding
 * @property {string|null} endExcluding
 */

/**
 * Turn CVE 5.0 `versions[]` entries into comparable ranges.
 *
 * Entries whose `version` names a product ("Fidelis Network 9.4") are skipped:
 * they carry no comparable bound.
 *
 * @param {Array<Record<string, unknown>>} versions
 * @returns {VersionRange[]}
 */
export function parseRanges(versions) {
    const ranges = [];
    for (const entry of versions || []) {
        if (entry.status && entry.status !== "affected") {
            continue;
        }
        /** @type {VersionRange} */
        const range = {
            exact: null,
            startIncluding: null,
            startExcluding: null,
            endIncluding: null,
            endExcluding: null,
        };
        const rawVersion = cleanIdentity(entry.version);
        const constraint = /^(<=|>=|=<|=>|==|=|<|>)\s*(.+)$/.exec(rawVersion || "");
        const operator = constraint
            ? ({ "=<": "<=", "=>": ">=" }[constraint[1]] || constraint[1])
            : "";
        const version = constraint ? cleanIdentity(constraint[2]) : rawVersion;
        if (cleanIdentity(entry.lessThan)) {
            range.endExcluding = String(entry.lessThan).trim();
        }
        if (cleanIdentity(entry.lessThanOrEqual)) {
            range.endIncluding = String(entry.lessThanOrEqual).trim();
        }
        if (cleanIdentity(entry.versionStartIncluding)) {
            range.startIncluding = String(entry.versionStartIncluding).trim();
        }
        if (cleanIdentity(entry.versionStartExcluding)) {
            range.startExcluding = String(entry.versionStartExcluding).trim();
        }
        if (version && parseVersion(version)) {
            if (operator === "<") {
                range.endExcluding = range.endExcluding ?? version;
            } else if (operator === "<=") {
                range.endIncluding = range.endIncluding ?? version;
            } else if (operator === ">") {
                range.startExcluding = range.startExcluding ?? version;
            } else if (operator === ">=") {
                range.startIncluding = range.startIncluding ?? version;
            } else if (operator === "=" || operator === "==") {
                if (
                    !range.startIncluding &&
                    !range.startExcluding &&
                    !range.endIncluding &&
                    !range.endExcluding
                ) {
                    range.exact = version;
                }
            } else if (
                range.startIncluding ||
                range.startExcluding ||
                range.endIncluding ||
                range.endExcluding
            ) {
                // CVE 5.0 pairs `version` with `lessThan`/`lessThanOrEqual` to
                // describe a range; `version` alone is a single affected version.
                range.startIncluding = range.startIncluding ?? version;
            } else {
                range.exact = version;
            }
        }
        if (
            range.exact ||
            range.startIncluding ||
            range.startExcluding ||
            range.endIncluding ||
            range.endExcluding
        ) {
            ranges.push(range);
        }
    }
    return ranges;
}

/**
 * Whether two versions look like they belong to the same numbering scheme.
 *
 * `3.2.2.0` and `20150422` are both "numeric", but comparing them is
 * meaningless: one is a release number, the other a date. Components of
 * 10000 or more only occur in date-like or build-number schemes.
 *
 * @param {{components: number[]}} left
 * @param {{components: number[]}} right
 * @returns {boolean}
 */
export function plausibleScheme(left, right) {
    const max = (version) => Math.max(...version.components);
    return max(left) >= 10000 === max(right) >= 10000;
}

/**
 * Decide whether an installed version falls inside one range.
 *
 * @param {string} version
 * @param {VersionRange} range
 * @returns {"affected"|"not-affected"|"unknown"}
 */
export function evaluateRange(version, range) {
    const installed = parseVersion(version);
    if (!installed) {
        return "unknown";
    }
    const bounds = [
        ["startIncluding", range.startIncluding, (c) => c >= 0],
        ["startExcluding", range.startExcluding, (c) => c > 0],
        ["endIncluding", range.endIncluding, (c) => c <= 0],
        ["endExcluding", range.endExcluding, (c) => c < 0],
    ];
    if (range.exact !== null) {
        const exact = parseVersion(range.exact);
        if (!exact || !plausibleScheme(installed, exact)) {
            return "unknown";
        }
        return compareVersions(installed, exact) === 0
            ? "affected"
            : "not-affected";
    }
    let unknown = false;
    for (const [, bound, accept] of bounds) {
        if (!bound) {
            continue;
        }
        const parsed = parseVersion(bound);
        if (!parsed || !plausibleScheme(installed, parsed)) {
            unknown = true;
            continue;
        }
        if (!accept(compareVersions(installed, parsed))) {
            return "not-affected";
        }
    }
    return unknown ? "unknown" : "affected";
}

/**
 * Aggregate several affected ranges for one product.
 *
 * @param {string} version
 * @param {VersionRange[]} ranges
 * @returns {"affected"|"not-affected"|"unknown"|"no-ranges"}
 */
export function evaluateRanges(version, ranges) {
    if (!ranges || ranges.length === 0) {
        return "no-ranges";
    }
    let unknown = false;
    for (const range of ranges) {
        const result = evaluateRange(version, range);
        if (result === "affected") {
            return "affected";
        }
        if (result === "unknown") {
            unknown = true;
        }
    }
    return unknown ? "unknown" : "not-affected";
}

// ---------------------------------------------------------------------------
// CVE records
// ---------------------------------------------------------------------------

/**
 * @typedef {object} AffectedProduct
 * @property {string|null} vendor
 * @property {string|null} product
 * @property {VersionRange[]} ranges
 */

/**
 * @typedef {object} CveMetadata
 * @property {string} id
 * @property {AffectedProduct[]} products
 */

/**
 * Extract the parts of a CVE record the triage rules need.
 *
 * @param {any} record
 * @returns {CveMetadata}
 */
export function parseCve(record) {
    const containers = [];
    if (record?.containers?.cna) {
        containers.push(record.containers.cna);
    }
    for (const adp of record?.containers?.adp ?? []) {
        containers.push(adp);
    }
    /** @type {AffectedProduct[]} */
    const products = [];
    for (const container of containers) {
        for (const affected of container.affected ?? []) {
            const vendor = cleanIdentity(affected.vendor);
            // CVE 5.1 upstream entries often carry only packageName (for
            // example the GnuTLS record has no vendor/product for the
            // upstream range). Treat it as the product name.
            const product = cleanIdentity(affected.product || affected.packageName);
            if (!vendor && !product) {
                continue;
            }
            products.push({
                vendor,
                product,
                ranges: parseRanges(affected.versions ?? []),
            });
        }
    }
    return {
        id: String(record?.cveMetadata?.cveId ?? ""),
        products,
    };
}

/**
 * Path of a CVE record in the CVE List V5 repository.
 *
 * @param {string} cveId
 * @returns {string|null}
 */
export function cveListPath(cveId) {
    const match = /^CVE-(\d{4})-(\d{4,})$/.exec(cveId);
    if (!match) {
        return null;
    }
    const [, year, number] = match;
    const bucket = `${number.slice(0, Math.max(0, number.length - 3))}xxx`;
    return `cves/${year}/${bucket}/${cveId}.json`;
}

// ---------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------

/**
 * @typedef {"confirmed"|"unverified"|"suppressed"} Verdict
 */

/**
 * @typedef {object} VerdictResult
 * @property {Verdict} verdict
 * @property {string[]} reasons
 * @property {string|null} vendor
 * @property {string|null} product
 * @property {"equal"|"overlap"|"none"|null} identity
 */

/**
 * Pick the affected product that best describes the package.
 *
 * @param {AffectedProduct[]} products
 * @param {string[]} packageTokens
 */
export function bestProduct(products, packageTokens) {
    /** @type {{product: AffectedProduct, relation: "equal"|"overlap"|"none", vendorMatch: boolean, score: number}} */
    let best = {
        product: products[0],
        relation: "none",
        vendorMatch: false,
        score: -1,
    };
    for (const product of products) {
        const relation = tokenRelation(
            packageTokens,
            tokens(product.product || ""),
        );
        const vendorMatch = containsTokens(
            tokens(product.vendor || ""),
            packageTokens,
        );
        const score =
            (relation === "equal" ? 2 : relation === "overlap" ? 1 : 0) +
            (vendorMatch ? 1 : 0);
        if (score > best.score) {
            best = { product, relation, vendorMatch, score };
        }
    }
    return best;
}

// ---------------------------------------------------------------------------
// Manual dismissals
// ---------------------------------------------------------------------------

/**
 * Parse the ignore list. Entries match a CVE and a package, not a version: the
 * point is to retire a product-name collision that no rule can resolve.
 *
 * Accepts a bare array or `{ "entries": [...] }`; each entry is
 * `{ "cve": "...", "package": "...", "reason": "..." }`.
 */
export function parseIgnoreText(text) {
    if (typeof text !== "string" || text.trim().length === 0) {
        return { ok: false };
    }
    let raw = null;
    try {
        raw = JSON.parse(text);
    } catch (error) {
        return { ok: false };
    }
    const entries = Array.isArray(raw)
        ? raw
        : (raw && Array.isArray(raw.entries)
            ? raw.entries
            : (raw && Array.isArray(raw.ignored) ? raw.ignored : null));
    if (!entries) {
        return { ok: false };
    }
    const byPair = {};
    let count = 0;
    for (let i = 0; i < entries.length; ++i) {
        const entry = entries[i];
        if (!entry || typeof entry !== "object") {
            continue;
        }
        const cve = stringOf(entry.cve || entry.id);
        const packageName = stringOf(entry.package);
        if (cve.length === 0 || packageName.length === 0) {
            continue;
        }
        byPair[`${cve}|${packageName}`] = {
            reason: stringOf(entry.reason),
        };
        count += 1;
    }
    return { ok: true, byPair: byPair, count: count };
}

/** The ignore entry for a finding, if that CVE and package were dismissed. */
export function ignoreEntryOf(finding, ignore) {
    if (!finding || !ignore || !ignore.byPair) {
        return null;
    }
    return ignore.byPair[`${stringOf(finding.id)}|${stringOf(finding.package)}`] ?? null;
}

/**
 * Whether the tracker's installed-channel fix covers the installed version.
 * The backend computes fix_state against the system channel; only a `fixed`
 * state with a comparable fix version on that channel counts. A fix that is
 * only on another branch (for example release-26.05) does not cover it.
 *
 * @param {any} tracker
 * @param {string} installed
 * @returns {boolean}
 */
function trackerFixApplies(tracker, installed) {
    if (tracker?.fix_state !== "fixed") {
        return false;
    }
    const fixed = parseVersion(stringOf(tracker.fix_version));
    const current = parseVersion(stringOf(installed));
    if (!fixed || !current || !plausibleScheme(current, fixed)) {
        return false;
    }
    const channel = stringOf(tracker.system_channel);
    const branch = stringOf(tracker.fix_branch);
    if (channel.length > 0 && branch.length > 0 && channel !== branch) {
        return false;
    }
    return compareVersions(current, fixed) >= 0;
}

/**
 * Whether a curated upstream fixed version covers the installed package.
 * Used only when the CVE record lacks a comparable upstream range; the key
 * includes both the CVE and the package so a same-name project is not
 * suppressed by accident.
 */
function upstreamFixApplies(finding) {
    const fixed = parseVersion(
        UPSTREAM_FIX_VERSIONS[
            `${stringOf(finding?.id)}|${stringOf(finding?.package)}`
        ] ?? "",
    );
    const installed = parseVersion(stringOf(finding?.version));
    return !!fixed && !!installed
        && plausibleScheme(installed, fixed)
        && compareVersions(installed, fixed) >= 0;
}

/**
 * Whether the tracker's master verdict predates a closed security issue and
 * the installed package. A closed issue plus a newer installed package means
 * the tracker's cached master verdict is stale, not evidence against the
 * installed package. This comparison understands Nixpkgs revision suffixes
 * (glibc `2.44-79`) and OpenSSH patch levels (`10.6p2`).
 */
function staleTrackerMaster(finding, tracker) {
    if (tracker?.issue_state !== "closed") {
        return false;
    }
    const installed = parseTrackerVersion(finding?.version);
    const master = parseTrackerVersion(tracker?.master_version);
    return !!installed && !!master
        && compareTrackerVersions(installed, master) > 0;
}

/**
 * Classify a single finding.
 *
 * @param {any} finding
 * @param {CveMetadata|null} cve
 * @param {{osv?: boolean, ignore?: object|null,
 *   resolveLibraryVersion?: (finding: any, library: string) => string,
 *   resolvePackageEcosystem?: (finding: any) => string}} [options]
 * @returns {VerdictResult}
 */
export function verdictFor(finding, cve, options = {}) {
    const tracker = finding?.tracker ?? {};
    const trackerConfirmed = tracker.status === "published"
        || tracker.status === "accepted";
    const result = (verdict, reasons, extra = {}) => ({
        verdict,
        reasons,
        vendor: extra.vendor ?? null,
        product: extra.product ?? null,
        identity: extra.identity ?? null,
    });
    // A tracker confirmation is still subject to the fix state: an issue can
    // be published while the installed channel already carries the fix.
    const trackerView = (extra = {}) => (
        trackerFixApplies(tracker, finding?.version ?? "")
            ? result("suppressed", ["tracker-fixed"], extra)
            : (staleTrackerMaster(finding, tracker)
                ? result("suppressed", ["tracker-stale"], extra)
                : result("confirmed", [`tracker-${tracker.status}`], extra))
    );

    // 1. A rejected tracker match or an explicitly unaffected master verdict.
    // A master-only fix does not clear the finding for this system: when
    // branch fix data is present, let the fix state and channel decide below.
    if (tracker.status === "rejected") {
        return result("suppressed", ["tracker-rejected"]);
    }
    if (!trackerConfirmed && tracker.master_status === "unaffected"
            && !tracker.fix_state) {
        return result("suppressed", ["tracker-unaffected"]);
    }

    // 2. A manual dismissal retires anything the tracker has not confirmed.
    if (!trackerConfirmed && ignoreEntryOf(finding, options.ignore)) {
        return result("suppressed", ["manual-ignore"]);
    }

    // 3. Advisories from the package's own ecosystem (OSV) are identity-exact.
    if (options.osv) {
        return result("confirmed", ["osv-advisory"]);
    }

    // 3b. The tracker can know the CVE only for a different package variant
    // (for example openssh_gssapi while the finding is plain openssh). Never
    // turn a missing package match into a confirmed finding.
    const applicability = stringOf(tracker.applicability);
    if (applicability === "not-applicable") {
        return result("suppressed", ["package-not-applicable"]);
    }
    if (applicability === "unknown") {
        return result("unverified", ["package-applicability-unknown"]);
    }
    if (applicability.length === 0
            && tracker.status === "published"
            && tracker.matched_package === null
            && Array.isArray(tracker.suggestion_packages)
            && tracker.suggestion_packages.length > 0
            && tracker.suggestion_packages.indexOf(String(finding?.package ?? "")) < 0) {
        // Old status cache without applicability: be conservative.
        return result("unverified", ["package-applicability-unknown"]);
    }

    // 3c. Some CVEs carry only distribution-specific fixed builds, so the
    // CVE record has no comparable upstream range. Use the curated table until
    // that fixed version is available upstream.
    if (upstreamFixApplies(finding)) {
        return result("suppressed", ["version-not-affected"]);
    }

    // 4. Without CVE data the tracker's confirmation is the only evidence; its
    // fix state still decides whether the installed version is covered.
    if (!cve || cve.products.length === 0) {
        if (trackerConfirmed) {
            return trackerView();
        }
        return result("unverified", [cve ? "no-affected-data" : "no-cve-data"]);
    }

    const packageTokens = packageTokensOf(finding?.package ?? "");
    if (packageTokens.length === 0) {
        if (trackerConfirmed) {
            return trackerView();
        }
        return result("unverified", ["unidentified-package"]);
    }

    const best = bestProduct(cve.products, packageTokens);
    const identity = {
        vendor: best.product.vendor,
        product: best.product.product,
        identity: best.relation,
    };

    // 4b. Known package-name collisions. Hackage tar is not GNU Tar, the
    // Thunderbolt daemon is not Puppet Bolt and the POSIX shell is not
    // Plotly Dash.
    if (packageCollision(finding, best.product, cve.products, options)) {
        return result("suppressed", ["identity-mismatch"], identity);
    }

    // 5. Identity gate. A tracker confirmation is a human/tracker decision
    // about identity, so it skips this gate; its version is checked below.
    if (!trackerConfirmed) {
        if (best.relation === "none" && !best.vendorMatch) {
            if (isScopedVendor(best.product.vendor)) {
                return result("unverified", ["vendor-scoped-cve"], identity);
            }
            return result("suppressed", ["identity-mismatch"], identity);
        }
        if (best.relation === "overlap" && !best.vendorMatch) {
            return result("unverified", ["product-only-match"], identity);
        }
        if (best.relation === "none" && best.vendorMatch) {
            return result("unverified", ["product-mismatch"], identity);
        }
    }

    // 6. CMS module names: a generic product name from a CMS vendor can
    // collide with a package from another ecosystem. A known non-PHP package
    // is provably unrelated; an unknown or PHP package stays for review.
    if (best.relation === "equal" && !best.vendorMatch
            && isCmsVendor(best.product.vendor)) {
        const ecosystem = ecosystemOf(finding, options);
        if (ecosystem.length > 0 && ecosystem !== "php") {
            return result("suppressed", ["ecosystem-mismatch"], identity);
        }
        return result("unverified", ["cms-module-cve"], identity);
    }

    // 7. Language bindings: the package version belongs to the binding, not
    // to the C library in the CVE. Compare the library version the binding
    // actually links against (from the store path references).
    const binding = bindingFor(finding, best.product);
    if (binding) {
        let linked = "";
        try {
            linked = String(options.resolveLibraryVersion
                ? (options.resolveLibraryVersion(finding, binding.library) ?? "")
                : linkedLibraryVersion(finding, binding.library));
        } catch (error) {
            linked = "";
        }
        if (linked.length === 0) {
            return result("unverified", ["binding-version-unknown"], identity);
        }
        const linkedResult = evaluateRanges(linked, best.product.ranges);
        if (linkedResult === "not-affected") {
            return result("suppressed", ["binding-library-unaffected"], identity);
        }
        if (linkedResult === "affected") {
            return result("confirmed", ["binding-library-in-range"], identity);
        }
        return result("unverified", ["binding-version-incomparable"], identity);
    }

    // 8. Tracker confirmation: the issue proves identity, but the installed
    // version and the channel fix state decide whether it is still affected.
    if (trackerConfirmed) {
        if (trackerFixApplies(tracker, finding?.version ?? "")) {
            return result("suppressed", ["tracker-fixed"], identity);
        }
        const versionResult = evaluateRanges(finding?.version ?? "",
            best.product.ranges);
        if (versionResult === "not-affected") {
            if (tracker.master_status === "affected"
                    && !staleTrackerMaster(finding, tracker)) {
                return result("unverified", ["version-conflict-with-tracker"],
                    identity);
            }
            return result("suppressed", ["version-not-affected"], identity);
        }
        if (staleTrackerMaster(finding, tracker)) {
            return result("suppressed", ["tracker-stale"], identity);
        }
        // Affected, unknown or no ranges: the tracker is the strongest
        // evidence; a fixed version was already cleared above.
        return result("confirmed", [`tracker-${tracker.status}`], identity);
    }

    // 9. Version gate.
    const versionResult = evaluateRanges(finding?.version ?? "", best.product.ranges);
    if (versionResult === "affected") {
        return result("confirmed", ["version-in-range"], identity);
    }
    if (versionResult === "not-affected") {
        if (tracker.master_status === "affected"
                && !staleTrackerMaster(finding, tracker)) {
            return result("unverified", ["version-conflict-with-tracker"], identity);
        }
        return result("suppressed", ["version-not-affected"], identity);
    }
    if (versionResult === "unknown") {
        return result("unverified", ["version-incomparable"], identity);
    }
    return result("unverified", ["no-version-range"], identity);
}

/**
 * Write the verdicts into the findings of a status document, so the applet
 * needs only status.json (no sidecar report).
 *
 * @param {any} status
 * @param {Array<{id: string, package: string, version: string, verdict: string, reasons: string[]}>} results
 * @returns {number} findings updated
 */
export function embedVerdicts(status, results) {
    const byKey = new Map();
    for (const result of results) {
        byKey.set(`${result.id}|${result.package}|${result.version}`, result);
    }
    const findings = Array.isArray(status?.vulnerabilities)
        ? status.vulnerabilities
        : (Array.isArray(status?.top) ? status.top : []);
    let updated = 0;
    for (const finding of findings) {
        const result = byKey.get(
            `${finding.id}|${finding.package}|${finding.version}`);
        if (!result) {
            continue;
        }
        finding.verdict = result.verdict;
        finding.verdict_reasons = result.reasons ?? [];
        if (result.vendor) {
            finding.verdict_vendor = result.vendor;
        } else {
            delete finding.verdict_vendor;
        }
        if (result.product) {
            finding.verdict_product = result.product;
        } else {
            delete finding.verdict_product;
        }
        updated += 1;
    }
    return updated;
}

/**
 * Count verdicts and reasons.
 *
 * @param {Array<{verdict: Verdict, reasons: string[]}>} results
 * @returns {{totals: Record<string, number>, reasons: Record<string, number>}}
 */
export function summarize(results) {
    const totals = { confirmed: 0, unverified: 0, suppressed: 0 };
    /** @type {Record<string, number>} */
    const reasons = {};
    for (const result of results) {
        totals[result.verdict] += 1;
        for (const reason of result.reasons) {
            reasons[reason] = (reasons[reason] ?? 0) + 1;
        }
    }
    return { totals, reasons };
}

// ---------------------------------------------------------------------------
// I/O
// ---------------------------------------------------------------------------

/**
 * Read a status file, tolerating the legacy `top` key.
 *
 * @param {string} file
 */
export function statusFromRaw(parsed) {
    const findings = parsed.vulnerabilities ?? parsed.top ?? [];
    return {
        schemaVersion: parsed.schema_version ?? 0,
        scannedAt: parsed.scanned_at ?? null,
        tracker: parsed.tracker ?? null,
        findings,
    };
}

export async function readStatus(file) {
    return statusFromRaw(JSON.parse(await readFile(file, "utf8")));
}

/**
 * Read the evidence file. Optional: the tool works from the status file alone.
 *
 * @param {string|null} file
 * @returns {Promise<Map<string, any>>}
 */
export async function readEvidence(file) {
    if (!file || !existsSync(file)) {
        return new Map();
    }
    const parsed = JSON.parse(await readFile(file, "utf8"));
    const byId = new Map();
    for (const observation of parsed.observations ?? []) {
        if (observation?.finding_id) {
            byId.set(observation.finding_id, observation);
        }
    }
    return byId;
}

/**
 * Read the ignore list. A missing file is normal (nothing dismissed). A present
 * but invalid file is reported and treated as empty, so a typo cannot silently
 * hide findings.
 *
 * @param {string|null} file
 * @returns {Promise<{ok: boolean, byPair: object, count: number}|null>}
 */
export async function readIgnore(file) {
    if (!file || !existsSync(file)) {
        return null;
    }
    const parsed = parseIgnoreText(await readFile(file, "utf8"));
    if (!parsed.ok) {
        process.stderr.write(`warning: ${file}: not a valid ignore list\n`);
        return null;
    }
    return parsed;
}

/**
 * Load a CVE record from cache, fetching it on demand.
 *
 * @param {string} cveId
 * @param {{cacheDir: string, fetch: boolean}} options
 * @returns {Promise<CveMetadata|null>}
 */
export async function loadCve(cveId, options) {
    const relative = cveListPath(cveId);
    if (relative === null) {
        return null;
    }
    const cached = path.join(options.cacheDir, relative);
    if (existsSync(cached)) {
        try {
            return parseCve(JSON.parse(await readFile(cached, "utf8")));
        } catch {
            // fall through and refetch a corrupt cache entry
        }
    }
    if (!options.fetch) {
        return null;
    }
    const remote = `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/${relative}`;
    const record = await fetchJson(remote);
    if (record === null) {
        return null;
    }
    await mkdir(path.dirname(cached), { recursive: true });
    await writeFile(cached, JSON.stringify(record));
    return parseCve(record);
}

/** @param {string} url */
async function fetchJson(url) {
    for (let attempt = 0; attempt < 4; ++attempt) {
        try {
            const response = await fetch(url, {
                headers: { "user-agent": "sentinel-triage/1.0" },
            });
            if (response.status === 404) {
                return null;
            }
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            return await response.json();
        } catch (error) {
            if (attempt === 3) {
                process.stderr.write(`\nwarning: ${url}: ${error.message}\n`);
                return null;
            }
            await new Promise((resolve) =>
                setTimeout(resolve, 500 * 2 ** attempt),
            );
        }
    }
    return null;
}

/**
 * Run the whole pass.
 *
 * @param {{status: any, evidence: Map<string, any>, cves: Map<string, CveMetadata|null>}} input
 */
export function triage(input) {
    const results = [];
    for (const finding of input.status.findings) {
        const osv =
            String(finding.id ?? "").startsWith("OSV-") ||
            (finding.scanners ?? []).includes("osv");
        const cve = input.cves.get(finding.id) ?? null;
        const verdict = verdictFor(finding, cve, {
            osv,
            ignore: input.ignore ?? null,
        });
        results.push({
            id: String(finding.id ?? ""),
            package: String(finding.package ?? ""),
            version: String(finding.version ?? ""),
            severity: finding.severity ?? null,
            scanners: finding.scanners ?? [],
            ...verdict,
        });
    }
    return results;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
    const options = {
        status: "/var/lib/sentinel/status.json",
        evidence: "/var/lib/sentinel/evidence.json",
        cache: path.join(
            process.env.XDG_CACHE_HOME ?? path.join(homedir(), ".cache"),
            "sentinel-triage",
        ),
        out: null,
        embed: false,
        ignore: null,
        // Fetch by default: without the CVE records every CVE that the Nixpkgs
        // tracker did not publish ends up `unverified` with `no-cve-data`,
        // which the applet would then hide as if it had checked them.
        fetch: true,
        concurrency: 6,
        only: null,
        limit: null,
        quiet: false,
        help: false,
    };
    for (let index = 0; index < argv.length; ++index) {
        const arg = argv[index];
        const next = () => {
            const value = argv[++index];
            if (value === undefined) {
                throw new Error(`missing value for ${arg}`);
            }
            return value;
        };
        switch (arg) {
            case "--status":
                options.status = next();
                break;
            case "--evidence":
                options.evidence = next();
                break;
            case "--cache":
                options.cache = next();
                break;
            case "--out":
                options.out = next();
                break;
            case "--embed":
                options.embed = true;
                break;
            case "--ignore":
                options.ignore = next();
                break;
            case "--fetch":
                options.fetch = true;
                break;
            case "--offline":
                options.fetch = false;
                break;
            case "--concurrency":
                options.concurrency = Number(next());
                break;
            case "--only":
                options.only = next().split(",").map((id) => id.trim());
                break;
            case "--limit":
                options.limit = Number(next());
                break;
            case "--quiet":
                options.quiet = true;
                break;
            case "--help":
            case "-h":
                options.help = true;
                break;
            default:
                throw new Error(`unknown argument: ${arg}`);
        }
    }
    return options;
}

/** @param {number} count */
async function pool(items, concurrency, worker) {
    const queue = [...items];
    const workers = Array.from(
        { length: Math.min(concurrency, queue.length) },
        async () => {
            while (queue.length > 0) {
                const item = queue.shift();
                if (item !== undefined) {
                    await worker(item);
                }
            }
        },
    );
    await Promise.all(workers);
}

async function main() {
    const options = parseArgs(process.argv.slice(2));
    if (options.help) {
        process.stdout.write(
            [
                "usage: node tools/triage.mjs [options]",
                "",
                "  --status FILE       status.json (default /var/lib/sentinel/status.json)",
                "  --evidence FILE     evidence.json (optional)",
                "  --cache DIR         CVE cache directory",
                "  --fetch             download missing CVE records (default)",
                "  --offline           use only the cached CVE records",
                "  --concurrency N     parallel downloads (default 6)",
                "  --ignore FILE       manual dismissal list",
                "  --only IDS          comma separated CVE ids",
                "  --limit N           at most N findings",
                "  --out FILE          write the JSON report",
                "  --embed             write the verdicts into status.json",
                "  --quiet             no summary output",
                "",
            ].join("\n"),
        );
        return;
    }

    const rawStatus = JSON.parse(await readFile(options.status, "utf8"));
    const status = statusFromRaw(rawStatus);
    const evidence = await readEvidence(options.evidence);
    const ignore = await readIgnore(options.ignore);

    /** @type {any[]} */
    let findings = status.findings;
    if (options.only) {
        const wanted = new Set(options.only);
        findings = findings.filter((finding) => wanted.has(finding.id));
    }
    if (options.limit) {
        findings = findings.slice(0, options.limit);
    }

    const cveIds = [
        ...new Set(
            findings
                .map((finding) => String(finding.id ?? ""))
                .filter((id) => /^CVE-/.test(id)),
        ),
    ];

    const triageProgress = {
        phase: "fetch",
        started_at_epoch: Math.floor(Date.now() / 1000),
        updated_at_epoch: Math.floor(Date.now() / 1000),
        total: cveIds.length,
        done: 0,
        resolved: 0,
        failed: 0,
    };
    let progressTimer = null;
    let progressWrites = Promise.resolve();
    const queueProgressWrite = () => {
        if (!options.embed) {
            return;
        }
        triageProgress.updated_at_epoch = Math.floor(Date.now() / 1000);
        const snapshot = {
            ...rawStatus,
            triage_progress: { ...triageProgress },
        };
        const file = options.status;
        progressWrites = progressWrites
            .then(async () => {
                const temporary = `${file}.tmp`;
                await writeFile(temporary, `${JSON.stringify(snapshot, null, 2)}\n`);
                await rename(temporary, file);
            })
            .catch((error) => {
                process.stderr.write(
                    `warning: could not write triage progress: ${error.message}\n`);
            });
    };
    if (options.embed) {
        progressTimer = setInterval(queueProgressWrite, 2000);
        progressTimer.unref?.();
        queueProgressWrite();
    }

    /** @type {Map<string, CveMetadata|null>} */
    const cves = new Map();
    let fetched = 0;
    let processed = 0;
    await pool(cveIds, options.concurrency, async (cveId) => {
        const cve = await loadCve(cveId, {
            cacheDir: options.cache,
            fetch: options.fetch,
        });
        cves.set(cveId, cve);
        processed += 1;
        if (cve) {
            fetched += 1;
        }
        triageProgress.done = processed;
        triageProgress.resolved = fetched;
        triageProgress.failed = processed - fetched;
    });

    if (options.embed) {
        if (progressTimer) {
            clearInterval(progressTimer);
            progressTimer = null;
        }
        triageProgress.phase = "classify";
        triageProgress.done = cveIds.length;
        triageProgress.resolved = fetched;
        triageProgress.failed = cveIds.length - fetched;
        queueProgressWrite();
    }

    const results = triage({
        status: { ...status, findings },
        evidence,
        cves,
        ignore,
    });
    const { totals, reasons } = summarize(results);

    // A pass without CVE data cannot check identity or version ranges. Say so
    // loudly: the applet uses this coverage to keep `no-cve-data` findings
    // visible instead of hiding them as if they had been reviewed.
    if (cveIds.length > 0 && fetched === 0) {
        process.stderr.write(
            `warning: 0 of ${cveIds.length} CVE records available`
            + (options.fetch ? " (download failed)" : " (cache is empty; --offline)")
            + "; findings without tracker data stay unverified\n",
        );
    }

    const report = {
        schema_version: 1,
        generated_at: new Date().toISOString(),
        source: {
            status: options.status,
            evidence: options.evidence,
            cache: options.cache,
            ignore: options.ignore,
        },
        ignore_count: ignore ? ignore.count : 0,
        scanned_at: status.scannedAt,
        cves: {
            referenced: cveIds.length,
            resolved: fetched,
        },
        totals,
        reasons,
        findings: results,
    };

    if (options.out) {
        await writeFile(options.out, `${JSON.stringify(report, null, 2)}\n`);
    }

    if (options.embed) {
        // Fold the verdicts into the scan itself; the applet then reads a
        // single file. Write through a temporary name so a concurrent read
        // never sees a half-written status.json.
        await progressWrites;
        const updated = embedVerdicts(rawStatus, results);
        rawStatus.triage_ready = true;
        rawStatus.triage_failed = false;
        rawStatus.triage_updated_at = new Date().toISOString();
        // How much of the CVE list the pass could actually read. The applet
        // keeps unverified findings visible when this is zero.
        rawStatus.triage_coverage = {
            referenced: cveIds.length,
            resolved: fetched,
        };
        rawStatus.triage_progress = {
            phase: "done",
            started_at_epoch: triageProgress.started_at_epoch,
            updated_at_epoch: Math.floor(Date.now() / 1000),
            total: cveIds.length,
            done: cveIds.length,
            resolved: fetched,
            failed: cveIds.length - fetched,
        };
        const temporary = `${options.status}.tmp`;
        await writeFile(temporary, `${JSON.stringify(rawStatus, null, 2)}\n`);
        await rename(temporary, options.status);
        if (!options.quiet) {
            process.stdout.write(
                `embedded ${updated} verdicts into ${options.status}\n`);
        }
    }

    if (!options.quiet) {
        const total = results.length;
        const percent = (value) =>
            total === 0 ? "0%" : `${Math.round((value / total) * 100)}%`;
        process.stdout.write(
            [
                `findings: ${total}  cves resolved: ${fetched}/${cveIds.length}`,
                `confirmed:  ${totals.confirmed} (${percent(totals.confirmed)})`,
                `unverified: ${totals.unverified} (${percent(totals.unverified)})`,
                `suppressed: ${totals.suppressed} (${percent(totals.suppressed)})`,
                "",
                "reasons:",
                ...Object.entries(reasons)
                    .sort((a, b) => b[1] - a[1])
                    .map(([reason, count]) => `  ${count.toString().padStart(5)}  ${reason}`),
                "",
            ].join("\n"),
        );
        for (const result of results) {
            if (result.verdict === "suppressed") {
                process.stdout.write(
                    `  ${result.id}  ${result.package}@${result.version}  ${result.reasons.join(",")}` +
                        (result.product ? `  [${result.vendor}: ${result.product}]` : "") +
                        "\n",
                );
            }
        }
        const collisions = new Map();
        for (const result of results) {
            if (result.reasons.includes("product-only-match")) {
                collisions.set(
                    result.package,
                    (collisions.get(result.package) ?? 0) + 1,
                );
            }
        }
        if (collisions.size > 0) {
            process.stdout.write("\nneeds review (product name only):\n");
            for (const [packageName, count] of [...collisions]
                .sort((a, b) => b[1] - a[1])
                .slice(0, 10)) {
                process.stdout.write(
                    `  ${count.toString().padStart(5)}  ${packageName}\n`,
                );
            }
            process.stdout.write("\n");
        }
    }

    if (options.out) {
        process.stdout.write(`report: ${options.out}\n`);
    }
}

const isMain =
    process.argv[1] !== undefined &&
    import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
    main().catch((error) => {
        process.stderr.write(`${error.stack ?? error}\n`);
        process.exitCode = 1;
    });
}
