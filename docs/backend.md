# Scanner backend

Sentinel ships both halves: the Plasma applet and the scanner backend. The
backend is a NixOS module (`nix/module.nix`) that installs the applet and two
services:

- **`sentinel.service`** runs `vulnxscan` over `/run/current-system` and writes
  `/var/lib/sentinel/status.json` through `nix/backend/sentinel-status.py`. It
  starts from the applet’s **Scan now** button or the daily timer.
- **`sentinel-tracker.service`** annotates the findings with the Nixpkgs
  security tracker, runs `tools/triage.mjs --embed` to fold triage verdicts
  into the same `status.json`, then runs the patch/fix pass for CVEs without a
  tracker suggestion. It runs after every scan and on its own 15-minute timer
  (to resume interrupted passes and refresh tracker answers).

The applet reads `status.json` only. There is no third service and no second
report file to keep in sync.

## Enabling it

```nix
inputs.sentinel-widget.url = "github:Steinhagen/sentinel-widget/main";

{
  imports = [ inputs.sentinel-widget.nixosModules.default ];

  services.sentinel = {
    enable = true;
    user = "alice";   # whose applet settings hold the tracker token
  };
}
```

Options:

| Option | Meaning |
| --- | --- |
| `enable` | install the applet and the two services |
| `user` | user whose Plasma applet configuration holds the tracker token; `null` uses only `/var/lib/sentinel/tracker-token` |
| `package` | applet package to install; the flake fills it in |

## Files

| File | Written by | Purpose |
| --- | --- | --- |
| `/var/lib/sentinel/status.json` | scan, tracker, triage, fix | findings, tracker annotations, triage verdicts and branch fixes |
| `/var/lib/sentinel/report.csv` | scan | raw scanner report |
| `/var/lib/sentinel/evidence.json` | scan | component evidence for the origin chains |
| `/var/lib/sentinel/last.log` | scan, tracker, triage, fix | append-only log |
| `/var/lib/sentinel/tracker-token` | operator (optional) | root-readable tracker token |
| `/var/lib/sentinel/triage-ignore.json` | operator (optional) | CVE + package dismissals |
| `/var/cache/sentinel/nixpkgs-attrs-v2-<rev>.json` | report/fix | Nixpkgs attribute and package-file index |
| `/var/cache/sentinel/triage-cache/` | triage/fix | CVE List V5 records |
| `/var/cache/sentinel/tracker-cache.json` | tracker/fix | tracker suggestions, channels and branch probes |

The applet starts the scan with `systemctl start --no-block sentinel.service`;
the module’s polkit rule allows `wheel` users to do that without a password
prompt.

## Package attributes

Nix store paths carry a derivation name (`taglib-1.13.1`), not the Nixpkgs
attribute that produced it. Many attributes share a pname: both `taglib`
(2.x) and `taglib_1` (1.13.1) have `pname = "taglib"`, and VLC evaluates
`taglib_1`. A finding whose row just said `taglib` would therefore look like it
belongs to the default package even though that version is not affected.

After a scan the backend evaluates the scanned Nixpkgs revision once into a
small `(pname, version) -> attribute` index and stores it under
`/var/cache/sentinel/nixpkgs-attrs-v2-<rev>.json`. It only forces top-level
attributes that carry a `_<version>` suffix, plus their plain counterparts, so
it stays cheap. It also records each attribute's Nixpkgs package file from
`meta.position`. Findings whose attribute differs from the pname get a
`package_attribute` field; for example `taglib` 1.13.1 becomes `taglib_1`.
The applet displays that field (and falls back to a tracker-matched attribute
for nested packages such as `python313Packages.foo`). The original `package`
stays in the status file for tracker matching, triage and ignore lists.

The service passes the Nixpkgs revision and the Nix binary. If the revision
cannot be fetched or evaluated, the scan still succeeds and rows keep showing
the pname. Set `SENTINEL_NIXPKGS_SOURCE` to an already unpacked Nixpkgs tree
to avoid fetching it.

## Patch-based fixes

The Nixpkgs security tracker supplies a fix commit hash for most findings, and
the branch pass marks a ref unaffected when its package file contains that
hash. Some CVEs have no tracker suggestion at all. CVE List V5 records still
usually link the upstream fix commit in their references. The triage pass
already caches those records; a final `fix` pass reads them after triage.

For findings whose tracker entry is `found: false`, the fix pass:

- turns the CVE's affected ranges into the backend's range constraints;
- extracts GitHub commit URLs from the CVE references as fix hashes;
- finds the package file from the attribute index (or a by-name fallback);
- probes `master`, `staging-next`, `staging`, the known channels and release
  branches for that file and its commit hashes;
- writes the same `fix_state`, `fix_branch`, `fix_branches`, `master_status`
  and related fields the applet already renders.

A branch at the same version becomes `unaffected` when its package file
carries the upstream fix hash. This is how a patch backport can be shown as
`master` even though `taglib_1` stays at 1.13.1 and the channel has not picked
it up yet. The tracker state remains `found: false`; the fix fields are
supplementary. If a CVE record is absent, has no affected ranges and no fix
references, the finding keeps its previous state.

## Tracker package attributes

A tracker suggestion can cover several nixpkgs attributes: `ffmpeg`,
`ffmpeg_6`, `ffmpeg_8`, `openssl_1_1`, `openssl_3_5`, `libressl_4_2`,
`capstone_4`, and `-full`/`-headless` outputs. Matching by the bare package
name is not enough. The backend scores every versioned attribute of the base
package by how many leading version components match the installed finding and
picks the best; the exact base wins a tie:

- `ffmpeg` 9.0.2 → the default `ffmpeg`;
- `ffmpeg` 8.1.3 → `ffmpeg_8`;
- `ffmpeg` 6.1.6 → `ffmpeg_6`;
- `openssl` 1.1.1w → `openssl_1_1`;
- `openssl` 3.5.2 → `openssl_3_5`;
- `libressl` 4.2.1 → `libressl_4_2`;
- `capstone` 4.0.2 → `capstone_4`.

This matters for legacy attributes and vendored dependencies. `tor-browser`
uses `ffmpeg_8`; the tracker's `ffmpeg_8` master and release branches are still
8.1.2 and affected, while the default `ffmpeg` in master is 9.0.1 and fixed.
The applet therefore shows **no fix** for a `ffmpeg` 8.1.3 finding, and its fix
tooltip names `ffmpeg_8` — it does not inherit the default package's `master`
fix. The probe reads all version literals from a package file. When the file
only builds a generic derivation (ffmpeg's `generic.nix`), it follows a sibling
`default.nix`, where ffmpeg keeps its v4/v6/v7/v8/v9 versions. For a
multi-version file it selects the candidate whose major line matches the
matched attribute's master version (falling back to major.minor when needed);
a single-version file keeps the major.minor check. This lets staging-next and
staging rows be populated for both `ffmpeg` and `ffmpeg_8` without confusing
the shared file.

The tracker sometimes wraps a comparison in another equals sign
(`==<= 1.8.2rc1`). The version comparator strips that redundant prefix and
orders common pre-release markers below the final release, so a final 1.8.2 is
outside a range ending at 1.8.2rc1.

## Status contract

The applet depends on the fields in [`status-schema.md`](status-schema.md).
Each finding may carry `verdict`, `verdict_reasons`, `verdict_vendor` and
`verdict_product`, produced by `tools/triage.mjs --embed`. A sidecar
`triage.json` is still accepted for manual runs of the tool, but the module
does not write one.
