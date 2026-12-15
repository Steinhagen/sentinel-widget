# Changelog

All notable changes to Sentinel are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Finding rows now show the Nixpkgs attribute the system evaluated when it
  differs from the derivation pname, for example `taglib_1` for the legacy
  TagLib 1.13.1 that VLC pulls in instead of the default `taglib`. The backend
  resolves the scanned Nixpkgs revision once per revision and caches the
  index; filters, search, grouping, copy and Nixpkgs search use the shown
  attribute. Tracker matching, triage and ignore lists keep the upstream
  package identity.
- Patch-only fixes now appear for CVEs the Nixpkgs security tracker does not
  cover. The post-triage fix pass reads the CVE record's affected ranges and
  upstream fix references, probes the package file on master, staging, the
  channels and release branches, and fills the existing fix fields. A
  `taglib_1` finding can therefore show `master` while `nixos-unstable` is
  still affected, even though the version remains 1.13.1.
- Add a **Fără / Exclude** filter to the filter popup. It removes rows whose
  searchable text contains the term and composes with search, package, origin,
  severity and other filters; the active-filter bar shows a removable chip.

### Added

- Source detection now distinguishes NixOS from a non-NixOS Nix install.
  NixOS channels and flakes set `services.sentinel.channel` and optionally
  `services.sentinel.flake`; a standalone backend can supply the Nixpkgs
  revision/flake. Non-NixOS systems are labelled `nixpkgs (<rev>)` and never
  receive a NixOS channel.

### Fixed

- The running scan now reports its actual phase instead of a generic
  “triaging” message. The header shows a step counter, phase counts, percent
  and an estimated time remaining; tracker phases no longer appear as triage
  while the tracker pass is still running. The triage tool publishes
  `triage_progress` counts while it fetches CVE records, tracker phases record
  start times, and the applet refreshes every few seconds while tracker or
  triage work is active. The scanner phase shows elapsed time and explains that
  the scanner only writes its report when it finishes.
- The fix probe now handles versioned package files. For FFmpeg it follows the
  sibling `default.nix` and selects the `ffmpeg`/`ffmpeg_8` version from that
  file, so staging-next and staging rows for 9.1/8.1.4 are visible and the
  9.0.2 finding reports `in-staging` instead of no remediation. The 8.1.4 row
  is still marked affected while the CVE ranges use 9.x ceilings, but it is no
  longer hidden from the fix tooltip.
- A closed tracker issue whose master version predates the installed package
  now suppresses the finding as `tracker-stale`. The comparison understands
  Nixpkgs revision suffixes (`glibc 2.44-79`) and OpenSSH patch levels
  (`10.6p2`), so the stale glibc, libssh and openssh rows no longer appear as
  confirmed. Open tracker issues and the OSV advisory handling are unchanged.
- Triage no longer confirms the Hackage `tar` library against GNU Tar CVEs.
  A known language-package collision (`tar` 0.7.2.0 vs GNU Tar through 1.35)
  is suppressed instead of passing the version gate merely because the names
  and ranges overlap.
- Triage also suppresses the Thunderbolt daemon `bolt` 0.9.8 against Puppet
  Bolt CVE-2023-5214, and the POSIX `dash` shell 0.5.13.6 against Plotly Dash
  CVE-2024-21485. The package-collision table now supports major-version and
  companion-product conditions so the real Puppet Bolt and Plotly Dash
  packages are still analyzed normally.
- Triage now parses comparison operators in a CVE version field (`<= 1.8.2rc1`)
  and common pre-release ordering, and ignores a closed-issue tracker master
  verdict that is older than the installed package. `CVE-2026-44777` on jq
  1.8.2 is suppressed (`tracker-fixed` once the backend fix state is available,
  otherwise `version-not-affected`) instead of confirmed. The backend version
  comparison understands the same constraint and reports the jq 1.8.2 branch as
  fixed.
- The new comparison-operator range parsing also exposed same-name packages
  from other ecosystems. Triage now suppresses C/C++ `snappy` against KnpLabs'
  PHP `snappy` (CVE-2023-28115, CVE-2023-41330), C `zlib` and the Haskell
  `zlib` binding against the Ruby `zlib` gem (CVE-2026-27820), Haskell
  `filelock` against Python `filelock`, Haskell `regex` against the Rust
  `regex` crate, and the Go toolchain `go` against the ecies Go module.
  Collision entries can now allow or exclude ecosystems, Ruby ecosystems are
  detected, and controls ensure the real package from the affected ecosystem
  is still checked.
- A patch available only in master or staging no longer makes triage hide the
  finding. `tracker-unaffected` now only applies to legacy master verdicts
  without branch fix state; `taglib_1` stays confirmed while the fix is still
  `in-master`.
- The triage pass now downloads the CVE records it needs (`--fetch` in the
  tracker service, and the tool's default). Previously the service only used an
  empty cache, resolved 0 of the scan's CVEs, and every finding without a
  Nixpkgs tracker verdict became `unverified`/`no-cve-data`; the enabled-by-
  default **Unverified findings** setting then hid almost the whole report (826
  of 879 findings in the reported scan) and the panel badge showed only the
  handful the tracker had published. The tool now records `triage_coverage`
  (`referenced`, `resolved`) in `status.json`, and the header shows an
  indeterminate progress bar while the first CVE download runs instead of
  looking idle with the previous report on screen.
- Findings whose only triage reason is `no-cve-data` are no longer hidden by
  **Unverified findings**: the pass never read their CVE record, so they are
  unknown rather than doubtful. The header warns when `triage_coverage` is
  empty, and the hidden-count tooltip now names the reasons (unverified, false
  positives, ignored, OSV) instead of a single opaque number.
- The risk, severity and fix cards now follow the hidden view too. Their
  counts, maximum severity, affected packages and unique CVEs describe the
  list currently on screen, so filtering the hidden list from a card no longer
  leaves the old visible summary in place. The hidden view also remains
  reachable when triage hides every finding.
- Channel detection no longer guesses the stable channel from
  `system.nixos.release`: unstable also reports the upcoming release. The
  module accepts `services.sentinel.channel` (`nixos-unstable` or
  `nixos-XX.YY`); without it the backend only selects a channel whose resolved
  revision matches the system's Nixpkgs revision, otherwise it shows
  `nixpkgs (<rev>)` without inventing a channel.
- Tracker suggestions now carry an applicability verdict. A finding for a
  different package variant (e.g. plain `openssh` while the tracker entry is
  `openssh_gssapi`) is suppressed instead of being confirmed; a missing
  package match is unverified, not confirmed. Old tracker caches fall back to
  the same conservative rule.
- Selecting an origin step such as `net-snmp-lib` no longer clears the active
  search or package filter. The new origin filter is combined with the existing
  `crossover` search, and the filter chips remain removable.
- Fix a Plasma crash when using “Restore all” in the ignored-findings settings
  page. The list now uses plain Column/Item delegates and defers both Restore
  all and per-entry removal until the click handler has returned, so layout
  polish can no longer touch a destroyed Layout attached object.
- Use the same crossed-eye (`view-hidden`) icon for “Ignore this finding” in
  the context menu as the quick hide action on the row.


## [0.3.0] - 2026-11-26

### Added

- The scanner backend and its systemd units now ship in this repository:
  `nixosModules.default` installs the applet, the scan service and the tracker
  service, and `services.sentinel.enable` turns them on. The applet and the
  backend always come from the same revision.
- `tools/triage.mjs --embed` writes the triage verdicts into `status.json`, so
  the applet reads a single file; the tracker pass runs it automatically.
- Each finding row now shows the Nixpkgs source the system was built from
  (channel and revision, e.g. `nixos-unstable (2786a2a)`) under the CVE, and
  the dependency-origin chain moved under the package name. The source comes
  from a new top-level `source` object in `status.json`; a per-finding `source`
  overrides it.

- Added a complete Romanian translation (`translate/ro.po`), compiled to
  `contents/locale/ro/LC_MESSAGES/plasma_applet_io.github.steinhagen.sentinel.mo`
  and loaded through Ki18n like any other Plasma applet.
- Added `translate/merge.sh` and `translate/build.sh` for refreshing the gettext
  template and rebuilding the catalogs, plus `scripts/test-i18n.sh` to fail CI on
  untranslated, fuzzy or stale catalogs.
- Added a Romanian widget description in `metadata.json`.
- Added `tools/triage.mjs`, a post-scan pass that re-derives each finding's
  identity from the CVE record and classifies it as `confirmed`, `unverified` or
  `suppressed`; documented in `docs/triage.md`.
- Added `tests/tools/triage.test.mjs` to the `node --test` suite.
- Added a triage icon column: amber **!** for unverified findings, green
  **✓** for confirmed ones, and red **⊘** for the suppressed false positives
  shown when the setting is off. The header is sortable; the tooltip names the
  CVE's vendor and product, and the toolbar count shows hidden entries as
  `(+ N false positives)`.
- Added an **Unverified findings** setting, enabled by default, that hides
  findings the triage pass could not confirm. When it and **Triage verdicts**
  are both on, the Triaj column is hidden; the toolbar count now reports all
  hidden rows as `(+ N hidden findings)`.
- Added an **OSV advisories** setting, enabled by default, that hides all
  findings whose id starts with `OSV-`. The toolbar count includes them as
  hidden findings.
- Added **Ignore this finding (false positive)** to the row context menu and
  an ignored-findings section in the settings page with **Restore all**. The
  list lives in the applet configuration and applies even when triage verdicts
  are disabled.
- Added `--ignore` to `tools/triage.mjs` and a
  `/var/lib/sentinel/triage-ignore.json` dismissal list for product-name
  collisions no rule can resolve; a tracker-confirmed identity still wins over
  a manual dismissal, but the installed version and channel fix still decide.
- Added a **Triage verdicts** setting (enabled by default) that hides findings
  classified as false positives, plus the hidden count in the toolbar. Verdicts
  come from `/var/lib/sentinel/triage.json` or from a `verdict` field on the
  finding.

### Changed

- The findings list, summary cards, counts and panel badge now honor triage
  verdicts; the new **Unverified findings** setting (on by default) hides
  `unverified` rows as well.
- The triage pass now checks language bindings against the C library version
  they link instead of the binding's package version. Hackage `zlib` 0.7.1.1 is
  compared with the linked zlib 1.3.2, so CVE-2023-45853 and similar C zlib CVEs
  are no longer confirmed against the Haskell binding.
- The triage pass now treats CMS module-name collisions separately: a Drupal
  `Diff` CVE against the Haskell `Diff` package is suppressed as
  `ecosystem-mismatch`; an unknown or PHP package stays `unverified`
  (`cms-module-cve`). `docs/triage.md` documents the rule tables, worked
  examples and verdict reasons.
- Tracker-published findings are now checked against the installed version and
  the tracker's channel fix. A fixed brotli 1.2.1 is suppressed as
  `tracker-fixed`; a gnutls 3.8.13 outside the CVE range is suppressed as
  `version-not-affected`. CVE 5.1 `packageName` entries are parsed as product
  names when vendor/product are absent.
- The tracker now selects versioned nixpkgs attributes by the longest matching
  version prefix (`ffmpeg` 8.1.3 → `ffmpeg_8`, `openssl` 1.1.1w →
  `openssl_1_1`, `libressl` 4.2.1 → `libressl_4_2`) instead of the bare
  package name. A legacy or vendored attribute stays **no fix** even when the
  default package is fixed; the fix tooltip names the matched tracker package.
- The exposure card now follows the actual CVSS band: a maximum of 8.8 shows
  **High exposure** in orange (the same band as the severity list), not
  **Critical exposure**; only 9.0+ uses the critical title and colour.
- The dependency-origin tooltip is now a structured card instead of a plain
  text block: origin chips, numbered trails with package/version chips, a
  highlighted vulnerable last step and a separate hint footer.

- Replaced the unused `Messages.sh` / `po/` stubs with the working `translate/`
  gettext setup.
- Pluralized the package and CVE counters on the summary cards with `i18np`.
- Localized the tracker issue state shown next to a security issue.

## [0.2.0] - 2026-11-22

### Added

- Added a compact, click-to-sort header for CVSS, CVE, Package and Fix, with an
  arrow showing the active sort direction.
- Added a grouped findings view with Priority, Package and Origin section
  headers. Each finding keeps the two-line row layout.
- Added a **CVE** grouping mode: findings with the same CVE (or OSV) id are
  shown under one header, with the usual expand/collapse and group sorting.
- Added a current-state **Group by** menu button, individually collapsible
  group headers, a global expand/collapse control, and a sortable group column
  bar.
- Added an advanced **Filter** popover for CVE, package and origin, with
  severity and fix-state controls shown when the summary cards are hidden.
- Added removable chips below the toolbar for every active search, CVE,
  package, origin, severity and fix-state filter, including filters set by
  clicking a package or origin in a row.
- Added explicit load-error, scan-error and newer-schema states.
- Added 60 Node domain tests, 26 QML test functions, sanitized v7/legacy
  fixtures, a 2,000-row performance budget and CI checks.

### Changed

- Refactored the applet into layered `domain` (pure `.mjs`), `services`,
  `state` and `components` modules. `main.qml` is now a ~130-line composition
  root instead of a 3,625-line monolith.
- Replaced the wide column table with a two-line findings list carrying the
  CVSS score, CVE, package and version, fix status, and the full
  dependency-origin chain.
- Renamed the backend contract to Sentinel: `/var/lib/sentinel`,
  `sentinel.service`, `system/sentinel.nix`, `system/sentinel-status.py` and
  the `sentinelTrackerToken` setting.
- Reworked the **READY TO FIX** card to mirror the Severity card with a stacked
  fix-state bar and clickable Fixed/Pending/No fix/Unknown/n/a rows.
- Increased dashboard card height and spacing, enlarged card titles, and
  included n/a in the fix breakdown.
- Moved post-scan tracker progress into the header next to the scan timestamp;
  tracker warnings are now a small icon with a detailed tooltip.
- Merged scan and tracker progress into one header slot: the scanner animates
  the bar, tracker checks fill it, and the separate scanner spinner is gone.
- Aligned the header content, toolbar and findings table to the fixed card-row
  width, then centered the card row so the panel padding is symmetric.
- Gave every finding row a consistent minimum height and more vertical padding,
  including rows without an origin chain.
- Colour-coded fix pills (green fixed, amber pending/staging, red no fix, grey
  unknown/n/a) and sized them to the longest fix-state label.
- Skipped reading `status.json` when its mtime and size are unchanged.
- Restored the list/group icon and normal toolbar font size on the grouping
  menu, and styled it as a flat button with a chevron.

- Every package chip in an origin trail is clickable, not only the main
  origin chip; clicking a step filters by that package's version-less name.
  The origin search index now includes every raw and version-less chain node,
  so a trail chip matches all findings whose paths contain it instead of only
  findings whose origin name happens to match.
- The origin card no longer repeats the origin chips in the header; it shows
  an origins/trails summary instead, and the trails are flat rows separated by
  hairlines rather than nested cards.
- The origin hover card is more compact without losing the header icon or the
  richer step chips: the origin label and trail count share the header row,
  trail numbers are inline instead of a separate column, and the cards, chips
  and footer use tighter padding and a narrower width.
- The Fix pill now opens a structured card with a package/state header, a
  compact per-branch table, a one-line summary and tracker/fix actions. The
  old plain-text tooltip is gone, and it no longer repeats the dependency
  origin; the origin line has its own overlay. Tracker and channel are shown
  as separate labelled chips.
- The CVE and Package headers now carry sortable **Nixpkgs** and **Origin**
  sub-labels next to them, so the source and dependency-origin fields can be
  sorted without widening the table.
- Six custom SVG severity shields (`sentinel-severity-*`) in
  `contents/icons`, installed into the hicolor icon theme. The panel icon
  shows critical/high/medium/low/secure/unknown with distinct colours and
  symbols. The shields use a bolder silhouette and symbol; critical uses a
  deeper red for better white-symbol contrast.
- The header tile is tinted with the severity colour and shows the matching
  severity shield; the white brand shield on the blue tile remains an
  alternative.

### Fixed

- Ignored findings now have their own settings category. The page lists every
  CVE/package/version entry with a per-entry restore button, plus Restore all;
  old versionless entries show “all versions”.
- Restore a padded click target around the hide/restore eye so its hover and
  focus box no longer overlaps the icon. The triage column gets a matching
  left margin, keeping the two visual gaps around the badge equal.
- Tighten the gap around the Triage badge and the hide eye. The triage column
  keeps just enough width for its header, and the eye uses exactly its icon
  width, so the two gaps around the badge are equal.
- The Remediation column now comes before the Triage column, placing the
  triage badge next to the hide/restore eye. Both list headers and finding
  rows use the same order.
- The Triage column now stays visible in the normal findings view as well as
  the hidden view, so a restored finding keeps its verdict visible.
- The hidden-findings count opens a dedicated hidden view. It lists the
  findings hidden by triage, OSV or manual ignores, and the normal-eye action
  restores one to the main list (forced-visible override). Ignoring a restored
  row removes that override again.
- Ignoring a finding now records its version, so hiding one `ffmpeg 6.1.6`
  row no longer hides the 8.1.3 and 9.0.2 rows. A package bump makes the
  finding visible again for review. Old versionless ignores stay package-wide,
  and the settings page lists each entry with its version and a restore action.
- Each finding row now has a `view-hidden` quick action at its far right.
  It uses the same ignore path as the context menu and shows the existing
  false-positive tooltip; the list header reserves the same empty slot.
- The applet no longer shows the raw scan report while the tracker/triage pass
  is still running: a report is held back until its triage verdicts are
  embedded. The false "The last scan did not finish" warning is gone; tracker
  progress is shown instead, and a triage failure is reported explicitly.
- Branch verification now detects upstream fix hashes in the Nixpkgs package's
  `patches` list. A branch at the same version is `unaffected` when it carries
  the tracker's fix commit, so `alsa-lib` master is fixed by a backport while
  release-26.05 remains affected. Master and release branches are probed at
  their current heads instead of trusting the tracker's stale `src_position`.
- Branch rows in the fix card are now clickable and open the package file at
  the version line on the selected branch. Master/release rows use the
  tracker's source-position anchor; channels and staging rows use the line
  found by the branch probe.
- The fix card now shares the origin card's visual language: a header icon
  tile, package title and state pill, the same section hairline and an
  origin-style footer surface with the ↗ action marker.
- Branch status now follows the Nixpkgs fix flow: if master is affected and
  `nixos-unstable`/`staging`/`staging-next` have the same or an older version,
  they are affected too. A `nixos-XX.YY` channel follows its
  `release-XX.YY` branch. This replaces "unknown" rows for bison 3.8.2 with
  affected rows; a branch with a newer version stays unknown because a fix may
  be in progress there.
- The first summary card no longer shows the tracker's queried-CVE count
  (`tracker.cves`) as if it were the number of unique CVEs in the report. It
  counts distinct finding IDs among the visible findings; the tracker count
  stays a tracker-progress metric.
- Fix-range evaluation is now release-line aware. A CVE with separate
  affected ranges for several lines (for example OpenSSL `<4.1.1`,
  `<3.5.10`, `<4.0.4`) no longer marks a newer 3.6.x version as affected by
  comparing it against the 4.x ceiling. OpenSSL 3.6.5 is correctly seen as
  fixed by the `<3.5.10` range, so the release-26.05 branch row becomes
  `unaffected`.
- The panel shield now uses the custom four-level severity set: red for
  critical, orange for high, yellow for medium, green for low; secure is a
  green check and unknown is grey. Previously every vulnerable report used
  the red `security-low` shield.
- The header tile now uses a severity tint instead of the blue brand tile,
  avoiding the clash between the coloured shield and the blue background.
- Expanding or collapsing a group keeps the findings list at the same scroll
  position instead of jumping back to the top.
- Fixed the tracker pending count and the tracker polling gate.
- Fixed stale tracker fingerprints being retained across scans.
- Fixed the compact-layout inset.
- Fixed the search field losing focus after the first keystroke by disabling
  SearchField auto-accept for live filtering.
- Fixed the table overflowing the popup when the summary cards were hidden;
  it now keeps the card width in both layouts.
- Fixed **Review fixes** leaving an unclearable filter by using the explicit
  fix-state filter and resetting the legacy per-column field.
- Fixed the critical-exposure ring, whose arc is now proportional to the
  highest CVSS score instead of a fixed 78%.
- Fixed CVSS score centering and the severity-strip spacing in each row.
- Fixed the indeterminate scan sweep drawing outside its header track.
- Restored the Scanning state after a shell restart by checking
  `systemctl is-active`; stale tracker progress is hidden and an interrupted
  scan is flagged.
- Hid the summary cards when the popup is too short so they cannot overlap the
  findings list.

### Removed

- Removed the column header row, per-column filter row, severity chips, detector
  column and column resizing from the old table.
- Removed the dead column-width configuration and unused legacy members.
- Removed the **Top origin** card to narrow the dashboard; origins remain in
  finding rows and group-by-origin mode. Reduced the default/minimum width from
  50 to 36 grid units.
- Removed the duplicate **Review fixes** link from the critical-exposure card;
  the fixes card owns that action.
- Removed the report, scan-log and About buttons from the header; report and
  log remain in the context menu, and help moved to the summary tooltip.

## [0.1.0] - 2026-11-22

### Added

- First standalone release of **Sentinel**. Version numbering restarts at
  0.1.0 for this repository.
- Published the applet as **Sentinel**: `KPlugin.Id` is
  `io.github.steinhagen.sentinel` and `KPlugin.Name` is `Sentinel`.

### Changed

- Unified the scan timestamp into the single header label next to **Scan now**.
  Relative time is shown inline; the exact local time is in its tooltip.

### Removed

- Dropped the footer bar. Its report, scan-log and help actions moved into the
  header; its finding count was already duplicated in the search toolbar.
- Removed the duplicate timestamp from the summary line, footer and secure-state
  explanation.

## [1.8.0] - 2026-11-21

### Added

- Standalone source snapshot of the Sentinel / System Vulnerability Status
  Plasma applet.
- Four-card security dashboard: risk, severity, available fixes and top origin.
- Sortable and filterable findings table with severity chips, persistent column
  widths and an always-visible scrollbar.
- Automatic light/dark theming through `Kirigami.Theme`.
- Dependency-origin data and Nixpkgs security tracker integration.
