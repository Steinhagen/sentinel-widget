"""Backend rules that are easy to get wrong: tracker package matching."""

import importlib.util
import json
import pathlib
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sentinel_status", ROOT / "nix/backend/sentinel-status.py")
STATUS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STATUS)

PACKAGES = {
    "ffmpeg": {"master": {"version": "9.0.1", "status": "unknown"}},
    "ffmpeg_6": {"master": {"version": "6.1.6", "status": "affected"}},
    "ffmpeg_7": {"master": {"version": "7.1.5", "status": "affected"}},
    "ffmpeg_8": {"master": {"version": "8.1.2", "status": "affected"}},
    "ffmpeg_9": {"master": {"version": "9.0.1", "status": "unknown"}},
    "openssl": {"master": {"version": "3.6.0", "status": "affected"}},
    "openssl_1_1": {"master": {"version": "1.1.1w", "status": "affected"}},
    "openssl_3_5": {"master": {"version": "3.5.2", "status": "affected"}},
    "openssl_3_6": {"master": {"version": "3.6.0", "status": "affected"}},
    "libressl": {"master": {"version": "4.3.0", "status": "affected"}},
    "libressl_4_2": {"master": {"version": "4.2.1", "status": "affected"}},
    "capstone": {"master": {"version": "5.0.3", "status": "affected"}},
    "capstone_4": {"master": {"version": "4.0.2", "status": "affected"}},
}

GENERIC_NIX = (
    "https://github.com/NixOS/nixpkgs/blob/0123456789abcdef0123456789abcdef01234567/"
    "pkgs/development/libraries/ffmpeg/generic.nix#L1076"
)
FFMPEG_ENTRY = {
    "affected_products": [{
        "name": "FFmpeg",
        "version_constraints": [["affected", "<9.0"]],
    }],
}
FFMPEG_BRANCHES = {
    "master": {
        "version": "8.1.2",
        "status": "affected",
        "src_position": GENERIC_NIX,
    },
    "release-26.05": {
        "version": "8.1.2",
        "status": "affected",
        "src_position": GENERIC_NIX,
    },
}
FFMPEG_9_ENTRY = {
    "affected_products": [{
        "name": "FFmpeg",
        "version_constraints": [["affected", "<9.1"]],
    }],
}
FFMPEG_9_BRANCHES = {
    "master": {
        "version": "9.0.2",
        "status": "affected",
        "src_position": GENERIC_NIX,
    },
    "release-26.05": {
        "version": "8.1.3",
        "status": "affected",
        "src_position": GENERIC_NIX,
    },
    "release-26.11": {
        "version": "9.0.2",
        "status": "affected",
        "src_position": GENERIC_NIX,
    },
}
FFMPEG_DEFAULT_NIX = "pkgs/development/libraries/ffmpeg/default.nix"


def ffmpeg_reading(v8, v9, ref):
    return {
        "version": None,
        "versions": [
            {"version": "4.4.9", "line": 11},
            {"version": "6.1.7", "line": 21},
            {"version": "7.1.6", "line": 31},
            {"version": v8, "line": 41},
            {"version": v9, "line": 51},
        ],
        "version_path": FFMPEG_DEFAULT_NIX,
        "ref": ref,
        "line": 51,
        "hashes": [],
    }


class MatchPackageTests(unittest.TestCase):
    def test_exact_package_when_the_major_matches(self):
        matched, _ = STATUS.match_package(PACKAGES, "ffmpeg", "9.0.2")
        self.assertEqual(matched, "ffmpeg")

    def test_legacy_major_uses_the_versioned_attribute(self):
        self.assertEqual(
            STATUS.match_package(PACKAGES, "ffmpeg", "8.1.3")[0], "ffmpeg_8")
        self.assertEqual(
            STATUS.match_package(PACKAGES, "ffmpeg", "6.1.6")[0], "ffmpeg_6")

    def test_an_already_versioned_package_stays_exact(self):
        matched, _ = STATUS.match_package(PACKAGES, "ffmpeg_8", "8.1.3")
        self.assertEqual(matched, "ffmpeg_8")

    def test_minor_versioned_attributes_are_selected_by_prefix(self):
        self.assertEqual(
            STATUS.match_package(PACKAGES, "openssl", "1.1.1w")[0],
            "openssl_1_1")
        self.assertEqual(
            STATUS.match_package(PACKAGES, "openssl", "3.5.2")[0],
            "openssl_3_5")
        self.assertEqual(
            STATUS.match_package(PACKAGES, "libressl", "4.2.1")[0],
            "libressl_4_2")
        self.assertEqual(
            STATUS.match_package(PACKAGES, "capstone", "4.0.2")[0],
            "capstone_4")

    def test_an_exact_major_still_wins_over_its_variant(self):
        self.assertEqual(
            STATUS.match_package(PACKAGES, "ffmpeg", "9.0.2")[0], "ffmpeg")
        self.assertEqual(
            STATUS.match_package(PACKAGES, "openssl", "3.6.0")[0], "openssl")

    def test_unknown_package(self):
        self.assertEqual(STATUS.match_package(PACKAGES, "curl", "8.0"), (None, None))


PACKAGE_ATTRS = {
    "taglib": {
        "1.13.1": ["taglib_1"],
        "2.2.1": ["taglib"],
    },
    "ffmpeg": {
        "8.1.3": ["ffmpeg_8"],
        "9.0.2": ["ffmpeg_9", "ffmpeg"],
    },
    "mariadb-connector-c": {
        "3.1.21": ["libmysqlclient_3_1", "mariadb-connector-c_3_1"],
    },
    "ruby": {
        "4.0.10": ["ruby_3_5", "ruby_4_0"],
    },
}


class PackageAttributeTests(unittest.TestCase):
    def test_a_legacy_attribute_is_not_mistaken_for_the_default(self):
        self.assertEqual(
            STATUS.resolve_package_attribute(PACKAGE_ATTRS, "taglib", "1.13.1"),
            "taglib_1")
        self.assertEqual(
            STATUS.resolve_package_attribute(PACKAGE_ATTRS, "taglib", "2.2.1"),
            "taglib")

    def test_a_plain_attribute_wins_when_it_has_the_same_version(self):
        self.assertEqual(
            STATUS.resolve_package_attribute(PACKAGE_ATTRS, "ffmpeg", "9.0.2"),
            "ffmpeg")

    def test_aliases_are_disambiguated_by_the_package_prefix_or_version(self):
        self.assertEqual(
            STATUS.resolve_package_attribute(
                PACKAGE_ATTRS, "mariadb-connector-c", "3.1.21"),
            "mariadb-connector-c_3_1")
        self.assertEqual(
            STATUS.resolve_package_attribute(PACKAGE_ATTRS, "ruby", "4.0.10"),
            "ruby_4_0")

    def test_unknown_packages_have_no_attribute(self):
        self.assertEqual(
            STATUS.resolve_package_attribute(PACKAGE_ATTRS, "curl", "8.0"), "")

    def test_annotation_only_adds_a_different_attribute(self):
        items = [
            {"package": "taglib", "version": "1.13.1"},
            {"package": "taglib", "version": "2.2.1"},
        ]
        self.assertEqual(
            STATUS.annotate_package_attributes(items, PACKAGE_ATTRS), 1)
        self.assertEqual(items[0].get("package_attribute"), "taglib_1")
        self.assertNotIn("package_attribute", items[1])

    def test_cached_index_is_reused_for_the_same_revision(self):
        full = {
            "packages": PACKAGE_ATTRS,
            "paths": {
                "taglib_1": "pkgs/by-name/ta/taglib_1/package.nix",
            },
        }
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(STATUS, "CACHE_DIR", directory), \
                mock.patch.object(STATUS, "build_package_index",
                                  return_value=full) as build:
            rev = "a" * 40
            first = STATUS.package_index_for_revision(rev)
            second = STATUS.package_index_for_revision(rev)
            self.assertEqual(first, full)
            self.assertEqual(second, full)
            self.assertEqual(
                STATUS.package_attrs_for_revision(rev), PACKAGE_ATTRS)
            build.assert_called_once_with(rev)


TAGLIB_FIX = "dfa33bec0806cbb45785accb8cc6c2048a7d40cf"
TAGLIB_RECORD = {
    "cveMetadata": {"cveId": "CVE-2023-47466"},
    "containers": {
        "cna": {
            "affected": [{
                "vendor": "TagLib",
                "product": "TagLib",
                "versions": [{
                    "version": "0",
                    "lessThan": "2.0",
                    "status": "affected",
                }],
            }],
            "references": [
                {"url": "https://github.com/taglib/taglib/issues/1163"},
                {"url": "https://github.com/taglib/taglib/commit/" + TAGLIB_FIX},
            ],
        },
    },
}


class CveRecordTests(unittest.TestCase):
    def test_cve_cache_path_matches_the_triage_layout(self):
        self.assertEqual(
            STATUS.cve_record_relative_path("CVE-2023-47466"),
            "cves/2023/47xxx/CVE-2023-47466.json")

    def test_references_yield_upstream_fix_commits(self):
        self.assertEqual(STATUS.cve_fix_hashes(TAGLIB_RECORD), [TAGLIB_FIX])

    def test_affected_products_carry_ranges_and_fix_commits(self):
        products = STATUS.fallback_affected_products(TAGLIB_RECORD, "taglib")
        self.assertEqual(products[0]["name"], "TagLib")
        self.assertIn(["affected", ">=0,<2.0"],
                      products[0]["version_constraints"])
        self.assertIn(["unaffected", "==" + TAGLIB_FIX],
                      products[0]["version_constraints"])
        self.assertEqual(
            STATUS.version_verdict(products, "taglib", "1.13.1"), "affected")

    def test_a_single_range_is_not_confused_by_its_major(self):
        products = [{
            "name": "TagLib",
            "version_constraints": [["affected", "<2.0"]],
        }]
        self.assertEqual(
            STATUS.version_verdict(products, "taglib", "1.13.1"), "affected")
        self.assertEqual(
            STATUS.version_verdict(products, "taglib", "2.0"), "unaffected")


class PreReleaseVersionTests(unittest.TestCase):
    def test_rc_orders_below_the_final_release(self):
        self.assertEqual(STATUS._version_cmp("1.8.2", "1.8.2rc1"), 1)
        self.assertEqual(STATUS._version_cmp("1.8.2rc1", "1.8.2"), -1)
        self.assertEqual(STATUS._version_cmp("1.8.2rc1", "1.8.2rc2"), -1)

    def test_tracker_operator_wrapped_in_equals(self):
        products = [{
            "name": "jq",
            "version_constraints": [["affected", "==<= 1.8.2rc1"]],
        }]
        self.assertEqual(
            STATUS.version_verdict(products, "jq", "1.8.2"), "unaffected")
        self.assertEqual(
            STATUS.version_verdict(products, "jq", "1.8.1"), "affected")
        self.assertFalse(STATUS._version_in_range("1.8.2", "<= 1.8.2rc1"))


class TrackerProgressTests(unittest.TestCase):
    def test_progress_carries_phase_start_times(self):
        item = {
            "id": "CVE-2026-0001",
            "package": "jq",
            "version": "1.8.2",
        }
        tracker = STATUS.annotate_tracker(
            [item],
            {"CVE-2026-0001": {"found": False}},
            False,
            progress={
                "phase": "packages",
                "started_at_epoch": 100,
                "phase_started_at_epoch": 120,
                "total_packages": 4,
                "packages_checked": 2,
            },
        )
        self.assertEqual(tracker["phase"], "packages")
        self.assertEqual(tracker["started_at_epoch"], 100)
        self.assertEqual(tracker["phase_started_at_epoch"], 120)
        self.assertEqual(tracker["total_packages"], 4)
        self.assertEqual(tracker["packages_checked"], 2)


class FixPassTests(unittest.TestCase):
    def test_fix_fields_survive_a_tracker_miss(self):
        fix_branches = [
            {"name": "master", "state": "unaffected", "patched": True},
        ]
        item = {
            "id": "CVE-2023-47466",
            "package": "taglib",
            "version": "1.13.1",
            "tracker": {
                "found": False,
                "fix_state": "in-master",
                "fix_branches": fix_branches,
            },
        }
        STATUS.annotate_tracker(
            [item], {"CVE-2023-47466": {"found": False}}, True)
        self.assertEqual(item["tracker"]["found"], False)
        self.assertEqual(item["tracker"]["fix_state"], "in-master")
        self.assertEqual(item["tracker"]["fix_branches"], fix_branches)

    def test_fix_pass_marks_master_patched_and_unstable_affected(self):
        package_path = "pkgs/by-name/ta/taglib_1/package.nix"
        now = int(time.time())
        index = {
            "packages": PACKAGE_ATTRS,
            "paths": {"taglib_1": package_path},
        }
        status = {
            "source": {
                "kind": "nixos",
                "flake": "nixpkgs",
                "ref": "nixos-unstable",
                "rev": "a" * 40,
            },
            "tracker": {"system_channel": "nixos-unstable"},
            "vulnerabilities": [{
                "id": "CVE-2023-47466",
                "package": "taglib",
                "package_attribute": "taglib_1",
                "version": "1.13.1",
                "tracker": {"found": False},
            }],
        }
        cache = {
            "version": 7,
            "entries": {},
            "issues": {},
            "channels": {
                "nixos-unstable": {"rev": "b" * 40, "checked_at": now},
            },
            "fallback_branches": {
                package_path: {
                    "master": {
                        "version": "1.13.1",
                        "ref": "master",
                        "line": 13,
                        "hashes": [TAGLIB_FIX],
                        "checked_at": now,
                    },
                    "staging-next": {
                        "version": "1.13.1",
                        "ref": "staging-next",
                        "line": 13,
                        "hashes": [TAGLIB_FIX],
                        "checked_at": now,
                    },
                    "staging": {
                        "version": "1.13.1",
                        "ref": "staging",
                        "line": 13,
                        "hashes": [TAGLIB_FIX],
                        "checked_at": now,
                    },
                    "nixos-unstable": {
                        "version": "1.13.1",
                        "ref": "b" * 40,
                        "line": 13,
                        "hashes": [],
                        "checked_at": now,
                    },
                },
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            cve_path = root / "triage-cache" / STATUS.cve_record_relative_path(
                "CVE-2023-47466")
            cve_path.parent.mkdir(parents=True)
            cve_path.write_text(json.dumps(TAGLIB_RECORD))
            status_path = root / "status.json"
            status_path.write_text(json.dumps(status))
            cache_path = root / "tracker-cache.json"
            cache_path.write_text(json.dumps(cache))
            with mock.patch.object(STATUS, "CVE_CACHE_DIR",
                                   str(root / "triage-cache")), \
                    mock.patch.object(STATUS, "package_index_for_revision",
                                      return_value=index), \
                    mock.patch.object(STATUS, "SYSTEM_NIXPKGS_REV", "a" * 40):
                self.assertEqual(STATUS.fix_mode(str(status_path),
                                                 str(cache_path)), 0)
            updated = json.loads(status_path.read_text())
            tracker = updated["vulnerabilities"][0]["tracker"]
            self.assertEqual(tracker["fix_state"], "in-master")
            self.assertEqual(tracker["fix_branch"], "master")
            self.assertEqual(tracker["master_status"], "unaffected")
            states = {row["name"]: row["state"]
                      for row in tracker["fix_branches"]}
            self.assertEqual(states["master"], "unaffected")
            self.assertEqual(states["nixos-unstable"], "affected")


OPENSSL_NIX = (
    "https://github.com/NixOS/nixpkgs/blob/0123456789abcdef0123456789abcdef01234567/"
    "pkgs/development/libraries/openssl/default.nix#L1"
)
ALSA_PATCH = "f84cd4ced7b36fddb8e4ee24404cf7c091d27020"
ALSA_NIX = (
    "https://github.com/NixOS/nixpkgs/blob/0123456789abcdef0123456789abcdef01234567/"
    "pkgs/by-name/al/alsa-lib/package.nix#L50"
)
ALSA_ENTRY = {
    "affected_products": [{
        "name": "alsa-lib",
        "version_constraints": [
            ["affected", "=<1.2.16.1"],
            ["unaffected", "==" + ALSA_PATCH],
        ],
    }],
}
ALSA_BRANCHES = {
    "master": {
        "version": "1.2.16.1",
        "status": "unknown",
        "src_position": ALSA_NIX,
    },
    "release-26.05": {
        "version": "1.2.15.3",
        "status": "unknown",
        "src_position": ALSA_NIX,
    },
}

BISON_NIX = (
    "https://github.com/NixOS/nixpkgs/blob/0123456789abcdef0123456789abcdef01234567/"
    "pkgs/by-name/bi/bison/package.nix#L1"
)

OPENSSL_ENTRY = {
    "affected_products": [{
        "name": "OpenSSL",
        "version_constraints": [["affected", "<3.6"]],
    }],
}
OPENSSL_BRANCHES = {
    "master": {
        "version": "3.5.2",
        "status": "affected",
        "src_position": OPENSSL_NIX,
    },
    "release-26.05": {
        "version": "3.5.2",
        "status": "affected",
        "src_position": OPENSSL_NIX,
    },
}


class BranchRowsTests(unittest.TestCase):
    def test_shared_package_file_reading_for_another_major_is_ignored(self):
        probed = {
            "pkgs/development/libraries/ffmpeg/generic.nix": {
                # nixos-unstable probes generic.nix and reads the default
                # ffmpeg 9.x, not the ffmpeg_8 attribute.
                "nixos-unstable": {"version": "9.0.2", "ref": "deadbeef"},
            },
        }
        rows, path = STATUS.branch_rows(
            FFMPEG_ENTRY, {"package": "ffmpeg"}, FFMPEG_BRANCHES, probed)
        self.assertEqual(path, "pkgs/development/libraries/ffmpeg/generic.nix")
        names = [row["name"] for row in rows]
        self.assertNotIn("nixos-unstable", names)
        self.assertEqual(names, ["master", "release-26.05"])
        self.assertTrue(all(row["state"] == "affected" for row in rows))
        self.assertTrue(all(row["url"].endswith("#L1076") for row in rows))

    def test_ffmpeg_8_has_no_fix_while_master_has_9(self):
        probed = {
            "pkgs/development/libraries/ffmpeg/generic.nix": {
                "nixos-unstable": {"version": "9.0.2", "ref": "deadbeef"},
            },
        }
        fix = STATUS.fix_in_progress(
            FFMPEG_ENTRY, {"package": "ffmpeg"}, FFMPEG_BRANCHES, probed, None)
        self.assertNotIn(fix["fix_state"], ("fixed", "in-master"))
        self.assertEqual(fix["fix_branches"][0]["name"], "master")
        self.assertEqual(fix["fix_branches"][0]["state"], "affected")

    def test_probe_with_the_same_major_but_another_minor_is_ignored(self):
        probed = {
            "pkgs/development/libraries/openssl/default.nix": {
                "nixos-unstable": {
                    "version": "3.6.0",
                    "ref": "deadbeef",
                    "line": 42,
                },
            },
        }
        rows, _ = STATUS.branch_rows(
            OPENSSL_ENTRY, {"package": "openssl"}, OPENSSL_BRANCHES, probed)
        self.assertNotIn("nixos-unstable", [row["name"] for row in rows])

    def test_a_probe_with_the_same_major_and_minor_is_kept(self):
        probed = {
            "pkgs/development/libraries/openssl/default.nix": {
                "nixos-unstable": {
                    "version": "3.5.3",
                    "ref": "deadbeef",
                    "line": 42,
                },
            },
        }
        rows, _ = STATUS.branch_rows(
            OPENSSL_ENTRY, {"package": "openssl"}, OPENSSL_BRANCHES, probed)
        channel = [row for row in rows if row["name"] == "nixos-unstable"]
        self.assertEqual(len(channel), 1)
        self.assertTrue(channel[0]["url"].endswith("#L42"))

    def test_staging_probe_for_another_major_is_ignored_too(self):
        probed = {
            "pkgs/development/libraries/ffmpeg/generic.nix": {
                "staging-next": {"version": "9.0.2", "ref": "deadbeef"},
            },
        }
        rows, _ = STATUS.branch_rows(
            FFMPEG_ENTRY, {"package": "ffmpeg"}, FFMPEG_BRANCHES, probed)
        self.assertNotIn("staging-next", [row["name"] for row in rows])


    def test_versioned_ffmpeg_probe_selects_9_1_for_staging(self):
        probed = {
            "pkgs/development/libraries/ffmpeg/generic.nix": {
                "master": ffmpeg_reading("8.1.3", "9.0.2", "master"),
                "nixos-unstable": ffmpeg_reading(
                    "8.1.3", "9.0.2", "deadbeef"),
                "staging-next": ffmpeg_reading(
                    "8.1.4", "9.1", "staging-next"),
                "staging": ffmpeg_reading("8.1.4", "9.1", "staging"),
                "release-26.05": ffmpeg_reading(
                    "8.1.3", "9.0.2", "release-26.05"),
                "release-26.11": ffmpeg_reading(
                    "8.1.3", "9.0.2", "release-26.11"),
            },
        }
        fix = STATUS.fix_in_progress(
            FFMPEG_9_ENTRY, {"package": "ffmpeg"}, FFMPEG_9_BRANCHES,
            probed, None)
        self.assertEqual(fix["fix_state"], "in-staging")
        self.assertEqual(fix["fix_branch"], "staging-next")
        self.assertEqual(fix["fix_version"], "9.1")
        self.assertTrue(fix["fix_url"].endswith("ffmpeg/default.nix#L51"))
        rows = {row["name"]: row for row in fix["fix_branches"]}
        self.assertEqual(rows["staging-next"]["state"], "unaffected")
        self.assertEqual(rows["staging"]["state"], "unaffected")
        self.assertEqual(rows["nixos-unstable"]["state"], "affected")
        self.assertEqual(rows["nixos-unstable"]["version"], "9.0.2")
        self.assertTrue(
            rows["staging-next"]["url"].endswith("ffmpeg/default.nix#L51"))

    def test_version_candidates_are_not_guessed_when_ambiguous(self):
        reading = {
            "versions": [
                {"version": "3.5.9", "line": 1},
                {"version": "3.6.5", "line": 2},
            ],
        }
        self.assertIsNone(STATUS._select_probe_version(reading, "3.7.0"))


class VersionedProbeTests(unittest.TestCase):
    def test_generic_package_falls_back_to_sibling_default(self):
        generic = "{ version }:\n"
        default = (
            'version = "4.4.9";\n'
            'version = "8.1.4";\n'
            'version = "9.1";\n'
        )
        with mock.patch.object(
                STATUS, "_fetch_ref_text",
                side_effect=[(generic, None), (default, None)]):
            versions, path, _hashes, error = STATUS.fetch_ref_versions(
                "pkgs/development/libraries/ffmpeg/generic.nix",
                "staging-next", time.monotonic() + 60, threading.Event())
        self.assertIsNone(error)
        self.assertEqual(
            [version["version"] for version in versions],
            ["4.4.9", "8.1.4", "9.1"])
        self.assertEqual(
            path, "pkgs/development/libraries/ffmpeg/default.nix")


class LineAwareRangeTests(unittest.TestCase):
    """A CVE can carry one affected range per release line."""

    products = [{
        "name": "OpenSSL",
        "version_constraints": [
            ["affected", "<4.1.1"],
            ["affected", "<3.5.10"],
            ["affected", "<4.0.4"],
        ],
    }]

    def test_openssl_3_6_5_is_fixed_by_the_3_5_line(self):
        self.assertEqual(
            STATUS.version_verdict(self.products, "openssl", "3.5.9"),
            "affected")
        self.assertEqual(
            STATUS.version_verdict(self.products, "openssl", "3.6.5"),
            "unaffected")
        self.assertEqual(
            STATUS.version_verdict(self.products, "openssl", "4.0.3"),
            "affected")
        self.assertEqual(
            STATUS.version_verdict(self.products, "openssl", "4.1.0"),
            "affected")
        self.assertTrue(
            STATUS.is_fixed_version(self.products, "openssl", "3.6.5"))
        self.assertEqual(
            STATUS.ref_state(self.products, "openssl", "3.6.5", "unknown"),
            "unaffected")

        entry = {"affected_products": self.products}
        branches = {
            "master": {
                "version": "3.5.9",
                "status": "affected",
                "src_position": OPENSSL_NIX,
            },
            "release-26.05": {
                "version": "3.6.5",
                "status": "unknown",
                "src_position": OPENSSL_NIX,
            },
        }
        rows, _ = STATUS.branch_rows(
            entry, {"package": "openssl"}, branches, {})
        states = {row["name"]: row["state"] for row in rows}
        self.assertEqual(states["master"], "affected")
        self.assertEqual(states["release-26.05"], "unaffected")

        fix = STATUS.fix_in_progress(
            entry, {"package": "openssl"}, branches, {}, None,
            "nixos-unstable")
        self.assertEqual(fix["fix_state"], "in-release")
        self.assertEqual(fix["fix_branch"], "release-26.05")
        self.assertEqual(fix["fix_version"], "3.6.5")


class BranchInferenceTests(unittest.TestCase):
    """Branches that cannot be newer than an affected master are affected."""

    def test_affected_master_propagates_to_channels_and_staging(self):
        entry = {"affected_products": []}
        branches = {
            "master": {
                "version": "3.8.2",
                "status": "affected",
                "src_position": BISON_NIX,
            },
            "release-26.05": {
                "version": "3.8.2",
                "status": "affected",
                "src_position": BISON_NIX,
            },
        }
        probed = {
            "pkgs/by-name/bi/bison/package.nix": {
                "nixos-unstable": {"version": "3.8.2", "ref": "unstable"},
                "nixos-26.05": {"version": "3.8.2", "ref": "release-26.05"},
                "staging-next": {"version": "3.8.2", "ref": "staging-next"},
                "staging": {"version": "3.8.2", "ref": "staging"},
            },
        }
        rows, _ = STATUS.branch_rows(
            entry, {"package": "bison"}, branches, probed)
        states = {row["name"]: row["state"] for row in rows}
        self.assertEqual(states["master"], "affected")
        self.assertEqual(states["nixos-unstable"], "affected")
        self.assertEqual(states["nixos-26.05"], "affected")
        self.assertEqual(states["staging-next"], "affected")
        self.assertEqual(states["staging"], "affected")
        self.assertEqual(states["release-26.05"], "affected")

        fix = STATUS.fix_in_progress(
            entry, {"package": "bison"}, branches, probed, None,
            "nixos-unstable")
        self.assertIsNone(fix["fix_state"])


class PatchBackportTests(unittest.TestCase):
    """A branch containing the upstream fix hash is fixed by backport."""

    def test_master_patch_is_unaffected_while_release_is_not(self):
        probed = {
            "pkgs/by-name/al/alsa-lib/package.nix": {
                "master": {
                    "version": "1.2.16.1",
                    "ref": "master",
                    "line": 16,
                    "hashes": [ALSA_PATCH],
                },
                "release-26.05": {
                    "version": "1.2.15.3",
                    "ref": "release-26.05",
                    "line": 55,
                    "hashes": [],
                },
            },
        }
        rows, _ = STATUS.branch_rows(
            ALSA_ENTRY, {"package": "alsa-lib"}, ALSA_BRANCHES, probed)
        master = next(row for row in rows if row["name"] == "master")
        release = next(row for row in rows if row["name"] == "release-26.05")
        self.assertTrue(master["patched"])
        self.assertEqual(master["state"], "unaffected")
        self.assertTrue(master["url"].endswith("#L16"))
        self.assertFalse(release["patched"])
        self.assertEqual(release["state"], "affected")
        self.assertTrue(release["url"].endswith("#L55"))

        fix = STATUS.fix_in_progress(
            ALSA_ENTRY, {"package": "alsa-lib"}, ALSA_BRANCHES, probed,
            None, "nixos-unstable")
        self.assertEqual(fix["fix_state"], "in-master")
        self.assertEqual(fix["fix_branch"], "master")


class TriageStatusTests(unittest.TestCase):
    def test_triage_failure_releases_the_report_with_a_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "status.json"
            path.write_text(json.dumps({
                "schema_version": 7,
                "state": "vulnerable",
                "triage_ready": False,
                "triage_failed": False,
            }))
            self.assertEqual(STATUS.triage_failed_mode(str(path)), 0)
            data = json.loads(path.read_text())
            self.assertTrue(data["triage_ready"])
            self.assertTrue(data["triage_failed"])


class SystemChannelTests(unittest.TestCase):
    def test_explicit_channel_wins_even_when_release_differs(self):
        self.assertEqual(
            STATUS.select_system_channel({}, [], "nixos-unstable", "abc"),
            "nixos-unstable",
        )

    def test_revision_matches_a_channel(self):
        cache = {"nixos-unstable": {"rev": "abc"}}
        self.assertEqual(
            STATUS.select_system_channel(cache, ["nixos-unstable"], "", "abc"),
            "nixos-unstable",
        )

    def test_no_match_does_not_guess_stable(self):
        cache = {"nixos-26.11": {"rev": "stable"}}
        self.assertEqual(
            STATUS.select_system_channel(cache, ["nixos-26.11"], "", "unstable-rev"),
            "",
        )


class SystemSourceTests(unittest.TestCase):
    def test_nixos_source_has_a_channel_and_nixos_kind(self):
        with mock.patch.object(STATUS, "SYSTEM_RELEASE", "26.11"), \
                mock.patch.object(STATUS, "SYSTEM_NIXPKGS_REV", "a" * 40), \
                mock.patch.object(STATUS, "SYSTEM_NIXPKGS_FLAKE", "nixpkgs"):
            source = STATUS.system_source("nixos-unstable")
        self.assertEqual(source["kind"], "nixos")
        self.assertEqual(source["ref"], "nixos-unstable")
        self.assertEqual(source["short_rev"], "a" * 7)

    def test_non_nixos_source_is_channel_free(self):
        with mock.patch.object(STATUS, "SYSTEM_RELEASE", ""), \
                mock.patch.object(STATUS, "SYSTEM_NIXPKGS_REV", "b" * 40), \
                mock.patch.object(STATUS, "SYSTEM_NIXPKGS_FLAKE", "nixpkgs"):
            source = STATUS.system_source("")
        self.assertEqual(source["kind"], "nixpkgs")
        self.assertEqual(source["ref"], "")


class TrackerApplicabilityTests(unittest.TestCase):
    def test_compact_suggestion_keeps_ignored_packages(self):
        compact = STATUS.compact_suggestion({
            "id": 3625,
            "status": "published",
            "issue_code": "NIXPKGS-2026-0627",
            "packages": {
                "openssh_gssapi": {
                    "branches": {
                        "master": {"version": "10.2p1", "status": "affected"},
                    },
                },
            },
            "ignored_packages": {
                "openssh": {"branches": {}},
            },
            "affected_products": [{"name": "openssh", "version_constraints": []}],
        })
        self.assertEqual(compact["ignored_packages"], ["openssh"])
        self.assertEqual(list(compact["packages"]), ["openssh_gssapi"])

    def test_compact_suggestion_reads_the_nested_package_branches(self):
        # The tracker nests the branch table under packages.<name>.package;
        # reading only the flat shape dropped every fix branch.
        compact = STATUS.compact_suggestion({
            "id": 3626,
            "status": "published",
            "issue_code": "NIXPKGS-2026-3162",
            "packages": {
                "brotli": {
                    "package": {
                        "branches": {
                            "master": {
                                "version": "1.2.0",
                                "status": "unknown",
                                "src_position": "https://example.invalid/brotli.nix#L70",
                            },
                        },
                    },
                    "status": "active",
                },
            },
            "affected_products": [],
        })
        self.assertEqual(compact["packages"], {
            "brotli": {
                "master": {
                    "version": "1.2.0",
                    "status": "unknown",
                    "src_position": "https://example.invalid/brotli.nix#L70",
                },
            },
        })

    def test_compact_issue_reads_the_nested_github_issue(self):
        issue = STATUS.compact_issue({
            "code": "NIXPKGS-2026-3162",
            "status": "A",
            "github_issue": {
                "url": "https://github.com/nixos/nixpkgs/issues/577796",
                "state": "ISSUE_COMPLETED",
                "closed_by": [{
                    "url": "https://github.com/nixos/nixpkgs/pull/577208",
                    "state": "PULL_REQUEST_MERGED",
                }],
            },
        }, "NIXPKGS-2026-3162")
        self.assertEqual(issue["github_issue_url"],
                         "https://github.com/nixos/nixpkgs/issues/577796")
        self.assertEqual(issue["state"], "closed")

    def test_compact_issue_keeps_the_legacy_shape(self):
        issue = STATUS.compact_issue({
            "code": "NIXPKGS-2026-1",
            "github_issue_url": "https://example.invalid/1",
            "github_issue_state": ["OPEN"],
        }, "NIXPKGS-2026-1")
        self.assertEqual(issue["github_issue_url"], "https://example.invalid/1")
        self.assertEqual(issue["state"], "open")


if __name__ == "__main__":
    unittest.main()
