# Map (pname, version) pairs to their Nixpkgs attribute names.
#
# The scanner reports a derivation's pname and version, but the attribute a
# system evaluated can differ: vlc 3.0.24 links taglib_1, whose derivation is
# still pname "taglib" version "1.13.1". Evaluating the Nixpkgs revision the
# system was built from recovers names such as taglib_1 without guessing.
#
# The evaluation only forces pname/version of top-level attributes whose names
# carry a _<version> suffix, plus the unversioned attributes those packages
# shadow. That keeps the pass small; the result is cached by revision.
{ rev, source ? "" }:
let
  nixpkgs = if source != "" then source else builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/${rev}.tar.gz";
  };
  pkgs = import nixpkgs { };
  lib = pkgs.lib;
  isVersioned = name:
    builtins.match "(.+)_([0-9]+(_[0-9]+)*)" name != null;

  describe = name:
    let
      result = builtins.tryEval (
        let
          package = pkgs.${name};
          pname = package.pname or "";
          version = package.version or "";
        in
        if lib.isDerivation package
          && builtins.isString pname
          && builtins.isString version
        then {
          attr = name;
          inherit pname version;
        } else null
      );
    in
    if result.success then result.value else null;

  versioned = builtins.filter (entry: entry != null)
    (map describe (builtins.filter isVersioned (builtins.attrNames pkgs)));

  # Include the plain attribute for every pname that has a versioned one, so
  # the reader can prefer `taglib` over a redundant `taglib_1` when both carry
  # the installed version.
  plainNames = lib.unique (map (entry: entry.pname) versioned);
  plain = builtins.filter (entry: entry != null) (map (name:
    let
      result = builtins.tryEval (
        let
          package = pkgs.${name};
          version = package.version or "";
        in
        if lib.isDerivation package
          && (package.pname or "") == name
          && builtins.isString version
        then {
          attr = name;
          pname = name;
          inherit version;
        } else null
      );
    in
    if result.success then result.value else null
  ) (builtins.filter (name: builtins.hasAttr name pkgs) plainNames));

  entries = versioned ++ plain;
in
lib.mapAttrs
  (pname: byPname:
    lib.mapAttrs
      (version: byVersion: lib.unique (map (entry: entry.attr) byVersion))
      (lib.groupBy (entry: entry.version) byPname))
  (lib.groupBy (entry: entry.pname) entries)
