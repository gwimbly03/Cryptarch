# For `nix-build` and configurations without flakes. Uses the nixpkgs version
# from flake.lock unless given another one.
{ pkgs ? import ./nix/pkgs.nix }:

pkgs.callPackage ./nix/package.nix { }
