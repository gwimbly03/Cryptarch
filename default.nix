# For `nix-build` and configurations without flakes. Uses the nixpkgs version
# from flake.lock unless given another one.
{ pkgs ? import
    (
      let nixpkgs = (builtins.fromJSON (builtins.readFile ./flake.lock)).nodes.nixpkgs.locked;
      in fetchTarball {
        url = "https://github.com/${nixpkgs.owner}/${nixpkgs.repo}/archive/${nixpkgs.rev}.tar.gz";
        sha256 = nixpkgs.narHash;
      }
    )
    { }
}:

pkgs.callPackage ./nix/package.nix { }
