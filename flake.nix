{
  description = "Cryptarch, a fast native client for Bitwarden-compatible vaults";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = each (pkgs: rec {
        cryptarch = pkgs.callPackage ./nix/package.nix { };
        default = cryptarch;
      });

      overlays.default = final: _: {
        cryptarch = final.callPackage ./nix/package.nix { };
      };

      devShells = each (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          packages = [
            pkgs.clippy
            pkgs.rustfmt
            pkgs.rust-analyzer
            (pkgs.python3.withPackages (ps: [ ps.argon2-cffi ]))
          ];
          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath
            self.packages.${pkgs.stdenv.hostPlatform.system}.default.runtimeLibs;
        };
      });

      checks = each (pkgs: {
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });
    };
}
