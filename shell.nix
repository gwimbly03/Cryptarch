{ pkgs ? import ./nix/pkgs.nix }:

let
  cryptarch = import ./default.nix { inherit pkgs; };
in
pkgs.mkShell {
  inputsFrom = [ cryptarch ];
  packages = [
    pkgs.clippy
    pkgs.rustfmt
    pkgs.rust-analyzer
    (pkgs.python3.withPackages (ps: [ ps.argon2-cffi ]))
  ];
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath cryptarch.runtimeLibs;
}
