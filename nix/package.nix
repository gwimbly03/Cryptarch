{ lib
, rustPlatform
, pkg-config
, openssl
, openssh
, libGL
, libxkbcommon
, wayland
, libx11
, libxcursor
, libxi
, libxrandr
, libxcb
}:

let
  manifest = lib.importTOML ../Cargo.toml;
  # Opened at run time rather than linked, so the binary has to be told where they are.
  runtimeLibs = [ libGL libxkbcommon wayland libx11 libxcursor libxi libxrandr libxcb ];
in
rustPlatform.buildRustPackage {
  pname = manifest.package.name;
  version = manifest.package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../build.rs
      ../src
      ../tests
      ../examples
      ../assets
      ../extension
      # The bridge test reads the Firefox extension ID at compile time.
      ../tools/firefox.py
      ../linux
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ openssl ];
  # The tests sign with a real ssh-keygen.
  nativeCheckInputs = [ openssh ];

  postInstall = ''
    install -Dm644 linux/cryptarch.desktop -t $out/share/applications
    install -Dm644 assets/cryptarch.png $out/share/icons/hicolor/256x256/apps/cryptarch.png
    install -Dm644 assets/cryptarch.svg $out/share/icons/hicolor/scalable/apps/cryptarch.svg
    mkdir -p $out/share/cryptarch
    cp -r extension $out/share/cryptarch/extension
  '';

  postFixup = ''
    patchelf --add-rpath ${lib.makeLibraryPath runtimeLibs} $out/bin/cryptarch
  '';

  passthru = { inherit runtimeLibs; };

  meta = {
    description = manifest.package.description;
    mainProgram = "cryptarch";
    platforms = lib.platforms.linux;
  };
}
