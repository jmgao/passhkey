# nix-shell uses the same locked inputs without requiring flake support.
let
  lockedInput = name:
    let input = (builtins.fromJSON (builtins.readFile ./flake.lock)).nodes.${name}.locked;
    in builtins.fetchTarball {
      url = "https://github.com/${input.owner}/${input.repo}/archive/${input.rev}.tar.gz";
      sha256 = input.narHash;
    };
in
{
  nixpkgs ? lockedInput "nixpkgs",
  rust-overlay ? lockedInput "rust-overlay",
}:

let
  pkgs = import nixpkgs {
    system = "x86_64-linux";
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
    overlays = [ (import rust-overlay) ];
  };

  rust = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
  ndkVersion = "27.2.12479018";
  buildToolsVersion = "37.0.0";
  androidComposition = pkgs.androidenv.composeAndroidPackages {
    platformVersions = [ "37.0" "36" "35" ];
    buildToolsVersions = [ buildToolsVersion "36.0.0" "35.0.0" ];
    includeNDK = true;
    ndkVersions = [ ndkVersion ];
    abiVersions = [ "arm64-v8a" "x86_64" ];
    includeEmulator = false;
    includeSystemImages = false;
  };

  androidSdk = androidComposition.androidsdk;
  androidSdkRoot = "${androidSdk}/libexec/android-sdk";
  ndkRoot = "${androidSdkRoot}/ndk/${ndkVersion}";
  ndkBin = "${ndkRoot}/toolchains/llvm/prebuilt/linux-x86_64/bin";
  androidCC = "${ndkBin}/aarch64-linux-android31-clang";
  buildTools = "${androidSdkRoot}/build-tools/${buildToolsVersion}";

  releaseTools = with pkgs; [
    rust
    stdenv.cc
    pkg-config
    gnumake
    perl
    python3
    bash
    coreutils
    util-linux
    findutils
    diffutils
    gawk
    gnugrep
    gnused
    gnutar
    gzip
    zip
    unzip
    which
    file
    git
    openssh
    gnupg
    bubblewrap
    jq
    androidSdk
    jdk21
    gradle
    nodejs_22
  ];

  libraries = with pkgs; [ dbus openssl systemdMinimal ];
in
pkgs.mkShell {
  name = "passhkey-dev";

  packages = releaseTools ++ libraries ++ (with pkgs; [
    cacert
    wrangler
    worker-build
  ]);

  # Release builds discard the host PATH and stdenv setup hooks.
  PASSHKEY_BUILD_PATH = "${buildTools}:${pkgs.lib.makeBinPath releaseTools}";
  PASSHKEY_PKG_CONFIG_PATH = pkgs.lib.makeSearchPathOutput "dev" "lib/pkgconfig" libraries;
  PASSHKEY_LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [ pkgs.xz pkgs.zlib pkgs.stdenv.cc.cc.lib ];
  SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";

  # Use Nix-native binaries instead of worker-build's downloaded executables.
  WASM_BINDGEN_BIN = "${pkgs.wasm-bindgen-cli}/bin/wasm-bindgen";
  WASM_OPT_BIN = "${pkgs.binaryen}/bin/wasm-opt";
  ESBUILD_BIN = "${pkgs.esbuild}/bin/esbuild";

  ANDROID_HOME = androidSdkRoot;
  ANDROID_SDK_ROOT = androidSdkRoot;
  ANDROID_NDK_HOME = ndkRoot;
  NDK_HOME = ndkRoot;
  JAVA_HOME = pkgs.jdk21.home;

  # Keytool and the signer need ML-DSA support; keep Gradle on JDK 21.
  PASSHKEY_SIGNING_JAVA_HOME = pkgs.jdk25_headless.home;
  PASSHKEY_APKSIGNER_JAR = "${buildTools}/lib/apksigner.jar";

  # Allow direct Cargo builds as well as Tauri's Android driver.
  CC_aarch64_linux_android = androidCC;
  CXX_aarch64_linux_android = "${androidCC}++";
  AR_aarch64_linux_android = "${ndkBin}/llvm-ar";
  RANLIB_aarch64_linux_android = "${ndkBin}/llvm-ranlib";
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = androidCC;

  # Use Nix's patched aapt2 instead of Maven's FHS binary.
  GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${buildTools}/aapt2";

  shellHook = ''
    export PATH="${buildTools}:$PATH"
    export LD_LIBRARY_PATH="$PASSHKEY_LD_LIBRARY_PATH''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  '';
}
