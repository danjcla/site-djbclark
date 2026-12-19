{ pkgs }:
pkgs.stdenv.mkDerivation {
  pname = "signal-cli-native";
  version = "0.14.11";
  src = pkgs.fetchurl {
    url = "https://github.com/AsamK/signal-cli/releases/download/v0.14.11/signal-cli-0.14.11-Linux-native.tar.gz";
    hash = "sha256-7CfmR6JPwwj6U4ve3F5HuzAp1HNpk/OgZ+X/o7g0MQo=";
  };
  nativeBuildInputs = [ pkgs.autoPatchelfHook ];
  buildInputs = [ pkgs.zlib ];
  sourceRoot = ".";
  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    install -Dm755 signal-cli "$out/bin/signal-cli"
    runHook postInstall
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    fixture=$(mktemp -d)
    version=$("$out/bin/signal-cli" --config "$fixture" --version)
    test "$version" = 'signal-cli 0.14.11'
    runHook postInstallCheck
  '';
  meta.platforms = [ "x86_64-linux" ];
}
