{
  lib,
  stdenvNoCC,
  fetchurl,
}:
let
  version = "1.38.0";
  arch = stdenvNoCC.hostPlatform.go.GOARCH;
  hashes = {
    amd64 = {
      test = "sha256-ief9mlVVdaxaK6mgk0dPuwlLomktQez/vheasGdIeyk=";
      kubectl = "sha256-GSYWnnzGtNtBFX6lRPtSPvK/YQYC0mhYOeVij+qcbN0=";
    };
    arm64 = {
      test = "sha256-92TKHcCh1OGQbxwpgpsgXKThItc4T9uJWIERE1AiRdE=";
      kubectl = "sha256-Iht+F+dVaKa2X4xz6MLbU5J4TACDMouD6cgOYDgX7uA=";
    };
  };
in
stdenvNoCC.mkDerivation {
  pname = "kubernetes-conformance-tools";
  inherit version;

  # e2e.test, ginkgo and kubectl are static Go binaries.
  srcs = [
    (fetchurl {
      url = "https://dl.k8s.io/v${version}/kubernetes-test-linux-${arch}.tar.gz";
      hash = hashes.${arch}.test;
    })
    (fetchurl {
      url = "https://dl.k8s.io/release/v${version}/bin/linux/${arch}/kubectl";
      hash = hashes.${arch}.kubectl;
    })
  ];

  dontUnpack = true;
  dontFixup = true;

  installPhase = ''
    mkdir -p $out/bin
    for src in $srcs; do
      case $src in
        *.tar.gz) tar -xzf $src -C $out/bin --strip-components=3 kubernetes/test/bin/e2e.test kubernetes/test/bin/ginkgo ;;
        *) install -m 0755 $src $out/bin/kubectl ;;
      esac
    done
  '';

  meta = {
    description = "Kubernetes ${version} e2e.test, ginkgo and kubectl";
    homepage = "https://kubernetes.io";
    license = lib.licenses.asl20;
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
