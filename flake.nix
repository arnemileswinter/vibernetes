{
  description = "Vibernetes: a Kubernetes distribution in one Rust binary";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/1fbe61b5b2777efca71359c92e61e1a638760997";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      forAllSystems =
        f: lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: f nixpkgs.legacyPackages.${system});
      version = (lib.importTOML ./Cargo.toml).workspace.package.version;
      rustSrc = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./clippy.toml
          ./rustfmt.toml
          ./.config/nextest.toml
          ./crates
          ./vendor
        ];
      };
      commit = self.shortRev or self.dirtyShortRev or "unknown";
      # `stamped` puts the commit into the binary, so every commit builds anew.
      mkPackage =
        pkgs: stamped:
        pkgs.rustPlatform.buildRustPackage {
          nativeBuildInputs = [ pkgs.protobuf ];
          pname = "vibernetes";
          inherit version;
          src = rustSrc;
          cargoLock.lockFile = ./Cargo.lock;
          # nixpkgs' cargo hook demands a system AWS-LC. Build the source the
          # crate carries, pinned by Cargo.lock, as cargo does outside nix; it
          # also links statically, which the musl variant needs.
          postConfigure = "export AWS_LC_SYS_USE_SYSTEM=0";
          env = {
            V8S_VERSION = version;
          }
          // lib.optionalAttrs stamped { V8S_COMMIT = commit; };
          # Tests run in checks.package, not on every install.
          doCheck = false;
          # It ends a test that hangs, see .config/nextest.toml.
          useNextest = true;
          meta = {
            description = "Kubernetes distribution in one Rust binary";
            license = lib.licenses.asl20;
            mainProgram = "vibernetes";
            platforms = lib.platforms.linux;
          };
        };
      # Names the commit to a binary built without it, which a commit that
      # leaves the Rust sources alone therefore does not rebuild.
      withCommit =
        pkgs: unstamped:
        pkgs.runCommand "vibernetes-${version}"
          {
            pname = "vibernetes";
            inherit version;
            inherit (unstamped) meta;
            nativeBuildInputs = [ pkgs.makeBinaryWrapper ];
            passthru = { inherit unstamped; };
          }
          ''
            makeBinaryWrapper ${unstamped}/bin/vibernetes $out/bin/vibernetes \
              --inherit-argv0 --set V8S_COMMIT ${commit}
          '';
    in
    {
      packages = forAllSystems (
        pkgs:
        rec {
          vibernetes = withCommit pkgs (mkPackage pkgs false);
          # Linked statically against musl; this is what a release ships: one
          # file, the commit in it.
          vibernetes-static = mkPackage pkgs.pkgsStatic true;
          default = vibernetes;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
          # For aarch64 machines that an x86-64 one builds for, without emulation.
          vibernetes-aarch64 =
            let
              cross = pkgs.pkgsCross.aarch64-multiplatform;
            in
            withCommit cross (mkPackage cross false);
          # Upstream conformance binaries at the Kubernetes version under test.
          conformance-tools = pkgs.callPackage ./nix/conformance-tools.nix { };
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.vibernetes.unstamped;
        in
        {
          # Builds the release binary and runs the tests in its checkPhase.
          package = package.overrideAttrs { doCheck = true; };

          clippy = package.overrideAttrs (old: {
            pname = "vibernetes-clippy";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
            buildPhase = "cargo clippy --workspace --all-targets --offline -- -D warnings";
            doCheck = false;
            installPhase = "touch $out";
          });

          fmt =
            pkgs.runCommand "vibernetes-fmt"
              {
                nativeBuildInputs = [
                  pkgs.cargo
                  pkgs.rustfmt
                  pkgs.nixfmt
                ];
              }
              ''
                cd ${rustSrc}
                cargo fmt --all --check
                nixfmt --check ${./flake.nix} ${./nix/module.nix} ${./nix/images.nix} ${./nix/node-flags.nix} ${./nix/server-flags.nix} ${./nix/conformance-tools.nix} ${./nix/tests/cluster.nix} ${./nix/tests/server-only.nix} ${./nix/tests/manifests.nix}
                touch $out
              '';
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
          cluster = pkgs.testers.runNixOSTest (
            import ./nix/tests/cluster.nix { module = self.nixosModules.default; }
          );
          server-only = pkgs.testers.runNixOSTest (
            import ./nix/tests/server-only.nix { module = self.nixosModules.default; }
          );
        }
      );

      # The dev-loop cluster runs the cargo-built binary and is driven by
      # nix/tests/vm; see docs/testing.md.
      legacyPackages.x86_64-linux.vm-cluster = nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest (
        import ./nix/tests/cluster.nix {
          module = ./nix/module.nix;
          dev = true;
        }
      );
      # The same with three servers, for nix/tests/ha-check.
      legacyPackages.x86_64-linux.vm-cluster-ha =
        nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest
          (
            import ./nix/tests/cluster.nix {
              module = ./nix/module.nix;
              dev = true;
              servers = 3;
            }
          );
      # The same with an emulated aarch64 agent, for nix/tests/aarch64-check.
      legacyPackages.x86_64-linux.vm-cluster-aarch64-agent =
        nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest
          (
            import ./nix/tests/cluster.nix {
              module = ./nix/module.nix;
              dev = true;
              agentSystem = "aarch64-linux";
            }
          );

      # For nix/tests/csi-check and nix/tests/monitoring-check.
      legacyPackages.x86_64-linux.test-manifests =
        nixpkgs.legacyPackages.x86_64-linux.callPackage ./nix/tests/manifests.nix
          { };

      devShells = forAllSystems (
        pkgs:
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustc
              cargo
              clippy
              rustfmt
              rust-analyzer
              cargo-deny
              cargo-nextest
              pkg-config
              protobuf
              kubectl
              qemu_kvm
            ];
            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
            shellHook = ''
              export CARGO_TARGET_DIR="''${CARGO_TARGET_DIR:-$HOME/.cache/vibernetes-target}"
            '';
          };
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
          # Builds for aarch64 on x86_64: `cargo build` in it needs no flags.
          aarch64 =
            let
              cross = pkgs.pkgsCross.aarch64-multiplatform;
              cc = "${cross.stdenv.cc}/bin/${cross.stdenv.cc.targetPrefix}";
            in
            pkgs.mkShell {
              packages = [
                cross.buildPackages.rustc
                pkgs.cargo
                pkgs.pkg-config
                pkgs.protobuf
              ];
              CARGO_BUILD_TARGET = "aarch64-unknown-linux-gnu";
              CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER = "${cc}cc";
              CC_aarch64_unknown_linux_gnu = "${cc}cc";
              CXX_aarch64_unknown_linux_gnu = "${cc}c++";
              AR_aarch64_unknown_linux_gnu = "${cc}ar";
              shellHook = ''
                export CARGO_TARGET_DIR="''${CARGO_TARGET_DIR:-$HOME/.cache/vibernetes-target}"
              '';
            };
        }
      );

      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.vibernetes.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.vibernetes;
        };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
