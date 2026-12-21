{
  description = "CLI tool to merge KDBX (keepass) databases";

  inputs = {
    nixpkgs = {
      url = "github:NixOS/nixpkgs/nixos-26.11";
    };
    flake-utils = {
      url = "github:numtide/flake-utils";
    };
  };

  outputs =
    { self
    , nixpkgs
    , flake-utils
    ,
    }: (
      let
        buildKeepassMerge = { rustPlatform, lib, src }: rustPlatform.buildRustPackage rec {
          pname = "keepass-merge";
          version = "main";

          inherit src;

          cargoLock = {
            lockFile = src + "/Cargo.lock";
            outputHashes = {
              # This hash need to be updated everytime you bump the version of the keepass-rs
              # library.
              "keepass-0.0.0-placeholder-version" = "sha256-K6KOHpV5VVyghuczl71NX40FghOiIGWy9jGh5yienv4=";
            };
          };

          auditable = false;

          meta = with lib; {
            description = "CLI tool to merge KDBX (keepass) databases";
            homepage = "https://github.com/louib/keepass-merge";
            license = licenses.gpl3;
          };
        };
      in
      {
        nixosModules = {
          keepassMerge = { pkgs, ... }: {
            imports = [ ./nix/module/default.nix ];
            nixpkgs.overlays = [ self.overlays.default ];
          };
          default = self.nixosModules.keepassMerge;
        };

        overlays = {
          default = final: prev: {
            keepass-merge = self.packages.${final.system}.default;
            keepass-merge-script = self.packages.${final.system}.script;
          };
        };
      } // flake-utils.lib.eachDefaultSystem (
        system: (
          let
            projectName = "keepass-merge";
            overlays = [ self.overlays.default ];
            pkgs = import nixpkgs {
              inherit system overlays;
            };
          in
          {
            devShells = {
              default = pkgs.mkShell {
                buildInputs = [ pkgs.rustc pkgs.cargo ] ++ [ pkgs.shellcheck pkgs.nixpkgs-fmt pkgs.sudo pkgs.coreutils ];

                shellHook = ''
                  export RUSTFLAGS='-C target-cpu=native'
                '';
              };
            };
            packages =
              let
                inherit (pkgs) lib;
                rustPlatform = pkgs.makeRustPlatform {
                  rustc = pkgs.rustc;
                  cargo = pkgs.cargo;
                };
                keepass-merge-pkg = buildKeepassMerge {
                  inherit rustPlatform lib;
                  src = self;
                };
              in
              {
                default = keepass-merge-pkg;
                script = import ./nix/module/script.nix { keepass-merge = keepass-merge-pkg; inherit (pkgs) sudo coreutils writeShellApplication lib; };
              };
            checks = {
              build = self.packages.${system}.default;
              build-script = self.packages.${system}.script;
              #TODO comment out when keepass-rs is non git based
              # cargo-check = pkgs.runCommand "cargo-check"
              #   {
              #     src = ./.;
              #     buildInputs = [ rustToolchain ];
              #   } ''
              #   cd $src
              #   cargo check --locked
              #   touch $out
              # '';
              # cargo-clippy = pkgs.runCommand "cargo-clippy"
              #   {
              #     src = ./.;
              #     buildInputs = [ rustToolchain ];
              #   } ''
              #   cd $src
              #   cargo clippy --locked -- -D warnings
              #   touch $out
              # '';
              # cargo-test = pkgs.runCommand "cargo-test"
              #   {
              #     src = ./.;
              #     buildInputs = [ rustToolchain ];
              #   } ''
              #   cd $src
              #   cargo test --locked
              #   touch $out
              # '';
              nix-fmt = pkgs.runCommand "nix-fmt"
                {
                  src = ./.;
                } ''
                cd $src
                ${pkgs.nixpkgs-fmt}/bin/nixpkgs-fmt --check flake.nix nix/module/default.nix nix/module/script.nix
                touch $out
              '';
              shellcheck = pkgs.runCommand "shellcheck"
                {
                  src = ./.;
                } ''
                cd $src
                ${pkgs.shellcheck}/bin/shellcheck nix/module/merge_keepass.sh
                touch $out
              '';
              package-smoke-test = pkgs.runCommand "package-smoke-test"
                {
                  buildInputs = [ self.packages.${system}.default ];
                } ''
                keepass-merge --help > /dev/null
                touch $out
              '';
            } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
              # Regression test: inotifywait reports watched directories
              # with a trailing slash ("/data/"), which must still match
              # the configured path (with or without a trailing slash) for
              # top-level events only. Feed canned inotifywait output into
              # the generated monitor script with a stubbed systemctl.
              monitor-trailing-slash =
                let
                  nixos = nixpkgs.lib.nixosSystem {
                    inherit system;
                    modules = [
                      self.nixosModules.default
                      {
                        services.keepassMerge = {
                          enable = true;
                          configs = [
                            { path = "/tmp/keepass-merge-monitor-test-a"; name = "a"; }
                            { path = "/tmp/keepass-merge-monitor-test-b/"; name = "b"; }
                          ];
                        };
                      }
                    ];
                  };
                  monitorScript = nixos.config.systemd.services."keepass-merge-monitor".serviceConfig.ExecStart;
                in
                pkgs.runCommand "monitor-trailing-slash-test" { } ''
                  mkdir stub
                  printf '#!/bin/sh\necho "systemctl $@" >> %s/systemctl.log\n' "$PWD" > stub/systemctl
                  chmod +x stub/systemctl
                  cat > input.txt <<'EOF'
                  /tmp/keepass-merge-monitor-test-a/ CREATE Passwords.kdbx
                  /tmp/keepass-merge-monitor-test-a/sub/ CREATE nested.kdbx
                  /tmp/keepass-merge-monitor-test-b/ CREATE other.kdbx
                  /somewhere/else/ CREATE unrelated.kdbx
                  EOF
                  while IFS= read -r line; do
                    case "$line" in
                      *"/bin/inotifywait -m"*) echo "cat $PWD/input.txt |" ;;
                      *) echo "$line" ;;
                    esac
                  done < ${monitorScript} > monitor-canned
                  chmod +x monitor-canned
                  PATH="$PWD/stub:$PATH" ./monitor-canned > output.log 2>&1
                  cat output.log
                  cat systemctl.log
                  grep -q "start keepass-merge-a --no-block" systemctl.log
                  grep -q "start keepass-merge-b --no-block" systemctl.log
                  test "$(wc -l < systemctl.log)" = "2"
                  ! grep -q "//Passwords.kdbx" output.log
                  touch $out
                '';
            };
          }
        )
      )
    );
}
