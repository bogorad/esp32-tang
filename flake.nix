{
  description = "ESP32 Tang Server Development Environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs-esp-dev.url = "github:mirrexagon/nixpkgs-esp-dev";
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        supportsLuksTest = system == "x86_64-linux";
        mbedtls4 = import ./tests/nix/mbedtls4.nix { inherit pkgs; };
        luks = import ./tests/luks { inherit nixpkgs system; };
        luksBootstrapTools = with pkgs; [ bash coreutils iproute2 ripgrep util-linux ];
        luksTest = pkgs.writeShellScript "luks-test" ''
          export PATH="${pkgs.lib.makeBinPath luksBootstrapTools}:${luks.host}/tools/bin:$PATH"
          exec ${pkgs.bash}/bin/bash ${self}/tests/luks/run.sh
        '';
      in
      {
        devShells.default = pkgs.mkShell {
          name = "esp32-tang-dev";

          packages = (with pkgs; [
            clevis
            cmake
            curl
            esphome
            gnumake
            jose
            jq
            mbedtls4
          ]) ++ pkgs.lib.optionals supportsLuksTest (luksBootstrapTools ++ [ pkgs.firecracker pkgs.socat ]);

          MBEDTLS_PREFIX = "${pkgs.lib.getDev mbedtls4}";
          FORCE_COLOR = "1";
          LANG = "C.UTF-8";
          LC_ALL = "C.UTF-8";
        };
        packages = {
          mbedtls4 = mbedtls4;
        } // pkgs.lib.optionalAttrs supportsLuksTest {
          luks-host = luks.host;
          luks-vm = luks.vm;
        };
      } // pkgs.lib.optionalAttrs supportsLuksTest {
        apps.luks-test = {
          type = "app";
          program = "${luksTest}";
        };
      }
    );
}
