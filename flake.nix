{
  description = "ESP32 Tang Server Development Environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs-esp-dev.url = "github:mirrexagon/nixpkgs-esp-dev";
  };

  outputs = { nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      {
        devShells.default = pkgs.mkShell {
          name = "esp32-tang-dev";

          packages = with pkgs; [
            clevis
            cmake
            curl
            esphome
            gnumake
            jose
            jq
            mbedtls
          ];

          MBEDTLS_PREFIX = "${pkgs.lib.getDev pkgs.mbedtls}";
          FORCE_COLOR = "1";
          LANG = "C.UTF-8";
          LC_ALL = "C.UTF-8";
        };
      }
    );
}
