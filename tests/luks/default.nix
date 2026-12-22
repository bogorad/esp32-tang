{
  nixpkgs ? null,
  system ? builtins.currentSystem,
  guestAddress ? "172.31.250.2/30",
}:

let
  lock = builtins.fromJSON (builtins.readFile ../../flake.lock);
  lockedNixpkgs = lock.nodes.${lock.nodes.${lock.root}.inputs.nixpkgs}.locked;
  source = if nixpkgs == null then (builtins.fetchTree lockedNixpkgs).outPath else nixpkgs.outPath;
  pkgs = import source { inherit system; };
  mbedtls4 = import ../nix/mbedtls4.nix { inherit pkgs; };

  vm = module: import (source + "/nixos/lib/eval-config.nix") {
    inherit system pkgs;
    modules = [
      (source + "/nixos/modules/profiles/minimal.nix")
      {
        boot.initrd.systemd.enable = true;
        boot.initrd.availableKernelModules = [ "virtio_mmio" "virtio_blk" "virtio_net" ];
        boot.loader.grub.enable = false;
        boot.kernelParams = [ "console=ttyS0" ];
        system.stateVersion = "25.05";
      }
      module
    ];
  };

  installer = vm {
    fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
    boot.initrd.luks.forceLuksSupportInInitrd = true;
    boot.initrd.kernelModules = [ "cbc" "dm_crypt" ];
    boot.initrd.systemd = {
      storePaths = [ "${pkgs.cryptsetup}/bin/cryptsetup" ];
      targets.luks-test-install.requires = [ "luks-test-install.service" ];
      services.luks-test-install = {
        requires = [ "dev-vda.device" "dev-vdb.device" "dev-vdc.device" ];
        after = [ "dev-vda.device" "dev-vdb.device" "dev-vdc.device" ];
        onFailure = [ "reboot.target" ];
        path = [ pkgs.coreutils pkgs.cryptsetup pkgs.systemd ];
        script = builtins.readFile ./install-root.sh;
        serviceConfig = {
          Type = "oneshot";
          StandardOutput = "journal+console";
          StandardError = "journal+console";
        };
      };
    };
  };

  client = vm {
    fileSystems."/" = { device = "/dev/mapper/cryptroot"; fsType = "ext4"; };
    boot.loader.supportsInitrdSecrets = true;
    boot.initrd = {
      luks.devices.cryptroot.device = "/dev/vda";
      clevis = {
        enable = true;
        useTang = true;
        devices.cryptroot.secretFile = "/proc/self/cwd/cryptroot.jwe";
      };
      systemd.network = {
        enable = true;
        networks."10-tang" = {
          matchConfig.Driver = "virtio_net";
          address = [ guestAddress ];
          linkConfig.RequiredForOnline = "routable";
        };
      };
      systemd.services.cryptsetup-clevis-cryptroot.serviceConfig.StandardError = "journal+console";
    };
    systemd.services.luks-tang-proof = {
      wantedBy = [ "multi-user.target" ];
      path = [ pkgs.coreutils pkgs.util-linux ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = pkgs.writeShellScript "assert-luks-test-root" (builtins.readFile ./assert-root.sh);
        StandardOutput = "journal+console";
        StandardError = "journal+console";
      };
    };
  };

  clientSystem = client.config.system.build.toplevel;
  rootImage = pkgs.callPackage (source + "/nixos/lib/make-ext4-fs.nix") {
    storePaths = [ clientSystem ];
    volumeLabel = "tang-test-root";
  };
in
{
  host = pkgs.linkFarm "luks-test-host" {
    tools = pkgs.buildEnv {
      name = "luks-test-tools";
      paths = with pkgs; [ clevis cmake curl firecracker gcc gnumake jose jq socat ];
      pathsToLink = [ "/bin" ];
    };
    mbedtls = pkgs.lib.getDev mbedtls4;
  };
  vm = pkgs.linkFarm "luks-test-vm" {
    client = clientSystem;
    kernel = "${client.config.system.build.kernel.dev}/vmlinux";
    installerInitrd = "${installer.config.system.build.initialRamdisk}/initrd";
    rootImage = rootImage;
  };
}
