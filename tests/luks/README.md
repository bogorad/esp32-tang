# LUKS boot test

This test boots a NixOS root on LUKS with the systemd initrd and
`boot.initrd.clevis`. With Tang online, the host shim must serve a successful
`/rec/` request and a stage-2 unit must verify that `/` is ext4 on
`/dev/mapper/cryptroot` before it prints `LUKS-TANG-OK`. With Tang stopped, a
fresh boot from the same disk image must ask for the `cryptroot` passphrase and
stay at the prompt for ten seconds without printing the success marker. The
driver does not enter the passphrase.

## Host setup

Use an x86-64 Linux host with Nix (flakes enabled), Bash, iproute2, ripgrep,
util-linux, and read/write access to `/dev/kvm` and `/dev/net/tun`.
Firecracker needs KVM; there is no software emulation fallback.

Create a persistent TAP once. Run these commands as root; replace `TEST_USER`
with the account that will run the test:

```bash
ip tuntap add dev fctang0 mode tap user TEST_USER
ip addr add 172.31.250.1/30 dev fctang0
ip link set fctang0 up
```

Allow TCP input from `fctang0` to `172.31.250.1` in the host firewall. The
listener uses a free port, so do not assume port 80. No forwarding, DHCP, or
gateway is needed. The test does not change host network settings.

## Run

```bash
tests/luks/run.sh
```

- `LUKS_TEST_TAP`: TAP name, default `fctang0`.
- `LUKS_TEST_HOST_ADDR`: host TAP address with prefix, default `172.31.250.1/30`.
- `LUKS_TEST_GUEST_ADDR`: guest address with prefix, default `172.31.250.2/30`.
- `LUKS_TEST_SCRATCH`: dedicated scratch directory outside the worktree, default
  `$HOME/tmp/cxsl-luks-test`. Logs in `last-run/` replace logs from the previous
  run. The driver removes per-run files in `tmp/`, including disks and Nix
  output links.

## How it works

1. Nix uses the nixpkgs revision in `flake.lock` without updating it. CMake
   builds the existing Tang shim with mbedTLS 3. The shim uses a fixed test
   seed for its unattended P-256 keys. A TCP relay listens on the host TAP
   address because the shim itself listens only on loopback.
2. The driver fetches `/adv` from the local relay and calculates the signing
   key thumbprint. `clevis encrypt tang` uses that advertisement and thumbprint
   to bind a fresh LUKS key. The JWE contains the TAP URL. The NixOS
   `append-initrd-secrets` tool adds the JWE to the client initrd at run time.
3. Nix builds an ext4 image with the entire client system closure. An installer
   microVM formats a raw disk with LUKS and writes the image through the mapped
   device. The guest has the raw key only during installation. The host needs
   no loop devices or root access.
4. Firecracker boots the uncompressed x86-64 ELF `vmlinux` from the NixOS
   kernel's `dev` output and the NixOS initrd directly. The client initrd
   configures its virtio-MMIO network adapter with the static guest address.
   The online boot uses a copy of the installed disk so it cannot change the
   starting image for the offline boot. Only one guest uses the TAP at a time.

## Flake and CI

To expose the build artifacts, import `./tests/luks` with
`{ inherit nixpkgs system; }` and export its `host` and `vm` derivations as
packages for `x86_64-linux`. Run the Bash driver outside the Nix build sandbox;
building the packages alone does not run the test.

Use a Linux CI runner with KVM and TAP support. In a privileged setup step,
create the TAP and configure the address and firewall as shown above. Run
`tests/luks/run.sh` as the non-root runner user. Retain `last-run/` as an
artifact, including on failure. Delete the TAP in an always-run teardown
step if the runner is reused.
