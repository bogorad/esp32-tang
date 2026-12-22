# LUKS boot test

The test uses the supported ESP32 Tang host core with mbedTLS 4.1.1. The
component target is a classic ESP32 or ESP32-C6 with ESP-IDF 6.1.1 or later and
ESPHome 2026.12.1 or later. Users of other chips or older versions must use the
git tag `before-idf61-only`.

This test boots a NixOS root on LUKS with the systemd initrd and
`boot.initrd.clevis`. With Tang online, the host shim must serve a successful
`/rec/` request and a stage-2 unit must verify that `/` is ext4 on
`/dev/mapper/cryptroot` before it prints `LUKS-TANG-OK`. With Tang stopped, a
fresh boot from the same disk image must ask for the `cryptroot` passphrase and
stay at the prompt for ten seconds without printing the success marker. The
driver does not enter the passphrase.

## Host setup

Use an x86-64 Linux host with Nix (flakes enabled) and read/write access to
`/dev/kvm` and `/dev/net/tun`. The flake app and development shell supply
Bash, coreutils, iproute2, ripgrep, and util-linux. Install these tools on the
host if you run the driver directly outside the development shell.
Firecracker needs KVM; there is no software emulation fallback.

From the repository root, start and check the TAP as the user who will run the
test.

```bash
just tap-up
just tap-status
```

Run `just tap-down` after the test. Starting and stopping the TAP uses `sudo`
for the device and the NixOS firewall rule tagged `esp32-tang-luks-test`.
`just tap-status` uses `sudo -n` to check for that rule and reports an untagged
accept rule separately. On other firewalls, add and remove the input rule by
hand. The listener uses a free TCP port. No forwarding, DHCP, or gateway is
needed.

If Just is unavailable, create the default TAP with the commands below. Allow
input from `fctang0` in the host firewall. After the test, remove that rule and
run `sudo ip tuntap del dev fctang0 mode tap`.

```bash
sudo ip tuntap add dev fctang0 mode tap user "$(id -un)"
sudo ip addr add 172.31.250.1/30 dev fctang0
sudo ip link set fctang0 up
```

## Run

```bash
just test-luks
make test-luks
nix run --no-update-lock-file .#luks-test
```

You can also run `tests/luks/run.sh` directly.

- `LUKS_TEST_TAP`: TAP name, default `fctang0`.
- `LUKS_TEST_HOST_ADDR`: host TAP address with prefix, default `172.31.250.1/30`.
- `LUKS_TEST_GUEST_ADDR`: guest address with prefix, default `172.31.250.2/30`.
- `LUKS_TEST_SCRATCH`: dedicated scratch directory outside the worktree, default
  `${TMPDIR:-/tmp}/esp32-tang-luks-<tap>`. Logs in `last-run/` replace logs from
  the previous run. The driver removes per-run files in `tmp/`, including disks.

The driver locks the TAP with `${XDG_RUNTIME_DIR:-/tmp}/esp32-tang-luks-<tap>.lock`.
Use a dedicated scratch directory for each TAP when you run tests in parallel.

## How it works

1. Nix uses the nixpkgs revision in `flake.lock` without updating it. CMake
   builds the existing Tang shim with mbedTLS 4.1.1. The shim uses a fixed test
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

On `x86_64-linux`, the flake exports `luks-host` and `luks-vm` as packages.
The `luks-test` app runs the Bash driver outside the Nix build sandbox.

The `luks-boot` job in `.github/workflows/ci.yml` enables KVM and configures
the TAP on an Ubuntu runner. It runs the driver as the runner user and
uploads `last-run/` as the `luks-boot-logs` artifact if the job fails.
