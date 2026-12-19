# ESPHome Tang Demo

This directory contains ESPHome examples, a Docker compile script, and a Clevis
round-trip demo. The component source is in `../components/tang_server/`.

## Files

- `tang_server.yaml`, `tang_server_unattended.yaml`: Minimal local examples
  using `../components` (password mode, unattended mode).
- `esp32tang.yaml`: Full password-mode example using the GitHub component.
- `esp32tang-unattended.yaml`: Full unattended example (seed-derived keys,
  active at boot). Read the threat model in the root README first.
- `secrets.sample.yaml`: Placeholders only. Copy it to `secrets.yaml` (which is
  git-ignored) and replace every value.
- `docker-compose.yml`: Runs ESPHome in Docker from this directory.
- `esphome-compile.sh`: Stages the local component and compiles the demo YAML.
- `tang-init-demo.sh`: Activates a running device and verifies Clevis
  encrypt/decrypt against it.

## Compile Demo

From the repo root:

```bash
docker compose -f esphome-tang/docker-compose.yml run --rm esphome
```

The compose file mounts the repo at `/work` and runs
`/work/esphome-tang/esphome-compile.sh` (password-mode example). The script copies
the local component into a temporary ESPHome project and writes compile-only
secrets there. Pass `tang_server_unattended.yaml` to compile the unattended example.

```bash
docker compose -f esphome-tang/docker-compose.yml run --rm esphome \
  /work/esphome-tang/esphome-compile.sh tang_server_unattended.yaml
```

## Live Clevis Demo

After flashing a device with the ESPHome config and confirming HTTP port 80 is
reachable:

```bash
esphome-tang/tang-init-demo.sh http://<esphome-address> 'your-tang-initial-password'
```

Provision a new password-mode device with a build that sets `initial_password`.
The build succeeds without `initial_password`, but a blank device then does
not start the Tang server. Every Tang path returns `503`. Only the device log
shows why.

After provisioning, you can omit `initial_password` to reduce password exposure
in device flash. The previous image can stay in the other OTA app slot, and
the password stays in `secrets.yaml` and the ESPHome build folder on the build
host. See [Provisioning and runtime images](../README.md#provisioning-and-runtime-images).

Give the script the `tang_initial_password` used to provision the device.
The script fetches `/pub`, activates the Tang server, fetches `/adv/`, then runs a
Clevis encrypt/decrypt round trip. For an unattended device, run Clevis directly.
`clevis encrypt tang '{"url":"http://<esphome-address>"}'` works at once.

Required local commands:

```text
curl
jose
clevis
```
