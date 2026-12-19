#!/usr/bin/env bash

fail() {
  printf 'LUKS test: %s\n' "$*" >&2
  if [[ -n ${logs:-} ]]; then printf 'Logs: %s\n' "$logs" >&2; fi
  exit 1
}

require_tools() {
  local tool
  local missing=()
  for tool; do
    command -v "$tool" >/dev/null || missing+=("$tool")
  done
  if (( ${#missing[@]} )); then
    fail "Missing tools: ${missing[*]}."
  fi
}

stop_child() {
  local pid=$1 target=$1 attempt
  [[ -n "$pid" ]] || return 0
  [[ ${2:-} == group ]] && target=-$pid
  kill -TERM -- "$target" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || :
  for ((attempt = 0; attempt < 30; attempt++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  kill -KILL -- "$target" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || :
  wait "$pid" 2>/dev/null || :
}

cleanup() {
  local status=$?
  trap '' INT TERM HUP
  stop_child "${vm_pid:-}"
  stop_child "${relay_pid:-}" group
  stop_child "${shim_pid:-}"
  stop_child "${job_pid:-}" group
  if ! rm -rf -- "$work"; then status=1; fi
  exit "$status"
}

run_build() {
  local status=0
  setsid "$@" </dev/null &
  job_pid=$!
  wait "$job_pid" || status=$?
  job_pid=
  return "$status"
}

wait_log() {
  local log=$1 pattern=$2 pid=$3 deadline=$((SECONDS + $4))
  until rg -aq -- "$pattern" "$log"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      rg -aq -- "$pattern" "$log" || fail "Process exited before '$pattern'."
      return
    fi
    (( SECONDS < deadline )) || fail "Timed out waiting for '$pattern'."
    sleep 1
  done
}

start_vm() {
  local phase=$1 initrd=$2 args=$3 vm_tap=$4
  shift 4
  jq -n --arg kernel "$vm/kernel" --arg initrd "$initrd" --arg args "$args" --arg tap "$vm_tap" '{
    "boot-source": {kernel_image_path: $kernel, initrd_path: $initrd, boot_args: $args},
    "machine-config": {vcpu_count: 2, mem_size_mib: 1536},
    drives: ($ARGS.positional | to_entries | map({
      drive_id: ("disk" + (.key | tostring)),
      path_on_host: .value,
      is_root_device: false,
      is_read_only: (.key > 0)
    })),
    "network-interfaces": (if $tap == "" then [] else [{
      iface_id: "eth0", host_dev_name: $tap, guest_mac: "02:00:00:00:00:02"
    }] end)
  }' --args "$@" >"$phase.json" || fail "Cannot create the $phase VM config."
  firecracker --id "luks-test-$phase" --no-api --config-file "$phase.json" \
    </dev/null >"$logs/$phase.serial.log" 2>&1 &
  vm_pid=$!
}

tap_setup() {
  printf 'Run just tap-up from the repository root as the test user.\n' >&2
  printf 'If Just is unavailable, run the next line as root.\n' >&2
  printf '  ip tuntap add dev %q mode tap user %q && ip addr add %q dev %q && ip link set %q up\n' \
    "$tap" "$(id -un)" "$host_address" "$tap" "$tap" >&2
  printf 'For manual setup, allow input from %s in the host firewall.\n' "$tap" >&2
  fail 'The TAP device must be up, have the host address, and belong to this user.'
}

SECONDS=0
umask 077
require_tools bash chmod cp dirname flock id ip mkdir mktemp nix nproc od readlink realpath rg rm setsid sleep stat truncate
tap=${LUKS_TEST_TAP:-fctang0}
host_address=${LUKS_TEST_HOST_ADDR:-172.31.250.1/30}
guest_address=${LUKS_TEST_GUEST_ADDR:-172.31.250.2/30}
host_ip=${host_address%/*}
cidr_pattern='^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[12][0-9]|3[0-2])$'
[[ "$tap" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$ ]] || fail 'Invalid TAP interface name.'
[[ "$host_address" =~ $cidr_pattern && "$guest_address" =~ $cidr_pattern ]] \
  || fail 'Set host and guest addresses in IPv4 CIDR form.'
[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || fail 'Firecracker needs read/write access to /dev/kvm.'
[[ -c /dev/net/tun && -r /dev/net/tun && -w /dev/net/tun ]] || fail 'Need read/write access to /dev/net/tun.'
tap_sys="/sys/class/net/$tap"
[[ -r "$tap_sys/tun_flags" && -r "$tap_sys/owner" && -r "$tap_sys/flags" ]] || tap_setup
(( $(<"$tap_sys/tun_flags") & 2 && $(<"$tap_sys/flags") & 1 )) || tap_setup
[[ $(<"$tap_sys/owner") == "$(id -u)" ]] || tap_setup
tap_addresses=$(ip -4 -o addr show dev "$tap") || tap_setup
[[ "$tap_addresses" == *" inet $host_address "* ]] || tap_setup

lock="${XDG_RUNTIME_DIR:-/tmp}/esp32-tang-luks-$tap.lock"
exec {lock_fd}>>"$lock" || fail "Cannot open TAP lock: $lock."
flock -n "$lock_fd" || fail "Cannot lock TAP $tap: $lock."

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || fail 'Cannot locate the test.'
repo=$(cd -- "$here/../.." && pwd -P) || fail 'Cannot locate the repository.'
scratch=${LUKS_TEST_SCRATCH:-"${TMPDIR:-/tmp}/esp32-tang-luks-$tap"}
scratch=$(realpath -m -- "$scratch") || fail 'Cannot locate scratch directory.'
[[ "$scratch" != "$repo" && "$scratch" != "$repo/"* ]] || fail 'Use scratch space outside the worktree.'
mkdir -p -- "$scratch/tmp" || fail 'Cannot create scratch directory.'
logs="$scratch/last-run"
rm -rf -- "$logs" || fail 'Cannot remove old logs.'
mkdir -- "$logs" || fail 'Cannot create log directory.'
work=$(mktemp -d "$scratch/tmp/luks-test.XXXXXXXX") || fail 'Cannot create work directory.'
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
cd -- "$work" || fail 'Cannot enter work directory.'
export TMPDIR="$work/tmp"
mkdir -- "$TMPDIR" || fail 'Cannot create the per-run TMPDIR.'

printf 'Build the host tools and unattended Tang shim.\n'
nix_build=(nix build --no-update-lock-file --no-link --print-out-paths --impure --file "$here/default.nix")
run_build "${nix_build[@]}" host >host.path 2>"$logs/host-build.log" || fail 'Host tool build failed.'
IFS= read -r host <host.path && [[ -d "$host/tools/bin" && -d "$host/mbedtls" ]] \
  || fail 'Cannot locate the built host tools.'
export PATH="$host/tools/bin:$PATH"
require_tools c++ clevis cmake curl firecracker jose jq make socat
run_build cmake -S "$repo/tests" -B shim-build \
  -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PREFIX_PATH="$host/mbedtls" >"$logs/shim-configure.log" 2>&1 \
  || fail 'Tang shim configuration failed.'
run_build cmake --build shim-build --target tang_shim --parallel "$(nproc)" >"$logs/shim-build.log" 2>&1 \
  || fail 'Tang shim build failed.'
[[ -x shim-build/tang_shim ]] || fail 'Missing built tool: tang_shim.'
seed=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
shim-build/tang_shim --seed "$seed" >"$logs/shim.log" 2>&1 &
shim_pid=$!
wait_log "$logs/shim.log" '^PORT [0-9]+$' "$shim_pid" 10
port_line=$(rg -m1 '^PORT [0-9]+$' "$logs/shim.log") || fail 'Cannot read Tang port.'
shim_port=${port_line#PORT }
setsid socat -d -d "TCP4-LISTEN:0,bind=$host_ip,reuseaddr,fork" "TCP4:127.0.0.1:$shim_port" \
  </dev/null >"$logs/relay.log" 2>&1 &
relay_pid=$!
wait_log "$logs/relay.log" 'listening on .*:[0-9]+$' "$relay_pid" 10
listen_line=$(rg -m1 'listening on .*:[0-9]+$' "$logs/relay.log") || fail 'Cannot read the relay port.'
url="http://$host_ip:${listen_line##*:}"

printf 'Build the VM and bind the LUKS key.\n'
run_build "${nix_build[@]}" --argstr guestAddress "$guest_address" vm >vm.path 2>"$logs/vm-build.log" \
  || fail 'VM build failed.'
IFS= read -r vm <vm.path && [[ -d "$vm" ]] || fail 'Cannot locate the built VM.'
[[ -x "$vm/client/append-initrd-secrets" ]] || fail 'Missing VM tool: append-initrd-secrets.'
curl --noproxy '*' -fsS --max-time 10 "$url/adv" > adv.jws \
  || fail 'Cannot fetch the Tang advertisement.'
jq -ej '.payload' adv.jws > adv.payload || fail 'Cannot read the Tang advertisement payload.'
jose b64 dec -i adv.payload -O adv.jwks || fail 'Cannot decode the Tang advertisement.'
jq -ec '.keys[] | select(.crv == "P-256" and .key_ops == ["verify"])' adv.jwks > signing.jwk \
  || fail 'Cannot find the P-256 signing key.'
thp=$(jose jwk thp -a S256 -i signing.jwk) || fail 'Cannot compute the signing key thumbprint.'
pin=$(jq -cn --arg url "$url" --arg thp "$thp" \
  --slurpfile adv adv.jws '{ $url, $thp, adv: $adv[0] }') || fail 'Cannot create the Tang pin.'
key=$(od -An -N16 -tx1 /dev/urandom) || fail 'Cannot generate a LUKS key.'
key=${key//[[:space:]]/}
[[ ${#key} -eq 32 ]] || fail 'LUKS key has the wrong length.'
printf '%s' "$key" > key.disk || fail 'Cannot write the LUKS key.'
unset key
clevis encrypt tang "$pin" < key.disk > cryptroot.jwe 2>"$logs/bind.log" \
  || fail 'Cannot bind the LUKS key with Clevis.'
truncate -s 512 key.disk || fail 'Cannot pad the installer key disk.'
cp -- "$vm/client/initrd" client.initrd || fail 'Cannot copy the client initrd.'
chmod u+w client.initrd || fail 'Cannot make the initrd writable.'
"$vm/client/append-initrd-secrets" client.initrd \
  || fail 'Cannot add the JWE to the client initrd.'
image_bytes=$(stat -Lc %s "$vm/rootImage") || fail 'Cannot measure the root file system image.'
truncate -s "$((image_bytes + 32 * 1024 * 1024))" root.luks || fail 'Cannot create the LUKS disk.'

printf 'Format LUKS and install the root file system in the guest.\n'
start_vm install "$vm/installerInitrd" \
  'console=ttyS0 reboot=k panic=1 rd.systemd.unit=luks-test-install.target' '' \
  root.luks "$vm/rootImage" key.disk
wait_log "$logs/install.serial.log" 'LUKS-INSTALL-OK' "$vm_pid" 300
deadline=$((SECONDS + 30))
while kill -0 "$vm_pid" 2>/dev/null; do
  (( SECONDS < deadline )) || fail 'Installer did not exit after reboot.'
  sleep 1
done
wait "$vm_pid" || fail 'Installer Firecracker failed.'
vm_pid=
rm -- key.disk || fail 'Cannot remove installer key disk.'

client=$(readlink -f "$vm/client") || fail 'Cannot locate the NixOS system closure.'
boot_args="$(<"$vm/client/kernel-params") reboot=k panic=1 init=$client/init"

printf 'Boot with Tang online.\n'
cp --reflink=auto -- root.luks online.luks || fail 'Cannot copy the installed disk.'
start_vm online client.initrd "$boot_args" "$tap" online.luks
wait_log "$logs/online.serial.log" 'LUKS-TANG-OK' "$vm_pid" 180
rg -q 'POST /rec/.* -> 200$' "$logs/shim.log" || fail 'No successful Tang recovery request.'
stop_child "$vm_pid"
vm_pid=

printf 'Boot the same disk with Tang stopped.\n'
stop_child "$shim_pid"
shim_pid=
stop_child "$relay_pid" group
relay_pid=
start_vm offline client.initrd "$boot_args" "$tap" root.luks
wait_log "$logs/offline.serial.log" 'Please enter passphrase.*cryptroot|LUKS-TANG-OK' "$vm_pid" 180
deadline=$((SECONDS + 10))
while (( SECONDS < deadline )); do
  kill -0 "$vm_pid" 2>/dev/null || fail 'Offline VM exited instead of waiting for a passphrase.'
  if rg -aq 'LUKS-TANG-OK' "$logs/offline.serial.log"; then fail 'Root unlocked without Tang.'; fi
  sleep 1
done
if rg -aq 'LUKS-TANG-OK' "$logs/offline.serial.log"; then fail 'Root unlocked without Tang.'; fi
kill -0 "$vm_pid" 2>/dev/null || fail 'Offline VM exited instead of waiting for a passphrase.'

printf 'PASS: Tang unlocked LUKS online; offline boot waited for a passphrase (%ss).\n' "$SECONDS"
printf 'Logs: %s\n' "$logs"
