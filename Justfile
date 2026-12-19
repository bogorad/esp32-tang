set shell := ["bash", "-c"]
set default-list

export LUKS_TEST_TAP := if env_var_or_default("LUKS_TEST_TAP", "") == "" { "fctang0" } else { env_var("LUKS_TEST_TAP") }
export LUKS_TEST_HOST_ADDR := if env_var_or_default("LUKS_TEST_HOST_ADDR", "") == "" { "172.31.250.1/30" } else { env_var("LUKS_TEST_HOST_ADDR") }
export LUKS_TEST_GUEST_ADDR := if env_var_or_default("LUKS_TEST_GUEST_ADDR", "") == "" { "172.31.250.2/30" } else { env_var("LUKS_TEST_GUEST_ADDR") }

# Start the LUKS test TAP device and allow input in the firewall.
tap-up: (_tap "up")

# Remove the LUKS test TAP device and its firewall rule.
tap-down: (_tap "down")

# Show the LUKS test TAP device and firewall rule.
tap-status: (_tap "status")

# Run the LUKS boot test (needs KVM and a TAP device).
test-luks:
    #!/usr/bin/env bash
    tap=$LUKS_TEST_TAP
    if [[ ! "$tap" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$ ]]; then
        printf 'Invalid TAP interface name: %s\n' "$tap" >&2
        exit 1
    fi
    flags=/sys/class/net/$tap/tun_flags
    if [[ ! -r "$flags" ]] || ! tun_flags=$(<"$flags") || (( !(tun_flags & 2) )); then
        printf 'TAP %s is not present. Run just tap-up first.\n' "$tap" >&2
        exit 1
    fi
    exec tests/luks/run.sh

# Run the host tests.
test:
    tests/run.sh

# Validate the ESPHome config.
test-esphome:
    tests/esphome_config.sh

# Manage the TAP device and its firewall rule.
_tap action:
    #!/usr/bin/env bash
    action={{quote(action)}}
    tap=$LUKS_TEST_TAP
    tap_sys=/sys/class/net/$tap
    if [[ ! "$tap" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$ ]]; then
        printf 'Invalid TAP interface name: %s\n' "$tap" >&2
        exit 1
    fi

    report_rule() {
        local state
        case "$action/$2" in
            up/no) state=added ;;
            down/yes) state=removed ;;
            */yes) state=present ;;
            */no) state='not present' ;;
        esac
        printf 'Firewall rule for %s (%s) is %s.\n' "$tap" "$1" "$state"
    }

    iptables_rule() {
        local line present=no
        local -a rule=(-i "$tap" -j nixos-fw-accept)
        while IFS= read -r line; do
            [[ "$line" == "-A nixos-fw -i $tap -j nixos-fw-accept" ]] || continue
            present=yes
            if [[ "$action" == down ]]; then
                sudo iptables -w 5 -D nixos-fw "${rule[@]}" || return "$?"
            fi
        done <<< "$1"
        if [[ "$action" == up && "$present" == no ]]; then
            sudo iptables -w 5 -I nixos-fw 1 "${rule[@]}" || return "$?"
        fi
        report_rule iptables "$present"
    }

    nft_rule() {
        local rules match iface verdict marker key handle extra present=no
        rules=$("${firewall_sudo[@]}" nft -a list chain inet nixos-fw input) || return "$?"
        while read -r match iface verdict marker key handle extra; do
            [[ "$match" == iifname && ( "$iface" == "\"$tap\"" || "$iface" == "$tap" ) \
                && "$verdict" == accept && "$marker" == '#' && "$key" == handle \
                && "$handle" =~ ^[0-9]+$ && -z "$extra" ]] || continue
            present=yes
            if [[ "$action" == down ]]; then
                sudo nft delete rule inet nixos-fw input handle "$handle" || return "$?"
            fi
        done <<< "$rules"
        if [[ "$action" == up && "$present" == no ]]; then
            sudo nft insert rule inet nixos-fw input iifname "\"$tap\"" accept || return "$?"
        fi
        report_rule nftables "$present"
    }

    firewall() {
        local rules tables iptables_status=0
        local -a firewall_sudo=(sudo)
        if [[ "$action" == status ]]; then firewall_sudo+=(-n); fi
        if command -v iptables >/dev/null; then
            rules=$("${firewall_sudo[@]}" iptables -w 5 -S 2>&1) || iptables_status=$?
            if (( iptables_status == 0 )) && [[ $'\n'$rules$'\n' == *$'\n-N nixos-fw\n'* ]]; then
                iptables_rule "$rules"
                return "$?"
            fi
        fi
        if command -v nft >/dev/null; then
            tables=$("${firewall_sudo[@]}" nft list tables) || return "$?"
            if [[ $'\n'$tables$'\n' == *$'\ntable inet nixos-fw\n'* ]]; then
                nft_rule
                return "$?"
            fi
        fi
        if (( iptables_status != 0 )) && [[ "$rules" != *'Table does not exist'* ]]; then
            printf '%s\n' "$rules" >&2
            return "$iptables_status"
        fi
        if [[ "$action" == up ]]; then
            printf 'No supported NixOS firewall found. Add an input rule for %s by hand.\n' "$tap"
        else
            report_rule 'no supported NixOS firewall found' no
        fi
    }

    link_exists=0
    if [[ -e "$tap_sys" ]]; then
        if [[ -r "$tap_sys/tun_flags" ]]; then
            tun_flags=$(<"$tap_sys/tun_flags") || exit "$?"
            if (( tun_flags & 2 )); then link_exists=1; fi
        fi
        if (( !link_exists )) && [[ "$action" != status ]]; then
            printf 'Interface %s exists and is not a TAP device.\n' "$tap" >&2
            exit 1
        fi
    fi
    if (( link_exists )); then
        owner=$(<"$tap_sys/owner") || exit "$?"
        if [[ "$action" != status ]]; then
            uid=$(id -u) || exit "$?"
            if [[ "$owner" != "$uid" ]]; then
                printf 'TAP %s belongs to UID %s. Use a TAP owned by the current user.\n' "$tap" "$owner" >&2
                exit 1
            fi
        fi
    fi

    case "$action" in
        up)
            if (( link_exists )); then
                printf 'TAP %s is already present.\n' "$tap"
            else
                user=$(id -un) || exit "$?"
                sudo ip tuntap add dev "$tap" mode tap user "$user" || exit "$?"
                printf 'Created TAP %s for %s.\n' "$tap" "$user"
            fi
            addresses=$(ip -4 -o addr show dev "$tap") || exit "$?"
            if [[ "$addresses" != *" inet $LUKS_TEST_HOST_ADDR "* ]]; then
                sudo ip addr add "$LUKS_TEST_HOST_ADDR" dev "$tap" || exit "$?"
            fi
            flags=$(<"$tap_sys/flags") || exit "$?"
            if (( !(flags & 1) )); then
                sudo ip link set "$tap" up || exit "$?"
            fi
            printf 'TAP %s is up with %s.\n' "$tap" "$LUKS_TEST_HOST_ADDR"
            firewall
            ;;
        down)
            firewall || exit "$?"
            if (( link_exists )); then
                sudo ip tuntap del dev "$tap" mode tap || exit "$?"
                printf 'Removed TAP %s.\n' "$tap"
            else
                printf 'TAP %s is not present.\n' "$tap"
            fi
            ;;
        status)
            if (( link_exists )); then
                flags=$(<"$tap_sys/flags") || exit "$?"
                state=down
                if (( flags & 1 )); then state=up; fi
                printf 'TAP %s is %s. Owner UID %s.\n' "$tap" "$state" "$owner"
                ip -brief addr show dev "$tap" || exit "$?"
            else
                printf 'TAP %s is not present.\n' "$tap"
            fi
            firewall || {
                status=$?
                printf 'Could not check the firewall rule for %s with sudo -n.\n' "$tap" >&2
                exit "$status"
            }
            ;;
        *) exit 2 ;;
    esac
