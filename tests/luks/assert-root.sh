#!/usr/bin/env bash

root_device=$(findmnt -nro SOURCE --mountpoint /) || exit 1
root_type=$(findmnt -nro FSTYPE --mountpoint /) || exit 1
actual_device=$(readlink -e "$root_device") || exit 1
expected_device=$(readlink -e /dev/mapper/cryptroot) || exit 1
[[ "$root_type" == ext4 && "$actual_device" == "$expected_device" ]] || exit 1
printf 'LUKS-TANG-OK\n'
