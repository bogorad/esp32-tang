#!/usr/bin/env bash

cryptsetup luksFormat --batch-mode --keyfile-size 32 /dev/vda /dev/vdc || exit 1
cryptsetup open --keyfile-size 32 --key-file /dev/vdc /dev/vda cryptroot || exit 1
dd if=/dev/vdb of=/dev/mapper/cryptroot bs=4M conv=fsync status=none || exit 1
cryptsetup close cryptroot || exit 1
printf 'LUKS-INSTALL-OK\n'
systemctl --no-block reboot
