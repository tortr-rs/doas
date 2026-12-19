#!/bin/sh
# builds doas with clang and lld, static, on c.h. install it setuid root:
#   install -o root -g root -m 4755 doas /usr/bin/doas
set -e
cd "$(dirname "$0")"
CC=${CC:-cc}
$CC -std=gnu11 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-empty-body -Wno-missing-field-initializers -Wno-deprecated-non-prototype \
    -static -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
    -fno-pie -ffunction-sections -fdata-sections -fuse-ld=lld -Wl,--gc-sections -Wl,-s -Wl,-z,norelro \
    "$@" -o doas doas.c
