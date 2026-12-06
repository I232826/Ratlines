# A Debian PC for testnet/run-installer.sh: sh is dash, a user with sudo,
# systemctl a stand-in (no systemd in a container).
FROM debian:stable-slim
# Stationary, whatever the host is (a laptop says so in /sys).
ENV RATLINES_CHASSIS=stationary
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates sudo iproute2 iptables e2fsprogs && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash rafe && echo 'rafe ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/rafe \
 && printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl && chmod +x /usr/local/bin/systemctl
