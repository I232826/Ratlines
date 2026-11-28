# Test image for virtual Ratlines nodes.
#
# The binaries are built on the host by run.sh and copied in, rather
# than compiled in a builder stage. That keeps this image small, which
# matters on hosts where the Docker root filesystem is tight.
FROM alpine:3.20
# iproute2 and wireguard-tools are for inspecting state during tests;
# the agent talks netlink directly. iptables is what the agent's packet
# filter shells out to — without it directionality is never enforced.
# util-linux: unshare, nsenter, runuser for the job tests' stand-in podman.
RUN apk add --no-cache iproute2 wireguard-tools iputils curl jq iptables util-linux util-linux-misc busybox-extras
COPY bin/ratlines-agent bin/ratlines-coord /usr/local/bin/
