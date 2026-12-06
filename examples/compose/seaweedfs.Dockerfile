# SeaweedFS repackaged FROM scratch: only the static `weed` binary from the
# official image (pinned by multi-arch digest), CA certificates and an empty
# data directory. No shell, no package manager. Runs as an unprivileged UID.

FROM docker.io/chrislusf/seaweedfs:4.56@sha256:01e431db4f26c46be5c9a038e52931e7a067066b4d1fa3cbf08f720481f8466d AS upstream
# Fail the build if the upstream binary ever stops being static. Then stage
# the runtime file system with its final owners, modes and mtimes, copied as
# one layer (COPY --chmod is not applied to directories by every builder):
# root-owned read-only binary, /data for the weed user only, and /tmp with
# the sticky bit (compose mounts a tmpfs there). SOURCE_DATE_EPOCH: see the
# Hush Dockerfile.
ARG SOURCE_DATE_EPOCH
RUN if ldd /usr/bin/weed >/dev/null 2>&1; then echo "weed is dynamically linked" >&2; exit 1; fi \
 && mkdir -p /rootfs/etc/ssl/certs /rootfs/data /rootfs/tmp \
 && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ \
 && cp /usr/bin/weed /rootfs/weed \
 && chown -R 0:0 /rootfs \
 && chown 10001:10001 /rootfs/data \
 && chmod 0755 /rootfs /rootfs/etc /rootfs/etc/ssl /rootfs/etc/ssl/certs \
 && chmod 0644 /rootfs/etc/ssl/certs/ca-certificates.crt \
 && chmod 0555 /rootfs/weed \
 && chmod 0700 /rootfs/data \
 && chmod 1777 /rootfs/tmp \
 && find /rootfs -exec touch -d "@${SOURCE_DATE_EPOCH:-0}" {} +

FROM scratch
COPY --from=upstream /rootfs/ /
USER 10001:10001
WORKDIR /data
STOPSIGNAL SIGTERM
ENTRYPOINT ["/weed"]
