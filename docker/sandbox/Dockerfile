# Sandbox image for oxi-redline adapters.
#
# Run an adapter with no host network, no host home and no docker socket:
#   docker run --rm --read-only --network=none --cap-drop=ALL \
#     --security-opt no-new-privileges --tmpfs /tmp:rw,size=64m \
#     --mount type=bind,src=<input-copy>,dst=/work/input,readonly \
#     --mount type=bind,src=<work-copy>,dst=/work \
#     --mount type=bind,src=<ca.pem>,dst=/etc/oxi-redline/ca.pem,readonly \
#     oxi-redline-sandbox <adapter-command>
#
# The only egress of a networked adapter is the redline-engine proxy sidecar
# that shares its network namespace; the host has no default route and no
# external DNS for the adapter.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/usr/local/bin:/usr/bin:/bin \
    HOME=/tmp \
    SSL_CERT_FILE=/etc/oxi-redline/ca.pem \
    REQUESTS_CA_BUNDLE=/etc/oxi-redline/ca.pem \
    NODE_EXTRA_CA_CERTS=/etc/oxi-redline/ca.pem

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates python3 nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && /usr/sbin/useradd --system --uid 10001 --home-dir /tmp --shell /usr/sbin/nologin redline \
    && mkdir -p /etc/oxi-redline /work/input /work \
    && cp /etc/ssl/certs/ca-certificates.crt /etc/oxi-redline/ca.pem \
    && chown -R redline:redline /work /etc/oxi-redline \
    && chmod 0444 /etc/oxi-redline/ca.pem

# CA matrix of the dast-mitm profile: the runner mounts the ephemeral per-run
# CA PEM over /etc/oxi-redline/ca.pem. Python, Requests and Node all read the
# same file through the variables above.
LABEL org.opencontainers.image.title="oxi-redline sandbox" \
      org.opencontainers.image.licenses="Apache-2.0"

# No docker socket, no host home and no /run are copied into the image.
USER 10001
WORKDIR /work
ENTRYPOINT []
CMD ["/bin/echo", "provide an adapter command"]
