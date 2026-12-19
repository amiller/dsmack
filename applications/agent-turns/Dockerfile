# syntax=docker/dockerfile:1.7
# Build on the operator host from the repository root (mac.py image). QUALIFIED_CLAUDE_REPOSITORY names the qualified
# source image, which the build reads from a local OCI layout.
ARG QUALIFIED_CLAUDE_REPOSITORY
FROM --platform=linux/arm64 ${QUALIFIED_CLAUDE_REPOSITORY}@sha256:dedc08251681f537d3c4fc8d3e9a3bc70f666bf979946e6daadee35178f0c418 AS parent

# codex-cli 0.177.4 for Linux arm64 from npm: the CLI and the helpers its package ships beside it.
FROM parent AS codex
USER root
ADD --checksum=sha256:bdc7e9f5645badfaac5af26f147e7c885bab95e98662c4d4d49fccffb0f90b1c \
    https://registry.npmjs.org/@openai/codex/-/codex-0.177.4-linux-arm64.tgz /codex.tgz
RUN mkdir /out && tar -xzf /codex.tgz -C /out --strip-components=4 package/vendor/aarch64-unknown-linux-musl/bin \
    package/vendor/aarch64-unknown-linux-musl/codex-path/rg package/vendor/aarch64-unknown-linux-musl/codex-resources/bwrap

FROM parent
USER root
COPY --from=codex /out/ /usr/local/bin/
COPY applications/agent-turns/find.py applications/agent-turns/sentinel_env.py /opt/agent-turns/
COPY applications/agent-turns/dashcam/dashcam.py applications/agent-turns/dashcam/sentinel_rec.py /opt/agent-turns/dashcam/
COPY base-vm/browser-sandbox-v1/source/guest/sentinel/harness /opt/sentinel/harness
RUN chmod -R a=rX /opt/agent-turns /opt/sentinel && test -f /etc/ssl/certs/ca-certificates.crt \
 && printf '%s  %s\n' b49be8a5e565bf2d45b50d2de62017b25462131acc9425d2fdb98b8f29c9dce2 /usr/local/bin/claude \
                       8258eb0e4ebc1e36afd199f9f043b3b7c81fd3bbd164f497838d5a3c0566c8a5 /usr/local/bin/codex | sha256sum -c -
USER 1000:1000
ENTRYPOINT ["/usr/bin/python3", "/opt/agent-turns/find.py"]
