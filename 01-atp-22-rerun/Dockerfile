FROM docker.io/library/node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates bash coreutils \
    && rm -rf /var/lib/apt/lists/*

USER node
WORKDIR /home/node/work

ENV PACKAGE_COMMIT=29c8ce870152cbc28a5161f6b16e4f36257e1580
ENV SUT_COMMIT=f4ced09aaad2c10fc371fc8e7a0cde642984790f
ENV SHA256SUMS_DIGEST=d1b725717c307f7a467e4c6fae2cf45087d5cecdf1309a8806fdc9c68b9b67a4
ENV SETUP_SH_DIGEST=b71f38ee70380a9e349fd9113e500eca5c699a19e2b921ff4e6cd9d0ce832954

RUN mkdir pkg \
    && git -C pkg init \
    && git -C pkg remote add origin https://github.com/agent-trust-protocol/atp-core.git \
    && git -C pkg fetch --depth 1 origin "${PACKAGE_COMMIT}" \
    && git -C pkg checkout --detach FETCH_HEAD \
    && test "$(git -C pkg rev-parse HEAD)" = "${PACKAGE_COMMIT}" \
    && cd pkg/examples/trust-demonstration \
    && printf "%s  SHA256SUMS\n%s  setup.sh\n" "${SHA256SUMS_DIGEST}" "${SETUP_SH_DIGEST}" | sha256sum -c - \
    && sha256sum -c SHA256SUMS \
    && bash setup.sh \
    && test "$(git -C source/atp-core rev-parse HEAD)" = "${SUT_COMMIT}"

WORKDIR /home/node/work/pkg/examples/trust-demonstration
