FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4
ADD --checksum=sha256:720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub /etc/apk/keys/stuff-078fd572.rsa.pub
COPY --from=oci.17166969.xyz/owned-tools@sha256:eec462469e1c37ed397ef3aab7a8e4fbcff940729e31b948ff7efdcc89118ba2 /opt/laputa /opt/laputa
ENV PATH=$PATH:/opt/laputa/bin

ARG RUSTUP_VERSION=1.29.1
ARG RUSTUP_X86_64_SHA256=331228566cc931f32cd684f9bebc5956a5e5d7394c8d5de595f196a658ab98e6
ARG RUSTUP_AARCH64_SHA256=1ddf36182ac5d1782dbeefcb9bea7f5f9412d88f4a0d5047b1564a223624e8c6

RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community \
    ca-certificates-bundle=20261020-r0 \
    curl=8.23.0-r0 \
    musl-dev=1.2.6-r3

# Rust links host proc-macros against -lgcc_s, which only gcc's package symlinks; the C
# compiler and linker driver is the owned clang.
RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community libgcc=15.2.0-r5 \
    && ln -s libgcc_s.so.1 /usr/lib/libgcc_s.so \
    && ln -s /opt/laputa/bin/clang /usr/local/bin/cc

RUN arch="$(apk --print-arch)" \
    && case "$arch" in \
        x86_64) checksum="$RUSTUP_X86_64_SHA256" ;; \
        aarch64) checksum="$RUSTUP_AARCH64_SHA256" ;; \
        *) exit 1 ;; \
    esac \
    && curl --proto '=https' --tlsv1.2 -fSsL \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${arch}-unknown-linux-musl/rustup-init" \
        -o /tmp/rustup-init \
    && printf '%s  %s\n' "$checksum" /tmp/rustup-init | sha256sum -c - \
    && chmod 755 /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --default-toolchain none \
    && rm /tmp/rustup-init

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /work

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo/
COPY src ./src
COPY tests ./tests

RUN cargo fetch --locked

CMD ["sh"]
