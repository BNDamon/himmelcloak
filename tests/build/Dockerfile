FROM docker.io/library/buildpack-deps:bookworm

ARG RUSTUP_VERSION=1.29.1
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:${PATH}
# rustup, not the rust image tag, so a Rust patch release never waits on Docker Hub
RUN case "$(dpkg --print-architecture)" in \
        amd64) triple=x86_64-unknown-linux-gnu sha=dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71 ;; \
        arm64) triple=aarch64-unknown-linux-gnu sha=15f6e4ce9f583b929c996c91562bad6d4454f3281de858b02cdfdef615fac433 ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac \
    && curl --proto '=https' --tlsv1.2 -sSfo /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${triple}/rustup-init" \
    && echo "${sha}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain 1.100.1 \
    && rm /tmp/rustup-init \
    && chmod -R a+w "$RUSTUP_HOME" "$CARGO_HOME"

RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake ca-certificates clang cmake git libclang-dev libtool \
    make pkg-config perl qrencode strace \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/build-native.sh /usr/local/bin/himmelcloak-build-native
ARG WOLFSSL_REF=
ARG WOLFSSL_COMMIT=
ARG CURL_REF=
ARG CURL_COMMIT=
WORKDIR /tmp/himmelcloak-build
RUN WOLFSSL_REF="$WOLFSSL_REF" WOLFSSL_COMMIT="$WOLFSSL_COMMIT" \
    CURL_REF="$CURL_REF" CURL_COMMIT="$CURL_COMMIT" \
    NATIVE_PREFIX=/opt/himmelcloak-native himmelcloak-build-native

RUN rustup component add --toolchain 1.100.1 clippy rustfmt

ENV WOLFSSL_PREFIX=/opt/himmelcloak-native
ENV PKG_CONFIG_PATH=/opt/himmelcloak-native/lib/pkgconfig
ENV PKG_CONFIG_ALL_STATIC=1
ENV LD_LIBRARY_PATH=/opt/himmelcloak-native/lib
ENV PATH=/opt/himmelcloak-native/bin:${PATH}
WORKDIR /work
