# Builds the web app and the server into one small image (compose.yaml).
FROM rust:1-bookworm AS build
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && npm install -g pnpm@11 \
 && rustup target add wasm32-unknown-unknown
ARG WASM_PACK_VERSION=0.15.2
RUN curl -sSfL "https://github.com/rustwasm/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-$(uname -m)-unknown-linux-musl.tar.gz" \
  | tar -xz --strip-components=1 -C /usr/local/bin "wasm-pack-v${WASM_PACK_VERSION}-$(uname -m)-unknown-linux-musl/wasm-pack"
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build -p paccrypt-server --profile server --locked
COPY web web
RUN cd web && pnpm install --frozen-lockfile && pnpm wasm && pnpm build && pnpm guard

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 paccrypt && install -d -o paccrypt /data
COPY --from=build /src/target/server/paccrypt-server /usr/local/bin/
COPY --from=build /src/web/dist /web
ENV PACCRYPT_LISTEN=0.0.0.0:8080 PACCRYPT_DATA=/data PACCRYPT_WEB=/web
USER paccrypt
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD curl -fsS http://127.0.0.1:8080/api/v1/health || exit 1
ENTRYPOINT ["paccrypt-server"]
CMD ["serve"]
