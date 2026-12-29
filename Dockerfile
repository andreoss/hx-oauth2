FROM haskell:9.10 AS build
WORKDIR /src
COPY cabal.project ./
COPY modules/core/hx-oauth2-core.cabal modules/core/
COPY modules/jose/hx-oauth2-jose.cabal modules/jose/
COPY modules/store/hx-oauth2-store.cabal modules/store/
COPY modules/http/hx-oauth2-http.cabal modules/http/
COPY modules/client/hx-oauth2-client.cabal modules/client/
COPY modules/server/hx-oauth2-server.cabal modules/server/
COPY modules/host/hx-oauth2-host.cabal modules/host/
COPY example/interop/hx-oauth2-interop.cabal example/interop/
RUN cabal update && cabal build --dependencies-only all
COPY . .
RUN cabal build exe:hx-oauth2-dev exe:hx-oauth2-admin \
  && mkdir -p /out \
  && cp "$(cabal list-bin exe:hx-oauth2-dev)" /out/ \
  && cp "$(cabal list-bin exe:hx-oauth2-admin)" /out/

FROM debian:stable-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends libgmp10 ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ /usr/local/bin/
EXPOSE 8080
ENV OAUTH2_PORT=8080
USER nobody
ENTRYPOINT ["/usr/local/bin/hx-oauth2-dev"]
