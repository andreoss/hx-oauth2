FROM haskell:9.10 AS build
WORKDIR /src
COPY hx-oauth2.cabal cabal.project ./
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
