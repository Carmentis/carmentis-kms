# syntax=docker/dockerfile:1

############ Stage 1 : build avec Nix ############
FROM nixos/nix:2.24.10 AS builder
RUN echo "experimental-features = nix-command flakes" >> /etc/nix/nix.conf
WORKDIR /app

# Les fichiers flake d'abord (cache)
COPY flake.nix ./
RUN nix develop --command true

# Build NestJS
COPY . .
RUN nix develop --command sh -c '\
      pnpm install --frozen-lockfile && \
      pnpm build && \
      pnpm prune --prod'

# Closure du runtime Node
RUN nix build .#runtime --out-link /tmp/runtime \
 && mkdir -p /out/nix/store \
 && cp -a $(nix-store -qR /tmp/runtime) /out/nix/store/ \
 && ln -s "$(readlink -f /tmp/runtime)" /out/runtime

############ Stage 2 : image finale ############
FROM gcr.io/distroless/static-debian12:nonroot
# (ou FROM scratch si tu ne veux même pas les CA/tzdata/passwd)

COPY --from=builder /out/nix/store /nix/store
COPY --from=builder /out/runtime /runtime

WORKDIR /app
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./

ENV NODE_ENV=production
USER nonroot
EXPOSE 3000
ENTRYPOINT ["/runtime/bin/node", "dist/main.js"]