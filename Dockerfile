FROM busybox AS dirs
RUN mkdir -p /app/data /app/secrets /app/plugins

FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app

COPY --from=dirs --chown=65532:65532 /app/data ./data
COPY --from=dirs --chown=65532:65532 /app/secrets ./secrets
COPY --from=dirs --chown=65532:65532 /app/plugins ./plugins

COPY dist ./dist
COPY views ./views
COPY public ./public
COPY catalog ./catalog
COPY node_modules ./node_modules
COPY package.json ./

ENV NODE_ENV=production
EXPOSE 3000

# L'entrypoint de l'image est déjà "node", donc on ne passe que le script
CMD ["dist/main.js"]