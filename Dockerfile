# syntax=docker/dockerfile:1
FROM gcr.io/distroless/nodejs22-debian12:nonroot

WORKDIR /app

COPY dist ./dist
COPY node_modules ./node_modules
COPY package.json ./

ENV NODE_ENV=production
EXPOSE 3000

# L'entrypoint de l'image est déjà "node", donc on ne passe que le script
CMD ["dist/main.js"]