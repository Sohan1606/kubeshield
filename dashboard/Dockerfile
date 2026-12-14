FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS ui
WORKDIR /ui
COPY dashboard/package*.json ./
RUN npm ci --ignore-scripts --no-fund --no-audit
COPY dashboard/ ./
RUN npm run build
FROM nginx:1.30-alpine@sha256:f0727776f9401cbf050049551a438f4a5343b007220b14c9432af54a0bb9a849
RUN apk --no-cache upgrade
COPY dashboard/nginx.conf /etc/nginx/nginx.conf
COPY --from=ui /ui/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
ENTRYPOINT ["nginx","-g","daemon off;"]
