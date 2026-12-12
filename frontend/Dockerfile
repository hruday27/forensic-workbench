FROM node:24-bookworm-slim AS build

WORKDIR /app
RUN npm install --global pnpm@11.25.0
RUN chown node:node /app
COPY --chown=node:node package.json pnpm-lock.yaml ./
USER node
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY --chown=node:node . .
RUN pnpm build

FROM nginxinc/nginx-unprivileged:1.30-alpine
COPY --from=build /app/dist/ /usr/share/nginx/html/
COPY --chown=101:101 nginx.conf /etc/nginx/conf.d/default.conf

