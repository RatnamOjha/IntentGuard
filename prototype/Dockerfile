FROM node:24.20.0-bookworm-slim AS build

ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN corepack pnpm@11.24.0 install --frozen-lockfile
COPY . .
ARG NEXT_PUBLIC_PUBLIC_DEMO=true
ENV NEXT_PUBLIC_PUBLIC_DEMO=$NEXT_PUBLIC_PUBLIC_DEMO
ARG NEXT_PUBLIC_DEMO_ISSUER=https://intentguard-demo.onrender.com
ENV NEXT_PUBLIC_DEMO_ISSUER=$NEXT_PUBLIC_DEMO_ISSUER
ARG NEXT_PUBLIC_DEMO_API_URL=https://intentguard-demo-api.onrender.com
ENV NEXT_PUBLIC_DEMO_API_URL=$NEXT_PUBLIC_DEMO_API_URL
ARG NEXT_PUBLIC_DEMO_ORIGIN=https://intentguard-demo.onrender.com
ENV NEXT_PUBLIC_DEMO_ORIGIN=$NEXT_PUBLIC_DEMO_ORIGIN
RUN corepack pnpm@11.24.0 build

FROM node:24.20.0-bookworm-slim AS runtime

ENV NODE_ENV=production
WORKDIR /app
RUN apt-get update \
    && apt-get upgrade --yes \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system intentguard \
    && useradd --system --gid intentguard --home-dir /app intentguard
COPY --from=build --chown=intentguard:intentguard /app/node_modules ./node_modules
COPY --from=build --chown=intentguard:intentguard /app/package.json ./package.json
COPY --from=build --chown=intentguard:intentguard /app/dist ./dist
USER intentguard
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["./node_modules/.bin/vinext", "start", "--hostname", "0.0.0.0", "--port", "3000"]
