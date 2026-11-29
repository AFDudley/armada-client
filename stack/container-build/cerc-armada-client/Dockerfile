FROM node:18.20.4

# P1-09: build the armada-client workspace inside the container.
WORKDIR /workspace
COPY . /workspace

# Build the workspace (tsc -b) and package the daemon.
RUN npm ci --prefix /workspace && npm run build

# The relaer pod runs `armada-client daemon` with a config generated from the
# environment manifest (P1-05, without --host).
# The armada-e2e-relay job runs `apps/daemon/e2e/relay.ts`.
CMD ["node", "apps/daemon/dist/main.js"]
