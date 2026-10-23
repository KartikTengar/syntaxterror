# Hosted profile

This profile publishes only Caddy's ports 80/443. The API, frontend, database,
Redis and object store are not published to the host. Caddy terminates TLS and
routes `/api/*` to the frontend so the browser keeps only an httpOnly session
cookie; the frontend server attaches the API key and proxies to the API. Health
probes go directly to the API. The public listener refuses
`/api/v1/internal/*`; worker traffic stays on the internal network.

Keep the Compose-internal service name (`api`, or `api:8000` in a non-Compose
orchestrator) in `TRUSTED_HOSTS`. The worker calls the API over the internal
network with that Host header; omitting it makes the API reject every worker
heartbeat with HTTP 400. Caddy refuses `/api/v1/internal/*` from the public
listener, so the worker interface is only reachable inside the deployment.

Use `Caddyfile` for a publicly resolvable host and automatic ACME certificates.
Use `Caddyfile.local` only for the isolated local TLS drill. The local profile
uses Caddy's internal CA; obtain the exported root with:

    docker compose ... exec proxy cat /data/caddy/pki/authorities/local/root.crt

Never use the local CA profile as a public deployment.
