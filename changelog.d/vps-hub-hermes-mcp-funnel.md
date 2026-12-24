### Fixed

- vps-hub `hermes-mcp` bearer proxy: rewrite the upstream Host header (the public Funnel Host got 421 from mcp-proxy) and accept `/`, `/mcp`, `/hermes-mcp` and `/hermes-mcp/*`.
