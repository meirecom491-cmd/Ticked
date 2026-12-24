# Ticked server

Sync server and AI connector (MCP) for the Ticked Android app. One Cloudflare Worker with a D1 database, free plan.

## What it does
- `/api/*` — two-way sync for the Ticked app (tasks, lists, habits, focus, countdowns).
- `/mcp` — remote MCP connector with OAuth, for Claude and ChatGPT. Tools: list lists, list/search/get tasks, create, update, complete, reopen, move date. No delete tool.
- The owner password is chosen from the app the first time it connects (salted PBKDF2 in D1). Optionally fix it with a secret `OWNER_PASSWORD`.

## Setup on Cloudflare
1. Create a D1 database named `ticked` and bind it to the Worker as `DB`.
2. Deploy this repo as a Worker named `ticked` (Workers Builds from GitHub, or `npx wrangler deploy`).
3. Open the app → Settings → Account, paste `https://ticked.<your-subdomain>.workers.dev` and choose a password.
4. In Claude or ChatGPT, add a custom connector with URL `https://ticked.<your-subdomain>.workers.dev/mcp`.

## Test
`npm test` runs the end-to-end test against a local SQLite shim (Node 22+).
