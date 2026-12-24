# Ticked server

Sync server and AI connector (MCP) for the Ticked Android app. One Cloudflare Worker with a D1 database, free plan.

## What it does
- `/api/*` — two-way sync for the Ticked app (tasks, lists, habits, focus, countdowns).
- `/mcp` — remote MCP connector with OAuth, for Claude and ChatGPT. Tools: list lists, list/search/get tasks, create, update, complete, reopen, move date. No delete tool.
- The owner password is chosen on the server's own page (or from the app) the first time. Set a secret `SETUP_CODE` so only someone with that code can choose it. (salted PBKDF2 in D1). Optionally fix it with a secret `OWNER_PASSWORD`.

## Setup on Cloudflare
1. Workers & Pages → Create → Import a repository → pick this repo → project name `ticked` → Deploy. Wrangler creates the D1 database `ticked` by itself on the first deploy.
2. Open `https://ticked.<your-subdomain>.workers.dev` right away and choose the owner password (whoever sets it first owns the server).
3. In the app: Settings → Account, paste the address and the password.
4. In Claude or ChatGPT, add a custom connector with URL `https://ticked.<your-subdomain>.workers.dev/mcp`.

## Test
`npm test` runs the end-to-end test against a local SQLite shim (Node 22+).
