# Ticked server

Sync server and AI connector (MCP) for the Ticked Android app. One Cloudflare Worker with a D1 database, free plan.

## What it does
- `/api/*` — two-way sync for the Ticked app (tasks, lists, habits, focus, countdowns).
- `/mcp` — remote MCP connector with OAuth, for Claude and ChatGPT. Tools: list lists, list/search/get tasks, create, update, complete, reopen, move date. No delete tool.
- The owner password is chosen on the server's own page (or from the app) the first time. Set a secret `SETUP_CODE` so only someone with that code can choose it. (salted PBKDF2 in D1). Optionally fix it with a secret `OWNER_PASSWORD`.

## Accounts (1.2.0)
- The owner (whoever chose the server password) keeps all existing data. Signing in with that password and no email is still the owner.
- Others get their own account, with email + password or Google, only with an invite code from the owner (or by open sign-up if the owner turns it on in the app). Each account sees only its own tasks, has its own Gemini key, and connects Claude / ChatGPT to `/mcp` with its own email and password.
- Google sign-in is off until the owner pastes a Google OAuth Web client ID in the app (Settings → Users and invites). The Worker verifies Google ID tokens itself against Google's public keys.
- Upgrading from 1.1.0 migrates the D1 tables on the first request; every existing row becomes the owner's.

## Setup on Cloudflare
1. Workers & Pages → Create → Import a repository → pick this repo → project name `ticked` → Deploy. Wrangler creates the D1 database `ticked` by itself on the first deploy.
2. Open `https://ticked.<your-subdomain>.workers.dev` right away and choose the owner password (whoever sets it first owns the server).
3. In the app: Settings → Account, paste the address and the password.
4. In Claude or ChatGPT, add a custom connector with URL `https://ticked.<your-subdomain>.workers.dev/mcp`.

## Test
`npm test` runs the end-to-end test against a local SQLite shim (Node 22+).
