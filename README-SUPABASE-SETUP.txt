TOTAL HUB — DATABASE CONNECTED BUILD

WHAT IS ALREADY DONE
- Created the Supabase project "Total Hub" in the London (eu-west-2) region.
- Created public.accounts and public.account_preferences in PostgreSQL.
- Enabled Row Level Security on both tables; no public client policies are granted.
- Linked account_preferences to accounts with ON DELETE CASCADE.
- Migrated the existing Total Hub account into Supabase. The existing username and password hash were retained; the password itself was not read or changed.
- Backend code in server.cjs uses Supabase only from the server. The service-role key is never sent to the browser.
- Existing Discord membership, verification-message and verified-role checks remain in place.
- Added account settings for username change, password change, account deletion and logout.
- Added server-side storage for favourites and theme/display preferences.

IMPORTANT HOSTING NOTE
This build needs a Node.js host that runs server.cjs. A static-only host such as GitHub Pages cannot run this backend, so login, account settings and server-saved preferences will not work if you upload only the public folder to GitHub Pages. Keep the whole project on a Node.js host and point your domain/site traffic to that host.

SETUP
1. Install Node.js 20.6+ (Node 20 LTS is recommended).
2. Copy .env.example to .env for local testing, or add the same values as private environment variables on your Node host.
3. Set DISCORD_TOKEN to a NEW Discord bot token. Do not reuse a token that may have been included in an earlier archive.
4. Set JWT_SECRET to a long, random secret (at least 32 random bytes).
5. SUPABASE_URL is already filled in for the Total Hub project.
6. Set SUPABASE_SERVICE_ROLE_KEY using the server-side Secret key from Supabase Dashboard > Project Settings > API Keys. Keep it private; never put it in public HTML or GitHub.
7. Run npm install, then npm start.
8. The server listens on PORT (default 3000).

ACCOUNT DATA
The existing account has already been copied to Supabase. users.json is intentionally not included in this delivery ZIP because it contains password hashes and is no longer needed for login. Keep any old copy private and out of GitHub.

SECURITY
- Never upload .env.
- Never commit .env or users.json.
- Never expose SUPABASE_SERVICE_ROLE_KEY in browser code.
- Reset any Discord token that was previously shared or included in an archive.
- Back up the Supabase database periodically. No hosting/database provider can promise service literally forever.
