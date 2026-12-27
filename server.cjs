'use strict';
require('dotenv').config();
/* Total Hub backend: Discord verification + Supabase-backed accounts/settings. */
const express = require('express');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const {
  DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, DISCORD_REDIRECT_URI,
  DISCORD_BOT_TOKEN,
  DISCORD_TOKEN,
  JWT_SECRET, SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY,
  GUILD_ID = '1379886523515928677',
  VERIFIED_ROLE_ID = '1379886523528515635',
  ADLESS_USERS = 'thezoidrealm',
  PORT = 3000, NODE_ENV
} = process.env;

/* Render uses DISCORD_TOKEN — accept either name */
const BOT_TOKEN = DISCORD_BOT_TOKEN || DISCORD_TOKEN || '';

/* Comma-separated usernames that get the ad-free experience. Easy to extend via env:
   ADLESS_USERS=thezoidrealm,friend1,friend2
*/
function isAdlessUser(username) {
  const list = String(ADLESS_USERS || '')
    .split(',')
    .map(s => s.trim().toLowerCase().replace(/^@/, ''))
    .filter(Boolean);
  return list.includes(String(username || '').trim().toLowerCase().replace(/^@/, ''));
}

if (!JWT_SECRET || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error('Missing required environment settings. Check .env.example.');
  process.exit(1);
}

const SUPABASE_REST = `${SUPABASE_URL.replace(/\/$/, '')}/rest/v1`;
async function dbRequest(table, { method = 'GET', query = '', body, prefer } = {}) {
  const headers = {
    apikey: SUPABASE_SERVICE_ROLE_KEY,
    Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
    'Content-Type': 'application/json'
  };
  if (prefer) headers.Prefer = prefer;
  const response = await fetch(`${SUPABASE_REST}/${table}${query ? `?${query}` : ''}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body)
  });
  const raw = await response.text();
  let data = null;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
  if (!response.ok) {
    console.error('Database request failed:', response.status, typeof data === 'object' ? data.message || data.code : 'request error');
    throw new Error('Database request failed');
  }
  return data;
}
const esc = value => encodeURIComponent(String(value));
async function getAccountById(id) {
  const rows = await dbRequest('accounts', { query: `select=discord_id,username,password_hash,created_at,updated_at&discord_id=eq.${esc(id)}&limit=1` });
  return rows?.[0] || null;
}
async function getAccountByName(username) {
  const name = String(username || '').trim().replace(/^@/, '').toLowerCase();
  const rows = await dbRequest('accounts', { query: `select=discord_id,username,password_hash,created_at&username=eq.${esc(name)}&limit=1` });
  return rows?.[0] || null;
}
async function saveAccount(account) {
  return dbRequest('accounts', { method: 'POST', query: 'on_conflict=discord_id', body: account, prefer: 'resolution=merge-duplicates,return=minimal' });
}

async function getPrefRow(discordId) {
  const rows = await dbRequest('account_preferences', { query: `select=preferences,favorites&discord_id=eq.${esc(discordId)}&limit=1` });
  return rows?.[0] || null;
}
async function mergePreferences(discordId, patch) {
  const row = await getPrefRow(discordId);
  const preferences = { ...(row?.preferences || {}), ...patch };
  await dbRequest('account_preferences', {
    method: 'POST', query: 'on_conflict=discord_id',
    body: { discord_id: discordId, preferences, updated_at: new Date().toISOString() },
    prefer: 'resolution=merge-duplicates,return=minimal'
  });
  return preferences;
}
async function saveDiscordAuth(discordId, tokenData, extra = {}) {
  const row = await getPrefRow(discordId);
  const prev = row?.preferences?._discord || {};
  const expiresIn = Number(tokenData.expires_in || 604800);
  const _discord = {
    access_token: tokenData.access_token,
    refresh_token: tokenData.refresh_token || prev.refresh_token || null,
    expires_at: Date.now() + expiresIn * 1000 - 60_000,
    left_at: extra.clearLeft ? null : (extra.left_at !== undefined ? extra.left_at : (prev.left_at || null))
  };
  const preferences = { ...(row?.preferences || {}), _discord };
  await dbRequest('account_preferences', {
    method: 'POST', query: 'on_conflict=discord_id',
    body: { discord_id: discordId, preferences, updated_at: new Date().toISOString() },
    prefer: 'resolution=merge-duplicates,return=minimal'
  });
  return _discord;
}
async function getValidAccessToken(discordId) {
  const row = await getPrefRow(discordId);
  const d = row?.preferences?._discord;
  if (!d?.access_token && !d?.refresh_token) return null;
  if (d.access_token && d.expires_at && Date.now() < d.expires_at) return d.access_token;
  if (!d.refresh_token || !oauthConfigured()) return null;
  try {
    const tokenResponse = await fetch('https://discord.com/api/v10/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'refresh_token',
        refresh_token: d.refresh_token
      })
    });
    const tokenData = await tokenResponse.json().catch(() => ({}));
    if (!tokenResponse.ok || !tokenData.access_token) return null;
    await saveDiscordAuth(discordId, tokenData);
    return tokenData.access_token;
  } catch (e) {
    console.error('Discord token refresh failed:', e.message);
    return null;
  }
}
async function botGetMember(discordId) {
  if (!BOT_TOKEN) return null;
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 2500);
    const response = await fetch(
      `https://discord.com/api/v10/guilds/${encodeURIComponent(GUILD_ID)}/members/${encodeURIComponent(discordId)}`,
      { headers: { Authorization: `Bot ${BOT_TOKEN}` }, signal: ac.signal }
    );
    clearTimeout(timer);
    if (response.status === 404) return { inGuild: false, hasRole: false };
    if (!response.ok) {
      console.error('Bot member lookup failed:', response.status);
      return null;
    }
    const member = await response.json().catch(() => ({}));
    const hasRole = Array.isArray(member.roles) && member.roles.includes(VERIFIED_ROLE_ID);
    return { inGuild: true, hasRole };
  } catch (e) {
    console.error('Bot member lookup error:', e.message);
    return null;
  }
}
async function checkGuildMembership(discordId) {
  const row = await getPrefRow(discordId);
  let leftAt = row?.preferences?._discord?.left_at || null;

  const bot = await botGetMember(discordId);
  if (bot) {
    if (!bot.inGuild) {
      const when = leftAt || new Date().toISOString();
      if (!leftAt) {
        const d = { ...(row?.preferences?._discord || {}), left_at: when };
        await mergePreferences(discordId, { _discord: d });
      }
      return { checked: true, inGuild: false, hasRole: false, leftAt: when };
    }
    if (leftAt) {
      const d = { ...(row?.preferences?._discord || {}), left_at: null };
      await mergePreferences(discordId, { _discord: d });
    }
    return { checked: true, inGuild: true, hasRole: bot.hasRole, leftAt: null };
  }

  const token = await getValidAccessToken(discordId);
  if (!token) {
    return { checked: false, inGuild: null, hasRole: null, leftAt };
  }
  try {
    const member = await discordApi(`/users/@me/guilds/${encodeURIComponent(GUILD_ID)}/member`, token);
    const hasRole = Array.isArray(member.roles) && member.roles.includes(VERIFIED_ROLE_ID);
    if (leftAt) await saveDiscordAuth(discordId, { access_token: token, expires_in: 3600 }, { clearLeft: true });
    return { checked: true, inGuild: true, hasRole, leftAt: null };
  } catch (e) {
    if (e.status === 404) {
      const when = leftAt || new Date().toISOString();
      if (!leftAt) {
        const row2 = await getPrefRow(discordId);
        const d = { ...(row2?.preferences?._discord || {}), left_at: when };
        await mergePreferences(discordId, { _discord: d });
      }
      return { checked: true, inGuild: false, hasRole: false, leftAt: when };
    }
    console.error('Membership check failed:', e.message);
    return { checked: false, inGuild: null, hasRole: null, leftAt };
  }
}
function daysSince(iso) {
  if (!iso) return 0;
  return (Date.now() - new Date(iso).getTime()) / (1000 * 60 * 60 * 24);
}

const oauthPending = new Map();
const OAUTH_PENDING_TTL = 10 * 60 * 1000;
function oauthConfigured() {
  return Boolean(DISCORD_CLIENT_ID && DISCORD_CLIENT_SECRET && DISCORD_REDIRECT_URI);
}
function oauthStateCookie(res, state) {
  res.cookie('th_oauth_state', state, {
    httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production',
    maxAge: OAUTH_PENDING_TTL
  });
}
function clearOAuthState(res) {
  res.clearCookie('th_oauth_state', { httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production' });
}
async function discordApi(pathname, accessToken) {
  const response = await fetch(`https://discord.com/api/v10${pathname}`, {
    headers: { Authorization: `Bearer ${accessToken}` }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(`Discord API returned ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return data;
}

async function migrateLegacyUsers() {
  const file = path.join(__dirname, 'users.json');
  if (!fs.existsSync(file)) return;
  let users;
  try { users = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { console.warn('Legacy users.json could not be parsed; skipping import.'); return; }
  for (const [id, user] of Object.entries(users || {})) {
    if (!user?.username || !user?.hash) continue;
    const existing = await getAccountById(id);
    if (!existing) {
      await saveAccount({ discord_id: id, username: String(user.username).toLowerCase(), password_hash: user.hash, created_at: user.createdAt || new Date().toISOString() });
      await dbRequest('account_preferences', { method: 'POST', query: 'on_conflict=discord_id', body: { discord_id: id }, prefer: 'resolution=ignore-duplicates,return=minimal' });
      console.log('Imported one legacy account into Supabase.');
    }
  }
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use('/api', rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10);
const fail = (res, code, message, status = 200) => res.status(status).json({ ok: false, code, message });
function setSession(res, user) {
  const token = jwt.sign({ id: user.discord_id, u: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.cookie('th_session', token, { httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production', maxAge: 7 * 24 * 60 * 60 * 1000 });
}
async function requireUser(req, res, next) {
  try {
    req.session = jwt.verify(req.cookies.th_session || '', JWT_SECRET);
    const user = await getAccountById(req.session.id);
    const changedAt = user?.updated_at ? Math.floor(new Date(user.updated_at).getTime() / 1000) : 0;
    if (!user || (req.session.iat || 0) < changedAt) return fail(res, 'LOGIN_REQUIRED', 'Your session expired. Please log in again.', 401);
    next();
  } catch { fail(res, 'LOGIN_REQUIRED', 'Please log in again.', 401); }
}
const pendingCleanup = setInterval(() => {
  const now = Date.now();
  for (const [state, item] of oauthPending) {
    if (now - item.createdAt > OAUTH_PENDING_TTL) oauthPending.delete(state);
  }
}, 60 * 1000);
pendingCleanup.unref();

app.post('/api/signup/start', async (req, res) => {
  try {
    if (!oauthConfigured()) return fail(res, 'OAUTH_NOT_CONFIGURED', 'Discord signup is being set up. Please try again later.', 503);
    const username = String(req.body.username || '').trim().replace(/^@/, '').toLowerCase();
    const password = req.body.password;
    if (!/^[a-z0-9_.]{2,32}$/.test(username)) return fail(res, 'BAD_USERNAME', 'Username must be 2–32 letters, numbers, dots or underscores.');
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) return fail(res, 'BAD_PASSWORD', 'Password must be 8–128 characters.');
    if (await getAccountByName(username)) return fail(res, 'USERNAME_TAKEN', 'That username is already taken. Try logging in instead.');

    const state = crypto.randomBytes(32).toString('hex');
    const passwordHash = await bcrypt.hash(password, 12);
    oauthPending.set(state, { type: 'signup', username, passwordHash, createdAt: Date.now() });
    oauthStateCookie(res, state);

    const params = new URLSearchParams({
      client_id: DISCORD_CLIENT_ID,
      redirect_uri: DISCORD_REDIRECT_URI,
      response_type: 'code',
      scope: 'identify guilds.members.read',
      state
    });
    res.json({ ok: true, authorizeUrl: `https://discord.com/oauth2/authorize?${params.toString()}` });
  } catch (e) {
    console.error('Signup start failed:', e.message);
    fail(res, 'SERVER', 'Could not start signup. Please try again.', 500);
  }
});

app.get('/auth/discord/callback', async (req, res) => {
  const state = String(req.query.state || '');
  const cookieState = String(req.cookies.th_oauth_state || '');
  const pending = oauthPending.get(state);
  const stateMatches = state.length === cookieState.length && state.length > 0 && crypto.timingSafeEqual(Buffer.from(state), Buffer.from(cookieState));
  clearOAuthState(res);
  if (!stateMatches || !pending || Date.now() - pending.createdAt > OAUTH_PENDING_TTL) {
    if (state) oauthPending.delete(state);
    return res.redirect('/login.html?error=oauth_state');
  }
  oauthPending.delete(state);

  const errBase = pending.type === 'reverify' ? '/?error=' : '/login.html?error=';
  if (req.query.error) return res.redirect(errBase + 'oauth_denied');
  const code = String(req.query.code || '');
  if (!code || !oauthConfigured()) return res.redirect(errBase + 'oauth_failed');

  try {
    const tokenResponse = await fetch('https://discord.com/api/v10/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri: DISCORD_REDIRECT_URI
      })
    });
    const tokenData = await tokenResponse.json().catch(() => ({}));
    if (!tokenResponse.ok || !tokenData.access_token) throw new Error('Discord token exchange failed');

    const discordUser = await discordApi('/users/@me', tokenData.access_token);
    let member;
    try {
      member = await discordApi(`/users/@me/guilds/${encodeURIComponent(GUILD_ID)}/member`, tokenData.access_token);
    } catch (memberError) {
      if (memberError.status === 404) return res.redirect(errBase + 'discord_role');
      throw memberError;
    }
    if (!discordUser.id || !Array.isArray(member.roles) || !member.roles.includes(VERIFIED_ROLE_ID)) {
      return res.redirect(errBase + 'discord_role');
    }

    if (pending.type === 'reverify') {
      if (String(discordUser.id) !== String(pending.discordId)) {
        return res.redirect('/?error=discord_mismatch');
      }
      await saveDiscordAuth(discordUser.id, tokenData, { clearLeft: true });
      const user = await getAccountById(discordUser.id);
      if (user) setSession(res, user);
      return res.redirect('/?reverified=1');
    }

    const existingByDiscord = await getAccountById(discordUser.id);
    if (existingByDiscord) return res.redirect('/login.html?error=account_exists');
    const existingByName = await getAccountByName(pending.username);
    if (existingByName) return res.redirect('/login.html?error=username_taken');

    const user = {
      discord_id: discordUser.id,
      username: pending.username,
      password_hash: pending.passwordHash,
      created_at: new Date().toISOString()
    };
    await saveAccount(user);
    await dbRequest('account_preferences', {
      method: 'POST', query: 'on_conflict=discord_id',
      body: { discord_id: discordUser.id, preferences: {} },
      prefer: 'resolution=ignore-duplicates,return=minimal'
    });
    await saveDiscordAuth(discordUser.id, tokenData, { clearLeft: true });
    setSession(res, user);
    res.redirect('/');
  } catch (e) {
    console.error('Discord OAuth callback failed:', e.message);
    res.redirect(errBase + 'oauth_failed');
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const user = await getAccountByName(req.body.username);
    const ok = await bcrypt.compare(String(req.body.password || ''), user ? user.password_hash : DUMMY_HASH);
    if (!user || !ok) return fail(res, 'BAD_LOGIN', 'Incorrect username or password.');
    setSession(res, user);
    res.json({ ok: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Login is temporarily unavailable. Try again.', 500); }
});

app.get('/api/me', async (req, res) => {
  try {
    const p = jwt.verify(req.cookies.th_session || '', JWT_SECRET);
    const user = await getAccountById(p.id);
    const changedAt = user?.updated_at ? Math.floor(new Date(user.updated_at).getTime() / 1000) : 0;
    if (!user || (p.iat || 0) < changedAt) return res.json({ ok: false });

    const membership = await checkGuildMembership(user.discord_id);

    if (membership.checked && membership.inGuild === false && membership.leftAt && daysSince(membership.leftAt) >= 30) {
      try {
        await dbRequest('accounts', { method: 'DELETE', query: `discord_id=eq.${esc(user.discord_id)}` });
      } catch (e) { console.error('Auto-delete failed:', e.message); }
      res.clearCookie('th_session');
      return res.json({ ok: false, deleted: true, message: 'Account removed after 30 days outside the Discord server.' });
    }

    res.json({
      ok: true,
      username: user.username,
      discordId: user.discord_id,
      createdAt: user.created_at,
      leftServer: membership.checked && membership.inGuild === false,
      needsDiscordLink: !membership.checked,
      hasVerifiedRole: membership.hasRole === true,
      leftAt: membership.leftAt,
      adless: isAdlessUser(user.username)
    });
  } catch { res.json({ ok: false }); }
});


/* Lightweight membership probe — used for fast leave detection polling */
app.get('/api/membership', async (req, res) => {
  try {
    const p = jwt.verify(req.cookies.th_session || '', JWT_SECRET);
    const user = await getAccountById(p.id);
    if (!user) return res.json({ ok: false });

    /* Bot-only path for speed — skip preference writes on the hot path */
    const bot = await botGetMember(user.discord_id);
    if (bot) {
      if (!bot.inGuild) {
        /* Persist left_at in background — don't block the response */
        setImmediate(() => {
          checkGuildMembership(user.discord_id).catch(() => {});
        });
        return res.json({ ok: true, leftServer: true, hasVerifiedRole: false });
      }
      return res.json({ ok: true, leftServer: false, hasVerifiedRole: bot.hasRole === true });
    }

    /* Fallback to full check if no bot token */
    const membership = await checkGuildMembership(user.discord_id);
    res.json({
      ok: true,
      leftServer: membership.checked && membership.inGuild === false,
      needsDiscordLink: !membership.checked,
      hasVerifiedRole: membership.hasRole === true
    });
  } catch {
    res.json({ ok: false });
  }
});

app.post('/api/reverify/start', requireUser, async (req, res) => {
  try {
    if (!oauthConfigured()) return fail(res, 'OAUTH_NOT_CONFIGURED', 'Discord verification is being set up. Please try again later.', 503);
    const state = crypto.randomBytes(32).toString('hex');
    oauthPending.set(state, { type: 'reverify', discordId: req.session.id, createdAt: Date.now() });
    oauthStateCookie(res, state);
    const params = new URLSearchParams({
      client_id: DISCORD_CLIENT_ID,
      redirect_uri: DISCORD_REDIRECT_URI,
      response_type: 'code',
      scope: 'identify guilds.members.read',
      state
    });
    res.json({ ok: true, authorizeUrl: `https://discord.com/oauth2/authorize?${params.toString()}` });
  } catch (e) {
    console.error('Reverify start failed:', e.message);
    fail(res, 'SERVER', 'Could not start verification. Please try again.', 500);
  }
});

app.get('/api/preferences', requireUser, async (req, res) => {
  try {
    const rows = await dbRequest('account_preferences', { query: `select=preferences,favorites&discord_id=eq.${esc(req.session.id)}&limit=1` });
    const preferences = { ...(rows?.[0]?.preferences || {}) };
    delete preferences._discord;
    res.json({ ok: true, preferences, favorites: rows?.[0]?.favorites || [] });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not load your settings.', 500); }
});
app.put('/api/preferences', requireUser, async (req, res) => {
  try {
    const incoming = req.body.preferences && typeof req.body.preferences === 'object' ? { ...req.body.preferences } : {};
    delete incoming._discord;
    const row = await getPrefRow(req.session.id);
    const preferences = { ...(row?.preferences || {}), ...incoming };
    if (row?.preferences?._discord) preferences._discord = row.preferences._discord;
    const favorites = Array.isArray(req.body.favorites) ? req.body.favorites.filter(x => typeof x === 'string').slice(0, 200) : [];
    await dbRequest('account_preferences', { method: 'POST', query: 'on_conflict=discord_id', body: { discord_id: req.session.id, preferences, favorites, updated_at: new Date().toISOString() }, prefer: 'resolution=merge-duplicates,return=minimal' });
    res.json({ ok: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not save your settings.', 500); }
});
app.post('/api/account/username', requireUser, async (req, res) => {
  try {
    const username = String(req.body.username || '').trim().replace(/^@/, '').toLowerCase();
    const password = String(req.body.password || '');
    if (!/^[a-z0-9_.]{2,32}$/.test(username)) return fail(res, 'BAD_USERNAME', 'Username must be 2–32 letters, numbers, dots or underscores.');
    const user = await getAccountById(req.session.id);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return fail(res, 'BAD_PASSWORD', 'Your current password is incorrect.');
    const collision = await getAccountByName(username);
    if (collision && collision.discord_id !== user.discord_id) return fail(res, 'USERNAME_TAKEN', 'That username is already taken.');
    await dbRequest('accounts', { method: 'PATCH', query: `discord_id=eq.${esc(req.session.id)}`, body: { username, updated_at: new Date().toISOString() }, prefer: 'return=minimal' });
    setSession(res, { discord_id: user.discord_id, username }); res.json({ ok: true, username });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not update your username.', 500); }
});
app.post('/api/account/password', requireUser, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 128) return fail(res, 'BAD_PASSWORD', 'New password must be 8–128 characters.');
    const user = await getAccountById(req.session.id);
    if (!user || !(await bcrypt.compare(String(currentPassword || ''), user.password_hash))) return fail(res, 'BAD_PASSWORD', 'Your current password is incorrect.');
    const password_hash = await bcrypt.hash(newPassword, 12);
    await dbRequest('accounts', { method: 'PATCH', query: `discord_id=eq.${esc(req.session.id)}`, body: { password_hash, updated_at: new Date().toISOString() }, prefer: 'return=minimal' });
    res.clearCookie('th_session'); res.json({ ok: true, relogin: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not update your password.', 500); }
});
app.post('/api/account/delete', requireUser, async (req, res) => {
  try {
    const user = await getAccountById(req.session.id);
    if (!user || !(await bcrypt.compare(String(req.body.password || ''), user.password_hash))) return fail(res, 'BAD_PASSWORD', 'Your password is incorrect.');
    await dbRequest('accounts', { method: 'DELETE', query: `discord_id=eq.${esc(req.session.id)}` });
    res.clearCookie('th_session'); res.json({ ok: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not delete your account.', 500); }
});
app.post('/api/logout', (req, res) => { res.clearCookie('th_session'); res.json({ ok: true }); });
app.use(express.static(path.join(__dirname, 'public')));

migrateLegacyUsers().then(() => {
  app.listen(PORT, () => {
    console.log(`Total Hub running on port ${PORT}`);
    if (!BOT_TOKEN) {
      console.warn('DISCORD_TOKEN / DISCORD_BOT_TOKEN is not set — leave detection for existing accounts will not work.');
    } else {
      console.log('Discord bot token loaded — membership checks enabled.');
    }
  });
}).catch(err => {
  console.error('Supabase startup/import failed. Server was not started.');
  process.exit(1);
});
