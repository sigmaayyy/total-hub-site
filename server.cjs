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
  DISCORD_TOKEN,
  JWT_SECRET, SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY,
  GUILD_ID = '1379886523515928677',
  VERIFIED_ROLE_ID = '1379886523528515635',
  VERIFY_CHANNEL_ID = '1579194858390687784',
  VERIFY_PHRASE = 'website verify',
  DISCORD_INVITE = 'https://discord.gg/FSkhEtBnaP',
  PORT = 3000, NODE_ENV
} = process.env;
const LEAVE_GRACE_DAYS = Number(process.env.LEAVE_GRACE_DAYS) || 30;

const missingEnv = ['JWT_SECRET', 'SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'DISCORD_TOKEN'].filter(k => !process.env[k]);
if (missingEnv.length) {
  console.error('Missing required environment settings:', missingEnv.join(', '));
  process.exit(1);
}

/* Supabase REST is used server-side only. Never expose the service-role key to the browser. */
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
  const rows = await dbRequest('accounts', { query: `select=discord_id,username,password_hash,created_at,updated_at,left_at&discord_id=eq.${esc(id)}&limit=1` });
  return rows?.[0] || null;
}
async function getAccountByName(username) {
  const name = String(username || '').trim().replace(/^@/, '').toLowerCase();
  const rows = await dbRequest('accounts', { query: `select=discord_id,username,password_hash,created_at,left_at&username=eq.${esc(name)}&limit=1` });
  return rows?.[0] || null;
}
async function saveAccount(account) {
  return dbRequest('accounts', { method: 'POST', query: 'on_conflict=discord_id', body: account, prefer: 'resolution=merge-duplicates,return=minimal' });
}

/* Discord OAuth2 signup. No bot token, Gateway connection, or discord.js runtime is used. */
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

/* ---------- Discord bot REST (no Gateway connection needed) ---------- */
const DISCORD_API = 'https://discord.com/api/v10';
async function botApi(pathname, { method = 'GET' } = {}) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const response = await fetch(`${DISCORD_API}${pathname}`, { method, headers: { Authorization: `Bot ${DISCORD_TOKEN}` } });
    if (response.status === 429 && attempt === 0) {
      const info = await response.json().catch(() => ({}));
      await new Promise(resolve => setTimeout(resolve, Math.min(Math.ceil((info.retry_after || 1) * 1000), 5000)));
      continue;
    }
    if (response.status === 204) return null;
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(`Discord API returned ${response.status}`);
      error.status = response.status;
      error.code = data.code;
      throw error;
    }
    return data;
  }
}
/* Returns the guild member, or null ONLY when Discord says "Unknown Member" (10007).
   Any other failure (wrong guild, bot removed, outage) throws, so nobody is ever marked as having left by mistake. */
async function getGuildMember(userId) {
  try {
    return await botApi(`/guilds/${encodeURIComponent(GUILD_ID)}/members/${encodeURIComponent(userId)}`);
  } catch (e) {
    if (e.status === 404 && e.code === 10007) return null;
    throw e;
  }
}
const membershipCache = new Map();
async function isStillInGuild(userId) {
  const hit = membershipCache.get(userId);
  if (hit && Date.now() - hit.at < 2 * 60 * 1000) return hit.inGuild;
  const inGuild = Boolean(await getGuildMember(userId));
  membershipCache.set(userId, { inGuild, at: Date.now() });
  return inGuild;
}

const VERIFY_MESSAGE_TTL = 10 * 60 * 1000;
const normalizedPhrase = VERIFY_PHRASE.trim().toLowerCase();
const isVerifyContent = m => String(m.content || '').trim().toLowerCase() === normalizedPhrase;
const recentChannelMessages = () => botApi(`/channels/${encodeURIComponent(VERIFY_CHANNEL_ID)}/messages?limit=100`);
async function findVerifyMessage(userId, since) {
  const messages = await recentChannelMessages();
  return messages.find(m => m.author && m.author.id === userId && !m.author.bot && Date.parse(m.timestamp) >= since && isVerifyContent(m)) || null;
}
async function deleteVerifyMessage(messageId) {
  try { await botApi(`/channels/${encodeURIComponent(VERIFY_CHANNEL_ID)}/messages/${encodeURIComponent(messageId)}`, { method: 'DELETE' }); }
  catch (e) { console.warn('Could not delete a verify message (does the bot have Manage Messages?):', e.status || e.message); }
}
async function sweepVerifyMessages() {
  for (const m of await recentChannelMessages()) {
    if (m.author && !m.author.bot && isVerifyContent(m) && Date.now() - Date.parse(m.timestamp) >= VERIFY_MESSAGE_TTL) await deleteVerifyMessage(m.id);
  }
}

/* ---------- Leaving the server: 30-day grace period ---------- */
const deleteDateFor = leftAt => new Date(Date.parse(leftAt) + LEAVE_GRACE_DAYS * 86400000);
const accountExpired = user => Boolean(user && user.left_at && Date.now() > deleteDateFor(user.left_at).getTime());
async function purgeAccount(id) {
  await dbRequest('accounts', { method: 'DELETE', query: `discord_id=eq.${esc(id)}`, prefer: 'return=minimal' });
  membershipCache.delete(id);
}
/* No updated_at change here on purpose, so the person stays logged in and sees the "Hey there" page. */
async function markLeft(id) {
  await dbRequest('accounts', { method: 'PATCH', query: `discord_id=eq.${esc(id)}&left_at=is.null`, body: { left_at: new Date().toISOString() }, prefer: 'return=minimal' });
}
async function clearLeft(id) {
  await dbRequest('accounts', { method: 'PATCH', query: `discord_id=eq.${esc(id)}`, body: { left_at: null }, prefer: 'return=minimal' });
  membershipCache.set(id, { inGuild: true, at: Date.now() });
}
async function sweepAccounts() {
  await botApi(`/guilds/${encodeURIComponent(GUILD_ID)}`); // throws if the bot is not in the server: skip the whole sweep
  const cutoff = new Date(Date.now() - LEAVE_GRACE_DAYS * 86400000).toISOString();
  await dbRequest('accounts', { method: 'DELETE', query: `left_at=lt.${esc(cutoff)}`, prefer: 'return=minimal' });
  const rows = await dbRequest('accounts', { query: 'select=discord_id&left_at=is.null' });
  for (const row of rows || []) {
    try {
      const inGuild = Boolean(await getGuildMember(row.discord_id));
      membershipCache.set(row.discord_id, { inGuild, at: Date.now() });
      if (!inGuild) { await markLeft(row.discord_id); console.log('An account was marked as having left the Discord server.'); }
    } catch (e) { console.warn('Membership check skipped:', e.status || e.message); }
    await new Promise(resolve => setTimeout(resolve, 150));
  }
}
function startBackgroundJobs() {
  const run = (name, fn) => fn().catch(e => console.warn(`${name} failed:`, e.status || e.message));
  run('Verify message cleanup', sweepVerifyMessages);
  run('Account sweep', sweepAccounts);
  setInterval(() => run('Verify message cleanup', sweepVerifyMessages), 60 * 1000).unref();
  setInterval(() => run('Account sweep', sweepAccounts), 60 * 60 * 1000).unref();
}

/* ---------- Sign-up sessions (after Discord login, before the account exists) ---------- */
const signupSessions = new Map();
const SIGNUP_TTL = 30 * 60 * 1000;
const cookieBase = { httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production' };
function getSignup(req) {
  const token = String(req.cookies.th_signup || '');
  const session = signupSessions.get(token);
  if (!session || Date.now() - session.createdAt > SIGNUP_TTL) { signupSessions.delete(token); return null; }
  return { token, s: session };
}

/* One-time, safe import of existing JSON accounts. Re-running is idempotent. */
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

/* Sessions */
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
  for (const [token, item] of signupSessions) {
    if (now - item.createdAt > SIGNUP_TTL) signupSessions.delete(token);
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
    oauthPending.set(state, { username, passwordHash, createdAt: Date.now() });
    oauthStateCookie(res, state);

    const params = new URLSearchParams({
      client_id: DISCORD_CLIENT_ID,
      redirect_uri: DISCORD_REDIRECT_URI,
      response_type: 'code',
      scope: 'identify',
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
  const pendingSignup = oauthPending.get(state);
  const stateMatches = state.length === cookieState.length && state.length > 0 && crypto.timingSafeEqual(Buffer.from(state), Buffer.from(cookieState));
  clearOAuthState(res);
  if (!stateMatches || !pendingSignup || Date.now() - pendingSignup.createdAt > OAUTH_PENDING_TTL) {
    if (state) oauthPending.delete(state);
    return res.redirect('/login.html?error=oauth_state');
  }
  oauthPending.delete(state);

  if (req.query.error) return res.redirect('/login.html?error=oauth_denied');
  const code = String(req.query.code || '');
  if (!code || !oauthConfigured()) return res.redirect('/login.html?error=oauth_failed');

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
    /* Discord login proves who they are (discordUser.id); the site username can be anything they chose. */
    if (!discordUser.id) return res.redirect('/login.html?error=oauth_failed');
    if (await getAccountById(discordUser.id)) return res.redirect('/login.html?error=account_exists');
    if (await getAccountByName(pendingSignup.username)) return res.redirect('/login.html?error=username_taken');

    const token = crypto.randomBytes(32).toString('hex');
    signupSessions.set(token, { username: pendingSignup.username, passwordHash: pendingSignup.passwordHash, discordId: discordUser.id, createdAt: Date.now() });
    res.cookie('th_signup', token, { ...cookieBase, maxAge: SIGNUP_TTL });
    res.redirect('/login.html?signup=1');
  } catch (e) {
    console.error('Discord OAuth callback failed:', e.message);
    res.redirect('/login.html?error=oauth_failed');
  }
});

app.post('/api/login', async (req, res) => {
  try {
    let user = await getAccountByName(req.body.username);
    if (user && accountExpired(user)) { await purgeAccount(user.discord_id); user = null; }
    const ok = await bcrypt.compare(String(req.body.password || ''), user ? user.password_hash : DUMMY_HASH);
    if (!user || !ok) return fail(res, 'BAD_LOGIN', 'Incorrect username or password.');
    setSession(res, user); res.json({ ok: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Login is temporarily unavailable. Try again.', 500); }
});
app.get('/api/me', async (req, res) => {
  try {
    const p = jwt.verify(req.cookies.th_session || '', JWT_SECRET);
    const user = await getAccountById(p.id);
    const changedAt = user?.updated_at ? Math.floor(new Date(user.updated_at).getTime() / 1000) : 0;
    if (!user || (p.iat || 0) < changedAt) return res.json({ ok: false });
    if (accountExpired(user)) {
      await purgeAccount(user.discord_id);
      res.clearCookie('th_session');
      return res.json({ ok: false });
    }
    let leftAt = user.left_at;
    if (!leftAt) {
      try {
        if (!(await isStillInGuild(user.discord_id))) { await markLeft(user.discord_id); leftAt = new Date().toISOString(); }
      } catch (e) { console.warn('Live membership check skipped:', e.status || e.message); }
    }
    res.json({
      ok: true, username: user.username, discordId: user.discord_id, createdAt: user.created_at,
      left: Boolean(leftAt), deleteAt: leftAt ? deleteDateFor(leftAt).toISOString() : null,
      graceDays: LEAVE_GRACE_DAYS, invite: DISCORD_INVITE
    });
  } catch { res.json({ ok: false }); }
});
app.get('/api/preferences', requireUser, async (req, res) => {
  try {
    const rows = await dbRequest('account_preferences', { query: `select=preferences,favorites&discord_id=eq.${esc(req.session.id)}&limit=1` });
    res.json({ ok: true, preferences: rows?.[0]?.preferences || {}, favorites: rows?.[0]?.favorites || [] });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not load your settings.', 500); }
});
app.put('/api/preferences', requireUser, async (req, res) => {
  try {
    const preferences = req.body.preferences && typeof req.body.preferences === 'object' ? req.body.preferences : {};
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

/* ---- Sign-up steps 2-4: in the server? -> "website verify" message -> verified role -> account created ---- */
app.get('/api/signup/status', async (req, res) => {
  const sess = getSignup(req);
  if (!sess) return fail(res, 'NO_SESSION', 'Your sign-up session expired. Please start again.', 401);
  try {
    const member = await getGuildMember(sess.s.discordId);
    res.json({ ok: true, username: sess.s.username, inGuild: Boolean(member), invite: DISCORD_INVITE });
  } catch (e) { console.error('Signup status failed:', e.status || e.message); fail(res, 'SERVER', 'Could not check the Discord server right now. Try again shortly.', 500); }
});
app.post('/api/signup/begin', async (req, res) => {
  const sess = getSignup(req);
  if (!sess) return fail(res, 'NO_SESSION', 'Your sign-up session expired. Please start again.', 401);
  try {
    if (!(await getGuildMember(sess.s.discordId))) return fail(res, 'NOT_IN_GUILD', "You still haven't joined the discord.");
    res.json({ ok: true });
  } catch (e) { console.error('Signup begin failed:', e.status || e.message); fail(res, 'SERVER', 'Could not check the Discord server right now. Try again shortly.', 500); }
});
app.post('/api/signup/complete', async (req, res) => {
  const sess = getSignup(req);
  if (!sess) return fail(res, 'NO_SESSION', 'Your sign-up session expired. Please start again.', 401);
  try {
    const { s: pending } = sess;
    const member = await getGuildMember(pending.discordId);
    if (!member) return fail(res, 'NOT_IN_GUILD', "You still haven't joined the discord.");
    const message = await findVerifyMessage(pending.discordId, pending.createdAt);
    if (!message) return fail(res, 'NO_MESSAGE', `Send "${VERIFY_PHRASE}" in the verification channel, then try again.`);
    if (!Array.isArray(member.roles) || !member.roles.includes(VERIFIED_ROLE_ID)) return fail(res, 'NO_ROLE', "You don't have the verified role yet. Verify in the Discord server to get it, then try again.");
    if (await getAccountById(pending.discordId)) return fail(res, 'EXISTS', 'An account already exists for that Discord account. Please log in.');
    if (await getAccountByName(pending.username)) return fail(res, 'USERNAME_TAKEN', 'That username is already taken.');

    const user = { discord_id: pending.discordId, username: pending.username, password_hash: pending.passwordHash, created_at: new Date().toISOString() };
    await saveAccount(user);
    await dbRequest('account_preferences', { method: 'POST', query: 'on_conflict=discord_id', body: { discord_id: user.discord_id }, prefer: 'resolution=ignore-duplicates,return=minimal' });
    signupSessions.delete(sess.token);
    res.clearCookie('th_signup', cookieBase);
    setSession(res, user);
    await deleteVerifyMessage(message.id);
    res.json({ ok: true });
  } catch (e) { console.error('Signup complete failed:', e.status || e.message); fail(res, 'SERVER', 'Verification failed on our side. Try again shortly.', 500); }
});

/* ---- Rejoin after leaving the server: back in the server -> "website verify" again -> verified role ---- */
app.post('/api/rejoin/check', requireUser, async (req, res) => {
  try {
    const inGuild = Boolean(await getGuildMember(req.session.id));
    membershipCache.set(req.session.id, { inGuild, at: Date.now() });
    if (!inGuild) return fail(res, 'NOT_IN_GUILD', "You still haven't joined the discord.");
    res.json({ ok: true });
  } catch (e) { console.error('Rejoin check failed:', e.status || e.message); fail(res, 'SERVER', 'Could not check the Discord server right now. Try again shortly.', 500); }
});
app.post('/api/rejoin/complete', requireUser, async (req, res) => {
  try {
    const user = await getAccountById(req.session.id);
    if (!user) return fail(res, 'LOGIN_REQUIRED', 'Please log in again.', 401);
    if (!user.left_at) return res.json({ ok: true });
    const member = await getGuildMember(user.discord_id);
    if (!member) return fail(res, 'NOT_IN_GUILD', "You still haven't joined the discord.");
    const message = await findVerifyMessage(user.discord_id, Date.parse(user.left_at));
    if (!message) return fail(res, 'NO_MESSAGE', `Send "${VERIFY_PHRASE}" in the verification channel, then try again.`);
    if (!Array.isArray(member.roles) || !member.roles.includes(VERIFIED_ROLE_ID)) return fail(res, 'NO_ROLE', "You don't have the verified role yet. Verify in the Discord server to get it, then try again.");
    await clearLeft(user.discord_id);
    await deleteVerifyMessage(message.id);
    res.json({ ok: true });
  } catch (e) { console.error('Rejoin complete failed:', e.status || e.message); fail(res, 'SERVER', 'Verification failed on our side. Try again shortly.', 500); }
});
app.post('/api/logout', (req, res) => { res.clearCookie('th_session'); res.json({ ok: true }); });
app.use(express.static(path.join(__dirname, 'public')));

migrateLegacyUsers().then(() => {
  app.listen(PORT, () => { console.log(`Total Hub running on port ${PORT}`); startBackgroundJobs(); });
}).catch(err => {
  console.error('Supabase startup/import failed. Server was not started.');
  process.exit(1);
});
