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
const { Client, GatewayIntentBits } = require('discord.js');

const {
  DISCORD_TOKEN: DISCORD_BOT_TOKEN, JWT_SECRET,
  SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY,
  GUILD_ID = '1379886523515928677',
  VERIFY_CHANNEL_ID = '1579194858390687784',
  VERIFIED_ROLE_ID = '1379886523528515635',
  VERIFY_PHRASE = 'website verify', PORT = 3000, NODE_ENV
} = process.env;

if (!JWT_SECRET || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error('Missing required environment settings. Check .env.example.');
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

/* Discord verification */
const client = new Client({ intents: [
  GatewayIntentBits.Guilds, GatewayIntentBits.GuildMembers,
  GatewayIntentBits.GuildMessages, GatewayIntentBits.MessageContent
] });
client.once('ready', () => console.log(`Discord verification connection ready as ${client.user.tag}`));
client.on('error', err => console.error('Discord connection error:', err.message));
if (DISCORD_BOT_TOKEN) {
  client.login(DISCORD_BOT_TOKEN).catch(err => {
    console.error('Discord verification is unavailable; website and existing-account login will remain online:', err.message);
  });
} else {
  console.warn('DISCORD_TOKEN is not set. Website and existing-account login will run; new signups will be temporarily unavailable.');
}
function discordReady(res) {
  if (client.isReady()) return true;
  fail(res, 'DISCORD_UNAVAILABLE', 'Discord verification is temporarily unavailable. Please try signing up again later.', 503);
  return false;
}
async function findMember(rawName) {
  const name = String(rawName || '').trim().replace(/^@/, '').toLowerCase();
  if (!/^[a-z0-9_.]{2,32}$/.test(name)) return null;
  const guild = await client.guilds.fetch(GUILD_ID);
  const results = await guild.members.search({ query: name, limit: 10 });
  return results.find(m => m.user.username.toLowerCase() === name) || null;
}
async function hasSentVerifyMessage(memberId, since) {
  const channel = await client.channels.fetch(VERIFY_CHANNEL_ID);
  const messages = await channel.messages.fetch({ limit: 100 });
  return messages.some(m => m.author.id === memberId && m.createdTimestamp >= since && m.content.trim().toLowerCase() === VERIFY_PHRASE);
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
const pending = new Map();
const PENDING_TTL = 30 * 60 * 1000;
setInterval(() => { const now = Date.now(); for (const [id, t] of pending) if (now - t > PENDING_TTL) pending.delete(id); }, 60 * 1000).unref();

app.post('/api/signup/check', async (req, res) => {
  try {
    if (!discordReady(res)) return;
    const member = await findMember(req.body.username);
    if (!member) return res.json({ ok: true, inGuild: false });
    const exists = !!(await getAccountById(member.id));
    res.json({ ok: true, inGuild: true, accountExists: exists });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not check the Discord server right now. Try again shortly.', 500); }
});
app.post('/api/signup/start', async (req, res) => {
  try {
    if (!discordReady(res)) return;
    const { username, password } = req.body;
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) return fail(res, 'BAD_PASSWORD', 'Password must be 8–128 characters.');
    const member = await findMember(username);
    if (!member) return fail(res, 'NOT_IN_GUILD', "You still haven't joined the discord.");
    if (await getAccountById(member.id)) return fail(res, 'EXISTS', 'An account already exists. Use Login.');
    pending.set(member.id, Date.now()); res.json({ ok: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Could not start sign up. Try again.', 500); }
});
app.post('/api/signup/complete', async (req, res) => {
  try {
    if (!discordReady(res)) return;
    const { username, password } = req.body;
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) return fail(res, 'BAD_PASSWORD', 'Password must be 8–128 characters.');
    const found = await findMember(username);
    if (!found) return fail(res, 'NOT_IN_GUILD', "You still haven't joined the discord.");
    if (await getAccountById(found.id)) return fail(res, 'EXISTS', 'An account already exists. Use Login.');
    const since = pending.get(found.id);
    if (!since) return fail(res, 'NO_START', 'Sign-up session expired. Start again.');
    if (!(await hasSentVerifyMessage(found.id, since))) return fail(res, 'NO_MESSAGE', `Send "${VERIFY_PHRASE}" in the verification channel, then try again.`);
    const member = await found.guild.members.fetch({ user: found.id, force: true });
    if (!member.roles.cache.has(VERIFIED_ROLE_ID)) return fail(res, 'NO_ROLE', "You don't have the verified role yet. Verify in the Discord server to get it, then try again.");
    const user = { discord_id: member.id, username: member.user.username.toLowerCase(), password_hash: await bcrypt.hash(password, 12), created_at: new Date().toISOString() };
    await saveAccount(user);
    await dbRequest('account_preferences', { method: 'POST', query: 'on_conflict=discord_id', body: { discord_id: member.id }, prefer: 'resolution=ignore-duplicates,return=minimal' });
    pending.delete(member.id); setSession(res, user); res.json({ ok: true });
  } catch (e) { console.error(e); fail(res, 'SERVER', 'Verification failed on our side. Try again shortly.', 500); }
});
app.post('/api/login', async (req, res) => {
  try {
    const user = await getAccountByName(req.body.username);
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
    res.json({ ok: true, username: user.username, discordId: user.discord_id, createdAt: user.created_at });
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
app.post('/api/logout', (req, res) => { res.clearCookie('th_session'); res.json({ ok: true }); });
app.use(express.static(path.join(__dirname, 'public')));

migrateLegacyUsers().then(() => {
  app.listen(PORT, () => console.log(`Total Hub running on port ${PORT}`));
}).catch(err => {
  console.error('Supabase startup/import failed. Server was not started.');
  process.exit(1);
});
