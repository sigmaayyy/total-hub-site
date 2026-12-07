import "dotenv/config";
import fs from "fs/promises";
import path from "path";
import { fileURLToPath } from "url";
import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import { Client, GatewayIntentBits, Partials } from "discord.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = process.env.PORT || 3000;
const GUILD_ID = "1379886523515928677";
const REQUIRED_ROLE_ID = "1379886523528515635";
const VERIFY_CHANNEL_ID = "1579194858390687784";
const USERS_FILE = path.join(__dirname, "users.json");
const PUBLIC_DIR = path.join(__dirname, "public");

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(PUBLIC_DIR));

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
  ],
  partials: [Partials.GuildMember, Partials.Message],
});

const users = new Map();
const verifiedCodes = new Map();

async function loadUsers() {
  try {
    const raw = await fs.readFile(USERS_FILE, "utf8");
    const parsed = JSON.parse(raw);
    for (const [k, v] of Object.entries(parsed)) {
      users.set(k, v);
    }
    console.log(`Loaded ${users.size} saved user(s) from users.json`);
  } catch (err) {
    if (err.code !== "ENOENT") {
      console.error("Failed to load users.json:", err);
    }
  }
}

async function saveUsers() {
  const obj = Object.fromEntries(users.entries());
  await fs.writeFile(USERS_FILE, JSON.stringify(obj, null, 2), "utf8");
}

function normalizeUsername(name) {
  return String(name || "").trim().toLowerCase();
}

async function getVerifiedGuildMember(username) {
  const guild = await client.guilds.fetch(GUILD_ID).catch(() => null);
  if (!guild) {
    return { ok: false, reason: "Discord server not found." };
  }

  const members = await guild.members.fetch().catch(() => null);
  if (!members) {
    return { ok: false, reason: "Could not fetch server members." };
  }

  const target = normalizeUsername(username);
  const member = members.find(
    (m) =>
      normalizeUsername(m.user?.username) === target ||
      normalizeUsername(m.user?.globalName) === target ||
      normalizeUsername(m.displayName) === target
  );

  if (!member) {
    return { ok: false, reason: "Discord account not found in the server." };
  }

  if (!member.roles.cache.has(REQUIRED_ROLE_ID)) {
    return { ok: false, reason: "Missing required verification role." };
  }

  return { ok: true, member };
}

client.once("clientReady", () => {
  console.log(`Logged in as ${client.user.tag}`);
});

client.on("messageCreate", async (message) => {
  if (message.author.bot || !message.guild) return;
  if (message.channelId !== VERIFY_CHANNEL_ID) return;

  if (message.content.trim().toLowerCase() === "website verify") {
    const member = await message.guild.members
      .fetch(message.author.id)
      .catch(() => null);

    if (!member || !member.roles.cache.has(REQUIRED_ROLE_ID)) {
      await message.reply(
        "You do not have the required role to verify for Total Hub."
      );
      return;
    }

    const code = Math.floor(100000 + Math.random() * 900000).toString();
    verifiedCodes.set(normalizeUsername(message.author.username), {
      code,
      userId: message.author.id,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    await message.reply(
      `Verification ready for **${message.author.username}**. Your code is \`${code}\` (valid for 10 minutes).`
    );
  }
});

app.post("/api/check-member", async (req, res) => {
  try {
    const rawUsername = String(req.body?.username || "").trim();
    if (!rawUsername) {
      return res.status(400).json({ error: "Username is required." });
    }

    const check = await getVerifiedGuildMember(rawUsername);
    if (!check.ok) {
      return res.status(403).json({ verified: false, error: check.reason });
    }

    return res.json({
      verified: true,
      alreadyRegistered: users.has(normalizeUsername(rawUsername)),
    });
  } catch (err) {
    console.error("Check-member error:", err);
    return res.status(500).json({ error: "Internal server error." });
  }
});

app.post("/api/signup", async (req, res) => {
  try {
    const rawUsername = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    const key = normalizeUsername(rawUsername);

    if (!key || !password) {
      return res
        .status(400)
        .json({ error: "Username and password are required." });
    }

    if (users.has(key)) {
      return res.status(409).json({
        error: "This username is already registered. Please log in instead.",
      });
    }

    const check = await getVerifiedGuildMember(rawUsername);
    if (!check.ok) {
      return res.status(403).json({ error: check.reason });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const account = {
      id: check.member.id,
      username: rawUsername,
      passwordHash,
      createdAt: Date.now(),
    };

    users.set(key, account);
    await saveUsers();

    return res.status(201).json({
      ok: true,
      user: { id: account.id, username: account.username },
    });
  } catch (err) {
    console.error("Signup error:", err);
    return res
      .status(500)
      .json({ error: "Internal server error during sign up." });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const rawUsername = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    const key = normalizeUsername(rawUsername);

    if (!key || !password) {
      return res
        .status(400)
        .json({ error: "Username and password are required." });
    }

    const existingUser = users.get(key);
    if (!existingUser) {
      return res.status(401).json({
        error: "This username is not registered yet. Please sign up first.",
      });
    }

    const passwordMatches = await bcrypt.compare(
      password,
      existingUser.passwordHash
    );
    if (!passwordMatches) {
      return res.status(401).json({ error: "Incorrect password." });
    }

    const check = await getVerifiedGuildMember(existingUser.username);
    if (!check.ok) {
      return res.status(403).json({ error: check.reason });
    }

    return res.json({
      ok: true,
      user: { id: existingUser.id, username: existingUser.username },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res
      .status(500)
      .json({ error: "Internal server error during login." });
  }
});

await loadUsers();

app.listen(PORT, () => {
  console.log(`Auth API running on http://localhost:${PORT}`);
});

client.login(process.env.DISCORD_TOKEN);