const express = require('express');
const crypto  = require('crypto');
const path    = require('path');
const { Client, GatewayIntentBits, ChannelType } = require('discord.js');
const { Pool } = require('pg');

// ---------- Database ----------
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

async function dbInit() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      username    TEXT PRIMARY KEY,
      salt        TEXT NOT NULL,
      hash        TEXT NOT NULL,
      token       TEXT NOT NULL DEFAULT '',
      rules       JSONB NOT NULL DEFAULT '{}',
      welcome     JSONB NOT NULL DEFAULT '{}'
    )
  `);
}

// ---------- Encryption (AES-256-GCM) ----------
let KEY;
if (process.env.SECRET_KEY) {
  KEY = crypto.createHash('sha256').update(process.env.SECRET_KEY).digest();
} else {
  // fallback para sa local dev (walang SECRET_KEY)
  KEY = crypto.randomBytes(32);
  console.warn('WARNING: No SECRET_KEY set. Using random key — tokens will be lost on restart!');
}

const encrypt = (text) => {
  const iv   = crypto.randomBytes(12);
  const c    = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
};
const decrypt = (s) => {
  const [iv, tag, data] = s.split('.').map((x) => Buffer.from(x, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]).toString('utf8');
};

// ---------- User DB helpers ----------
const getUser = async (username) => {
  const r = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
  return r.rows[0] || null;
};

const saveUser = async (u) => {
  await pool.query(`
    INSERT INTO users (username, salt, hash, token, rules, welcome)
    VALUES ($1,$2,$3,$4,$5,$6)
    ON CONFLICT (username) DO UPDATE
      SET salt=$2, hash=$3, token=$4, rules=$5, welcome=$6
  `, [u.username, u.salt, u.hash, u.token, JSON.stringify(u.rules), JSON.stringify(u.welcome)]);
};

const userExists = async (username) => {
  const r = await pool.query('SELECT 1 FROM users WHERE username=$1', [username]);
  return r.rowCount > 0;
};

// ---------- Config ----------
const INVITE_CODE = process.env.INVITE_CODE || '';
const scrypt      = (pw, salt) => new Promise((res, rej) =>
  crypto.scrypt(pw, salt, 64, (e, k) => (e ? rej(e) : res(k)))
);
const DUMMY_SALT  = crypto.randomBytes(16);

// ---------- Bots (isa bawat account, in-memory) ----------
const bots  = new Map(); // username -> { client, status, lastError }
const botOf = (u) => {
  if (!bots.has(u)) bots.set(u, { client: null, status: 'offline', lastError: '' });
  return bots.get(u);
};

async function stopBot(u) {
  const b = botOf(u);
  if (b.client) { b.client.destroy(); b.client = null; }
  b.status = 'offline';
}

async function startBot(u) {
  await stopBot(u);
  const user = await getUser(u);
  if (!user || !user.token) throw new Error('Wala pang token.');
  const b = botOf(u);

  const c = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMembers,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
    ],
  });

  c.on('messageCreate', async (m) => {
    if (m.author.bot || !m.guild) return;
    const text = m.content.toLowerCase();
    const dbUser = await getUser(u);
    const rules  = (dbUser && dbUser.rules[m.guild.id]) || [];
    const rule   = rules.find((r) => r.keyword && text.includes(r.keyword.toLowerCase()));
    if (rule) m.reply(rule.reply).catch(() => {});
  });

  c.on('guildMemberAdd', async (member) => {
    const dbUser = await getUser(u);
    const w = dbUser && dbUser.welcome[member.guild.id];
    if (!w || !w.channelId || !w.text) return;
    const ch = member.guild.channels.cache.get(w.channelId);
    if (ch && ch.isTextBased()) {
      ch.send(
        w.text
          .replaceAll('{user}',   `<@${member.id}>`)
          .replaceAll('{server}', member.guild.name)
      ).catch(() => {});
    }
  });

  c.on('error',           (e) => { b.lastError = e.message; });
  c.on('shardDisconnect', ()  => { b.status = 'reconnecting'; });
  c.on('shardResume',     ()  => { b.status = 'online'; });

  b.status    = 'connecting';
  b.lastError = '';
  try {
    await c.login(decrypt(user.token));
    b.client = c;
    b.status = 'online';
  } catch (e) {
    c.destroy();
    b.status    = 'offline';
    b.lastError = e.message;
    throw e;
  }
}

// ---------- Sessions ----------
const sessions = new Map(); // sid -> { user, exp }
const hits     = new Map();

const limited = (key, max, windowMs) => {
  const now  = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  hits.set(key, list);
  return list.length >= max;
};
const hit = (key) => hits.set(key, [...(hits.get(key) || []), Date.now()]);

const parseCookies = (req) =>
  Object.fromEntries(
    (req.headers.cookie || '').split(';').map((s) => s.trim().split('=')).filter((p) => p[0])
  );

function startSession(res, username) {
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { user: username, exp: Date.now() + 7 * 24 * 3600 * 1000 });
  res.setHeader('Set-Cookie',
    `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800` +
    (process.env.NODE_ENV === 'production' ? '; Secure' : '')
  );
}

const auth = async (req, res, next) => {
  const sid = parseCookies(req).sid;
  const s   = sessions.get(sid);
  if (s && s.exp > Date.now() && await userExists(s.user)) {
    req.user = s.user;
    req.sid  = sid;
    return next();
  }
  res.status(401).json({ error: 'Kailangan mag-login.' });
};

// ---------- App ----------
const app = express();
if (process.env.NODE_ENV === 'production') app.set('trust proxy', 1);
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const wrap = (fn) => async (req, res) => {
  try   { res.json((await fn(req, res)) || { ok: true }); }
  catch (e) { res.status(res.statusCode >= 400 ? res.statusCode : 400).json({ error: e.message }); }
};

// ---------- Public routes ----------
app.get('/api/config', (req, res) => res.json({ inviteRequired: !!INVITE_CODE }));

app.post('/api/register', wrap(async (req, res) => {
  const ip       = req.ip;
  if (limited('r' + ip, 10, 3600 * 1000)) { res.status(429); throw new Error('Maraming register attempt. Subukan ulit mamaya.'); }
  hit('r' + ip);

  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (!/^[a-z0-9_]{3,20}$/.test(username)) throw new Error('Username: 3-20 letra, numero o underscore lang.');
  if (password.length < 8)   throw new Error('Dapat hindi bababa sa 8 characters ang password.');
  if (password.length > 200) throw new Error('Masyadong mahaba ang password.');
  if (INVITE_CODE && req.body.invite !== INVITE_CODE) throw new Error('Mali ang invite code.');
  if (await userExists(username)) throw new Error('Gamit na ang username na iyan.');

  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt);
  await saveUser({
    username,
    salt:    salt.toString('hex'),
    hash:    hash.toString('hex'),
    token:   '',
    rules:   {},
    welcome: {},
  });
  startSession(res, username);
}));

app.post('/api/login', wrap(async (req, res) => {
  const ip       = req.ip;
  if (limited('l' + ip, 8, 10 * 60 * 1000)) { res.status(429); throw new Error('Maraming maling try. Subukan ulit mamaya.'); }

  const username = String(req.body.username || '').trim().toLowerCase();
  const user     = await getUser(username);
  const given    = await scrypt(
    String(req.body.password || '').slice(0, 200),
    user ? Buffer.from(user.salt, 'hex') : DUMMY_SALT
  );
  if (!user || !crypto.timingSafeEqual(given, Buffer.from(user.hash, 'hex'))) {
    hit('l' + ip);
    res.status(401);
    throw new Error('Mali ang username o password.');
  }
  startSession(res, username);
}));

// ---------- Protected routes ----------
app.use('/api', auth);

app.post('/api/logout', wrap(async (req) => {
  sessions.delete(req.sid);
}));

app.param('id', (req, res, next, id) =>
  /^\d{5,25}$/.test(id) ? next() : res.status(400).json({ error: 'Invalid server id.' })
);

const guildOf = (req) => {
  const c = botOf(req.user).client;
  const g = c && c.guilds.cache.get(req.params.id);
  if (!g) throw new Error('Hindi nahanap ang server (offline ba ang bot?).');
  return g;
};

app.get('/api/state', wrap(async (req) => {
  const b    = botOf(req.user);
  const user = await getUser(req.user);
  return {
    username:  req.user,
    status:    b.status,
    lastError: b.lastError,
    hasToken:  !!(user && user.token),
    tag:       b.client ? b.client.user.tag : null,
    guilds:    b.client
      ? b.client.guilds.cache.map((g) => ({ id: g.id, name: g.name, members: g.memberCount }))
      : [],
  };
}));

app.post('/api/token', wrap(async (req) => {
  const t = String(req.body.token || '').trim();
  if (t.length < 50) throw new Error('Mukhang hindi valid ang token.');
  const user  = await getUser(req.user);
  user.token  = encrypt(t);
  await saveUser(user);
  await startBot(req.user);
}));

app.post('/api/bot/start',  wrap(async (req) => { await startBot(req.user); }));
app.post('/api/bot/stop',   wrap(async (req) => { await stopBot(req.user); }));

app.delete('/api/token', wrap(async (req) => {
  await stopBot(req.user);
  const user = await getUser(req.user);
  user.token  = '';
  await saveUser(user);
}));

app.get('/api/guild/:id', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const members = await g.members.fetch({ limit: 100 });
  return {
    channels: g.channels.cache
      .filter((c) => c.type === ChannelType.GuildText)
      .map((c) => ({ id: c.id, name: c.name })),
    members: members.map((m) => ({
      id:  m.id,
      name: m.displayName,
      tag:  m.user.username,
      bot:  m.user.bot,
    })),
    rules:   user.rules[g.id]   || [],
    welcome: user.welcome[g.id] || { channelId: '', text: '' },
  };
}));

app.post('/api/guild/:id/send', wrap(async (req) => {
  const ch = guildOf(req).channels.cache.get(req.body.channelId);
  if (!ch || !ch.isTextBased()) throw new Error('Pumili ng text channel.');
  const content = String(req.body.content || '').trim();
  if (!content) throw new Error('Walang laman ang mensahe.');
  await ch.send(content.slice(0, 2000));
}));

app.post('/api/guild/:id/kick', wrap(async (req) => {
  await guildOf(req).members.kick(req.body.userId, 'Via panel');
}));
app.post('/api/guild/:id/ban', wrap(async (req) => {
  await guildOf(req).members.ban(req.body.userId, { reason: 'Via panel' });
}));

app.put('/api/guild/:id/rules', wrap(async (req) => {
  const user = await getUser(req.user);
  user.rules[req.params.id] = (Array.isArray(req.body.rules) ? req.body.rules : [])
    .map((r) => ({
      keyword: String(r.keyword || '').trim(),
      reply:   String(r.reply   || '').slice(0, 2000),
    }))
    .filter((r) => r.keyword && r.reply);
  await saveUser(user);
}));

app.put('/api/guild/:id/welcome', wrap(async (req) => {
  const user = await getUser(req.user);
  user.welcome[req.params.id] = {
    channelId: String(req.body.channelId || ''),
    text:      String(req.body.text      || '').slice(0, 2000),
  };
  await saveUser(user);
}));

// ---------- Boot ----------
const PORT = process.env.PORT || 3000;

(async () => {
  await dbInit();
  console.log('Database ready.');

  app.listen(PORT, async () => {
    console.log(`Panel running on port ${PORT}`);

    // Auto-start bots for all users that have a saved token
    const result = await pool.query('SELECT username, token FROM users WHERE token != \'\'');
    for (const row of result.rows) {
      try {
        await startBot(row.username);
        console.log(`Bot online: ${row.username}`);
      } catch (e) {
        console.error(`Bot error (${row.username}):`, e.message);
      }
    }
  });
})();

process.on('unhandledRejection', (e) => console.error('Unhandled:', e));
