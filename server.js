'use strict';

const express  = require('express');
const session  = require('express-session');
const bcrypt   = require('bcryptjs');
const path     = require('path');

const app = express();
const usePG = !!process.env.DATABASE_URL;

// ── Abstração de banco: SQLite local ou PostgreSQL em produção ──
let db;

async function initDB() {
  if (usePG) {
    // ── PostgreSQL (Render / produção) ──────────────────────
    const { Pool } = require('pg');
    db = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
    });
    db.query_ = (sql, params) => db.query(sql, params).then(r => r.rows);
    await db.query(`
      CREATE TABLE IF NOT EXISTS usuarios (
        id         SERIAL PRIMARY KEY,
        nome       TEXT NOT NULL,
        email      TEXT UNIQUE NOT NULL,
        senha_hash TEXT NOT NULL,
        criado_em  TIMESTAMP DEFAULT NOW()
      )
    `);
    await db.query(`
      CREATE TABLE IF NOT EXISTS dados (
        chave         TEXT PRIMARY KEY,
        valor         TEXT NOT NULL DEFAULT '[]',
        atualizado_em TIMESTAMP DEFAULT NOW(),
        atualizado_por TEXT
      )
    `);
    await db.query(`
      INSERT INTO dados (chave, valor) VALUES
        ('ms_cli','[]'),('ms_alv','[]'),('ms_hist','[]')
      ON CONFLICT (chave) DO NOTHING
    `);
  } else {
    // ── SQLite (local / preview) ────────────────────────────
    const SQLite = require('better-sqlite3');
    const dbPath = path.join(__dirname, 'alvaras.db');
    const sqlite = new SQLite(dbPath);
    sqlite.pragma('journal_mode = WAL');

    sqlite.exec(`
      CREATE TABLE IF NOT EXISTS usuarios (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        nome       TEXT NOT NULL,
        email      TEXT UNIQUE NOT NULL,
        senha_hash TEXT NOT NULL,
        criado_em  DATETIME DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS dados (
        chave         TEXT PRIMARY KEY,
        valor         TEXT NOT NULL DEFAULT '[]',
        atualizado_em DATETIME DEFAULT CURRENT_TIMESTAMP,
        atualizado_por TEXT
      );
      INSERT OR IGNORE INTO dados (chave,valor) VALUES
        ('ms_cli','[]'),('ms_alv','[]'),('ms_hist','[]');
    `);

    // Adapta interface para ser async como pg
    db = {
      query_: (sql, params = []) => Promise.resolve(sqlite.prepare(sql).all(...params)),
      run:    (sql, params = []) => Promise.resolve(sqlite.prepare(sql).run(...params)),
      transaction: fn => fn(),
    };
    db.transaction_ = async (fns) => {
      const txn = sqlite.transaction(() => fns.forEach(f => f()));
      txn();
    };
  }
  console.log(`Banco de dados pronto (${usePG ? 'PostgreSQL' : 'SQLite'}).`);
}

// ── Helpers de query unificados ─────────────────────────────
async function dbQuery(sql, params = []) {
  if (usePG) {
    const r = await db.query(sql, params);
    return r.rows;
  }
  return db.query_(sql, params);
}

async function dbRun(sql, params = []) {
  if (usePG) {
    await db.query(sql, params);
  } else {
    await db.run(sql, params);
  }
}

// Upsert compatível com ambos os bancos
async function upsertDado(chave, valor, nome) {
  if (usePG) {
    await db.query(
      `INSERT INTO dados (chave,valor,atualizado_em,atualizado_por)
       VALUES ($1,$2,NOW(),$3)
       ON CONFLICT (chave) DO UPDATE
       SET valor=$2, atualizado_em=NOW(), atualizado_por=$3`,
      [chave, JSON.stringify(valor), nome]
    );
  } else {
    await db.run(
      `INSERT INTO dados (chave,valor,atualizado_em,atualizado_por)
       VALUES (?,?,CURRENT_TIMESTAMP,?)
       ON CONFLICT (chave) DO UPDATE
       SET valor=excluded.valor, atualizado_em=CURRENT_TIMESTAMP, atualizado_por=excluded.atualizado_por`,
      [chave, JSON.stringify(valor), nome]
    );
  }
}

// ── Middleware ──────────────────────────────────────────────
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: process.env.SESSION_SECRET || 'ms-alvaras-secret-chave-interna-2025',
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 dias
    httpOnly: true,
    secure: false, // true apenas com HTTPS configurado
  },
}));

// ── Middleware de autenticação ──────────────────────────────
const auth = (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Não autenticado' });
  next();
};

// ── SSE — sincronização em tempo real ──────────────────────
const sseClients = new Set();
let lastModified = Date.now();

function broadcast(excludeSessionId) {
  lastModified = Date.now();
  for (const c of sseClients) {
    if (c.sid !== excludeSessionId) {
      try { c.res.write(`data: ${lastModified}\n\n`); } catch (_) {}
    }
  }
}

// ════════════════════════════════════════════════════════════
// ROTAS — AUTH
// ════════════════════════════════════════════════════════════

app.post('/api/auth/register', async (req, res) => {
  const { nome, email, senha } = req.body || {};
  if (!nome?.trim() || !email?.trim() || !senha)
    return res.status(400).json({ error: 'Preencha todos os campos.' });
  if (senha.length < 6)
    return res.status(400).json({ error: 'A senha deve ter no mínimo 6 caracteres.' });

  try {
    const hash = await bcrypt.hash(senha, 10);
    const sql = usePG
      ? 'INSERT INTO usuarios (nome, email, senha_hash) VALUES ($1, $2, $3) RETURNING id'
      : 'INSERT INTO usuarios (nome, email, senha_hash) VALUES (?, ?, ?) RETURNING id';
    const rows = await dbQuery(sql, [nome.trim(), email.toLowerCase().trim(), hash]);
    req.session.userId   = rows[0].id;
    req.session.userName = nome.trim();
    return res.json({ ok: true, nome: nome.trim() });
  } catch (e) {
    if (e.code === '23505' || (e.message||'').includes('UNIQUE')) return res.status(400).json({ error: 'Este e-mail já está cadastrado.' });
    console.error('register:', e.message);
    return res.status(500).json({ error: 'Erro interno do servidor.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, senha } = req.body || {};
  if (!email || !senha)
    return res.status(400).json({ error: 'Preencha e-mail e senha.' });

  try {
    const sql = usePG ? 'SELECT * FROM usuarios WHERE email = $1' : 'SELECT * FROM usuarios WHERE email = ?';
    const rows = await dbQuery(sql, [email.toLowerCase().trim()]);
    if (!rows.length) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });

    const user = rows[0];
    const ok   = await bcrypt.compare(senha, user.senha_hash);
    if (!ok) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });

    req.session.userId   = user.id;
    req.session.userName = user.nome;
    return res.json({ ok: true, nome: user.nome });
  } catch (e) {
    console.error('login:', e.message);
    return res.status(500).json({ error: 'Erro interno do servidor.' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/auth/me', (req, res) => {
  if (!req.session.userId) return res.json({ autenticado: false });
  return res.json({ autenticado: true, id: req.session.userId, nome: req.session.userName });
});

// ════════════════════════════════════════════════════════════
// ROTAS — DADOS
// ════════════════════════════════════════════════════════════

app.get('/api/dados', auth, async (req, res) => {
  try {
    const rows = await dbQuery("SELECT chave, valor FROM dados WHERE chave IN ('ms_cli','ms_alv','ms_hist')");
    const dados = { ms_cli: [], ms_alv: [], ms_hist: [], lastModified };
    for (const row of rows) dados[row.chave] = JSON.parse(row.valor);
    return res.json(dados);
  } catch (e) {
    console.error('get dados:', e.message);
    return res.status(500).json({ error: 'Erro ao carregar dados.' });
  }
});

app.post('/api/dados', auth, async (req, res) => {
  const { ms_cli, ms_alv, ms_hist } = req.body || {};
  const nome = req.session.userName;

  try {
    if (ms_cli  !== undefined) await upsertDado('ms_cli',  ms_cli,  nome);
    if (ms_alv  !== undefined) await upsertDado('ms_alv',  ms_alv,  nome);
    if (ms_hist !== undefined) await upsertDado('ms_hist', ms_hist, nome);
    broadcast(req.session.id);
    return res.json({ ok: true });
  } catch (e) {
    console.error('post dados:', e.message);
    return res.status(500).json({ error: 'Erro ao salvar dados.' });
  }
});

// ── SSE ────────────────────────────────────────────────────
app.get('/api/events', auth, (req, res) => {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  res.write(': connected\n\n');
  res.write(`data: ${lastModified}\n\n`);

  const client = { res, sid: req.session.id };
  sseClients.add(client);

  // Keepalive a cada 25s para evitar timeout de proxy
  const ka = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_) {}
  }, 25000);

  req.on('close', () => {
    clearInterval(ka);
    sseClients.delete(client);
  });
});

app.get('/api/ping', auth, (req, res) => res.json({ lastModified, usuarios: sseClients.size }));

// ── Health check (evita spin-down no Render free tier) ─────
app.get('/health', (_, res) => res.send('OK'));

// ════════════════════════════════════════════════════════════
// PÁGINAS
// ════════════════════════════════════════════════════════════
app.get('/login',  (_, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/', (req, res) => {
  if (!req.session.userId) return res.redirect('/login');
  res.sendFile(path.join(__dirname, 'public', 'app.html'));
});
app.get('*', (req, res) => res.redirect(req.session?.userId ? '/' : '/login'));

// ════════════════════════════════════════════════════════════
// INICIAR
// ════════════════════════════════════════════════════════════
const PORT = process.env.PORT || 3000;
initDB()
  .then(() => app.listen(PORT, () => console.log(`Servidor rodando em http://localhost:${PORT}`)))
  .catch(err => { console.error('Erro fatal ao iniciar:', err); process.exit(1); });
