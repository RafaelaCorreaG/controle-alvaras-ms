'use strict';

const express  = require('express');
const session  = require('express-session');
const bcrypt   = require('bcryptjs');
const { Pool } = require('pg');
const path     = require('path');

const app  = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

// ── Inicializar banco de dados ──────────────────────────────
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS usuarios (
      id        SERIAL PRIMARY KEY,
      nome      TEXT NOT NULL,
      email     TEXT UNIQUE NOT NULL,
      senha_hash TEXT NOT NULL,
      criado_em TIMESTAMP DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS dados (
      chave       TEXT PRIMARY KEY,
      valor       TEXT NOT NULL DEFAULT '[]',
      atualizado_em TIMESTAMP DEFAULT NOW(),
      atualizado_por TEXT
    )
  `);
  await pool.query(`
    INSERT INTO dados (chave, valor) VALUES
      ('ms_cli',  '[]'),
      ('ms_alv',  '[]'),
      ('ms_hist', '[]')
    ON CONFLICT (chave) DO NOTHING
  `);
  console.log('Banco de dados pronto.');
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
    const r = await pool.query(
      'INSERT INTO usuarios (nome, email, senha_hash) VALUES ($1, $2, $3) RETURNING id',
      [nome.trim(), email.toLowerCase().trim(), hash]
    );
    req.session.userId   = r.rows[0].id;
    req.session.userName = nome.trim();
    return res.json({ ok: true, nome: nome.trim() });
  } catch (e) {
    if (e.code === '23505') return res.status(400).json({ error: 'Este e-mail já está cadastrado.' });
    console.error('register:', e.message);
    return res.status(500).json({ error: 'Erro interno do servidor.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, senha } = req.body || {};
  if (!email || !senha)
    return res.status(400).json({ error: 'Preencha e-mail e senha.' });

  try {
    const r = await pool.query('SELECT * FROM usuarios WHERE email = $1', [email.toLowerCase().trim()]);
    if (!r.rows.length)
      return res.status(401).json({ error: 'E-mail ou senha incorretos.' });

    const user = r.rows[0];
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
    const r = await pool.query(
      "SELECT chave, valor FROM dados WHERE chave IN ('ms_cli','ms_alv','ms_hist')"
    );
    const dados = { ms_cli: [], ms_alv: [], ms_hist: [], lastModified };
    for (const row of r.rows) dados[row.chave] = JSON.parse(row.valor);
    return res.json(dados);
  } catch (e) {
    console.error('get dados:', e.message);
    return res.status(500).json({ error: 'Erro ao carregar dados.' });
  }
});

app.post('/api/dados', auth, async (req, res) => {
  const { ms_cli, ms_alv, ms_hist } = req.body || {};
  const nome = req.session.userName;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const upsert = (chave, valor) => client.query(
      `INSERT INTO dados (chave, valor, atualizado_em, atualizado_por)
       VALUES ($1, $2, NOW(), $3)
       ON CONFLICT (chave) DO UPDATE
       SET valor = $2, atualizado_em = NOW(), atualizado_por = $3`,
      [chave, JSON.stringify(valor), nome]
    );
    if (ms_cli  !== undefined) await upsert('ms_cli',  ms_cli);
    if (ms_alv  !== undefined) await upsert('ms_alv',  ms_alv);
    if (ms_hist !== undefined) await upsert('ms_hist', ms_hist);
    await client.query('COMMIT');
    broadcast(req.session.id);
    return res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('post dados:', e.message);
    return res.status(500).json({ error: 'Erro ao salvar dados.' });
  } finally {
    client.release();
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
