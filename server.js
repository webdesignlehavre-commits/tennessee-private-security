const express = require('express');
const session = require('express-session');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_CODE = process.env.ADMIN_CODE || 'TPS2024';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// === JSON DATABASE ===
const DB_FILE = path.join(__dirname, 'data', 'db.json');
let db = { users: [], messages: [], siteContent: {}, settings: {} };

function loadDB() {
  try {
    if (!fs.existsSync(path.join(__dirname, 'data'))) fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
    if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    else saveDB();
  } catch { saveDB(); }
}

function saveDB() {
  try {
    if (!fs.existsSync(path.join(__dirname, 'data'))) fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
  } catch (e) { console.error('Save error:', e.message); }
}

// Init defaults
function initDefaults() {
  if (!db.siteContent.title) {
    db.siteContent = {
      title: "TENNESSEE PRIVATE SECURITY",
      subtitle: "Protection & Surveillance au Tennessee",
      heroTitle: "VOTRE SECURITE EST NOTRE PRIORITE",
      heroText: "Entreprise de securite privee basee a Townsend, Tennessee. Services de protection, surveillance et securite evenementielle.",
      aboutText: "Tennessee Private Security est une entreprise de securite privee fondee a Townsend, Tennessee. Avec plus de 15 ans d'experience dans le domaine de la protection des biens et des personnes, nous avons bati une reputation solide basee sur la fiabilite et le professionnalisme.",
      zones: "Townsend | Nashville | Memphis | Knoxville | Chattanooga | Clarksville",
      phone: "+1 (615) 555-0147",
      email: "contact@tennessee-private-security.com",
      emergency: "+1 (615) 555-0911",
      address: "428 Main Street, Townsend, TN 37203",
      license: "TN-SP-2024-1847",
      stats: { years: "15+", agents: "200+", clients: "500+", availability: "24/7" },
      services: [
        { icon: "&#128737;", title: "Protection Rapprochee", desc: "Gardes du corps personnalises pour personnalites et dirigeants." },
        { icon: "&#128249;", title: "Surveillance Video", desc: "Installation et monitoring de systemes de videosurveillance HD." },
        { icon: "&#128694;", title: "Patrouille Mobile", desc: "Rondes de surveillance motorisees. Intervention rapide." },
        { icon: "&#127891;", title: "Securite Evenementielle", desc: "Protection pour concerts, conferences, evenements." },
        { icon: "&#128274;", title: "Controle d'Acces", desc: "Gestion des entrees, detection d'intrusion." },
        { icon: "&#128187;", title: "Cybersecurite", desc: "Protection informatique, audit de securite." }
      ]
    };
  }
  if (!db.settings.adminPassword) {
    db.settings = {
      adminPassword: ADMIN_CODE,
      siteName: "Tennessee Private Security",
      steamApiKey: process.env.STEAM_API_KEY || "",
      maintenanceMode: false
    };
  }
  saveDB();
}

loadDB();
initDefaults();

// Middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 7 * 24 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));

// === AUTH MIDDLEWARE ===
function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: 'Non connecte' });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user?.isAdmin) return res.status(403).json({ error: 'Admin requis' });
  next();
}

// === AUTH ROUTES ===
// Steam login (simule avec pseudo pour RP)
app.post('/api/auth/steam-login', (req, res) => {
  const { username, steamId } = req.body;
  if (!username || username.length < 2) return res.status(400).json({ error: 'Pseudo requis (2+ chars)' });

  let user = db.users.find(u => u.steamId === steamId || u.username === username);
  if (!user) {
    user = {
      id: uuidv4(),
      username,
      steamId: steamId || 'steam_' + Date.now(),
      avatar: `https://api.dicebear.com/7.x/identicon/svg?seed=${username}`,
      isAdmin: false,
      createdAt: new Date().toISOString()
    };
    db.users.push(user);
    saveDB();
  }
  req.session.user = user;
  res.json({ success: true, user });
});

// Admin login
app.post('/api/auth/admin', (req, res) => {
  const { code } = req.body;
  if (code === db.settings.adminPassword) {
    const adminUser = { id: 'admin', username: 'ADMIN', isAdmin: true, avatar: '&#128737;' };
    req.session.user = adminUser;
    return res.json({ success: true, user: adminUser });
  }
  res.status(401).json({ error: 'Code admin incorrect' });
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

app.get('/api/auth/me', (req, res) => {
  if (req.session.user) return res.json({ user: req.session.user });
  res.json({ user: null });
});

// === MESSAGING ===
app.get('/api/messages', requireAuth, (req, res) => {
  const userId = req.session.user.id;
  const msgs = db.messages.filter(m => m.to === userId || m.from === userId || m.to === 'all');
  res.json(msgs.sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt)));
});

app.post('/api/messages', requireAuth, (req, res) => {
  const { to, content } = req.body;
  if (!content || content.trim() === '') return res.status(400).json({ error: 'Message vide' });
  const msg = {
    id: uuidv4(),
    from: req.session.user.id,
    fromName: req.session.user.username,
    to: to || 'all',
    content: content.trim(),
    createdAt: new Date().toISOString()
  };
  db.messages.push(msg);
  saveDB();
  res.json({ success: true, message: msg });
});

app.delete('/api/messages/:id', requireAuth, (req, res) => {
  const msg = db.messages.find(m => m.id === req.params.id);
  if (!msg) return res.status(404).json({ error: 'Message introuvable' });
  if (msg.from !== req.session.user.id && !req.session.user.isAdmin) return res.status(403).json({ error: 'Non autorise' });
  db.messages = db.messages.filter(m => m.id !== req.params.id);
  saveDB();
  res.json({ success: true });
});

// === SITE CONTENT (Admin) ===
app.get('/api/site', (req, res) => {
  res.json(db.siteContent);
});

app.put('/api/site', requireAuth, requireAdmin, (req, res) => {
  Object.assign(db.siteContent, req.body);
  saveDB();
  res.json({ success: true });
});

// === ADMIN ROUTES ===
app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  res.json(db.users);
});

app.get('/api/admin/messages', requireAuth, requireAdmin, (req, res) => {
  res.json(db.messages.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)));
});

app.delete('/api/admin/users/:id', requireAuth, requireAdmin, (req, res) => {
  db.users = db.users.filter(u => u.id !== req.params.id);
  saveDB();
  res.json({ success: true });
});

app.put('/api/admin/settings', requireAuth, requireAdmin, (req, res) => {
  Object.assign(db.settings, req.body);
  saveDB();
  res.json({ success: true });
});

app.get('/api/admin/backup', requireAuth, requireAdmin, (req, res) => {
  res.setHeader('Content-Disposition', 'attachment; filename=tps-backup.json');
  res.json(db);
});

app.post('/api/admin/restore', requireAuth, requireAdmin, (req, res) => {
  try {
    db = req.body;
    saveDB();
    res.json({ success: true });
  } catch { res.status(400).json({ error: 'Backup invalide' }); }
});

app.get('/api/admin/stats', requireAuth, requireAdmin, (req, res) => {
  res.json({
    users: db.users.length,
    messages: db.messages.length,
    sizeKB: Math.round(JSON.stringify(db).length / 1024),
    lastBackup: new Date().toISOString()
  });
});

// === SPA FALLBACK ===
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start
app.listen(PORT, () => {
  console.log('');
  console.log('  ╔═══════════════════════════════════════════════╗');
  console.log('  ║   TENNESSEE PRIVATE SECURITY - SERVEUR LANCE  ║');
  console.log('  ╠═══════════════════════════════════════════════╣');
  console.log(`  ║  URL:  http://localhost:${PORT}                  ║`);
  console.log(`  ║  Admin Code: ${db.settings.adminPassword}                        ║`);
  console.log('  ║  Messagerie: Active                            ║');
  console.log('  ╚═══════════════════════════════════════════════╝');
  console.log('');
});
