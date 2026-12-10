require('dotenv').config();
const express = require('express');
const session = require('express-session');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const msal = require('@azure/msal-node');

const { TENANT_ID, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, SESSION_SECRET, PORT = 3000 } = process.env;
const DB = path.join(__dirname, 'notes.json');

const cca = new msal.ConfidentialClientApplication({
  auth: {
    clientId: CLIENT_ID,
    authority: `https://login.microsoftonline.com/${TENANT_ID}`,
    clientSecret: CLIENT_SECRET,
  },
});

const load = () => (fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, 'utf8')) : []);
const save = (n) => fs.writeFileSync(DB, JSON.stringify(n, null, 2));

const app = express();
app.set('trust proxy', 1);
app.use(express.json());
app.use(session({ secret: SESSION_SECRET || 'dev', resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto' } }));

const auth = (req, res, next) => (req.session.user ? next() : res.status(401).json({ error: 'unauthenticated' }));

// 1. Page + Entra login (redirects to Microsoft; handles the ?code= return too)
app.get('/', async (req, res) => {
  try {
    if (req.session.user) return res.sendFile(path.join(__dirname, 'public', 'index.html'));
    if (req.query.code) {
      if (!req.session.state || req.query.state !== req.session.state) return res.status(400).send('Bad state');
      const r = await cca.acquireTokenByCode({ code: req.query.code, scopes: ['openid', 'profile'], redirectUri: REDIRECT_URI });
      req.session.user = { id: r.account.homeAccountId, name: r.account.name || r.account.username };
      delete req.session.state;
      return res.redirect('/');
    }
    if (!req.query.login) return res.sendFile(path.join(__dirname, 'public', 'home.html'));
    req.session.state = crypto.randomBytes(16).toString('hex');
    const url = await cca.getAuthCodeUrl({ scopes: ['openid', 'profile'], redirectUri: REDIRECT_URI, state: req.session.state });
    res.redirect(url);
  } catch (e) { res.status(500).send('Login failed'); }
});

// 2. Logout: clears the app session and signs out of Entra too
app.get('/logout', (req, res) =>
  req.session.destroy(() => res.redirect(`https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/logout`)));

// 3. List notes
app.get('/notes', auth, (req, res) =>
  res.json({ user: req.session.user.name, notes: load().filter(n => n.owner === req.session.user.id) }));

// 4. Add note
app.post('/notes', auth, (req, res) => {
  const text = String(req.body.text || '').trim();
  if (!text) return res.status(400).json({ error: 'text required' });
  const all = load();
  const note = { id: crypto.randomUUID(), owner: req.session.user.id, text, updated: new Date().toISOString() };
  all.push(note); save(all);
  res.status(201).json(note);
});

// 5. Update note
app.put('/notes/:id', auth, (req, res) => {
  const all = load();
  const note = all.find(n => n.id === req.params.id && n.owner === req.session.user.id);
  if (!note) return res.status(404).json({ error: 'not found' });
  const text = String(req.body.text || '').trim();
  if (!text) return res.status(400).json({ error: 'text required' });
  note.text = text; note.updated = new Date().toISOString(); save(all);
  res.json(note);
});

// 6. Delete note
app.delete('/notes/:id', auth, (req, res) => {
  const all = load();
  const i = all.findIndex(n => n.id === req.params.id && n.owner === req.session.user.id);
  if (i < 0) return res.status(404).json({ error: 'not found' });
  all.splice(i, 1); save(all);
  res.status(204).end();
});

app.listen(PORT, () => console.log(`Notes app on http://localhost:${PORT}`));
