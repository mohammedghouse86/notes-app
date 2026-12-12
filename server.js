require('dotenv').config();
const express = require('express');
const session = require('express-session');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const msal = require('@azure/msal-node');
const { Issuer, generators } = require('openid-client');

const { TENANT_ID, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, SESSION_SECRET, PORT = 3000,
  OKTA_ISSUER, ALLOWED_DOMAIN } = process.env;
const PROVIDER = (process.env.PROVIDER || 'entra').toLowerCase(); // entra | google | okta
const LABELS = { entra: 'Microsoft Entra', google: 'Google', okta: 'Okta' };
const DB = path.join(__dirname, 'notes.json');

const cca = PROVIDER === 'entra' ? new msal.ConfidentialClientApplication({
  auth: { clientId: CLIENT_ID, authority: `https://login.microsoftonline.com/${TENANT_ID}`, clientSecret: CLIENT_SECRET },
}) : null;

let oidcClient;
async function oidc() {
  if (!oidcClient) {
    const issuer = await Issuer.discover(PROVIDER === 'google' ? 'https://accounts.google.com' : OKTA_ISSUER);
    oidcClient = new issuer.Client({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
      redirect_uris: [REDIRECT_URI], response_types: ['code'] });
  }
  return oidcClient;
}

const load = () => (fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, 'utf8')) : []);
const save = (n) => fs.writeFileSync(DB, JSON.stringify(n, null, 2));

const app = express();
app.set('trust proxy', 1);
app.use(express.json());
app.use(session({ secret: SESSION_SECRET || 'dev', resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto' } }));

const auth = (req, res, next) => (req.session.user ? next() : res.status(401).json({ error: 'unauthenticated' }));

// 1. Page + sign-in (redirects to the identity provider; handles the ?code= return too)
const home = () => fs.readFileSync(path.join(__dirname, 'public', 'home.html'), 'utf8')
  .replace(/{{LABEL}}/g, LABELS[PROVIDER]).replace('{{ICON}}', PROVIDER === 'entra' ? ENTRA_ICON : '');
const ENTRA_ICON = '<svg width="20" height="20" viewBox="0 0 21 21"><rect width="10" height="10" fill="#f25022"/><rect x="11" width="10" height="10" fill="#7fba00"/><rect y="11" width="10" height="10" fill="#00a4ef"/><rect x="11" y="11" width="10" height="10" fill="#ffb900"/></svg>';

app.get('/', async (req, res) => {
  try {
    if (req.session.user) return res.sendFile(path.join(__dirname, 'public', 'index.html'));
    if (req.query.error) {
      console.error('IdP error:', req.query.error, req.query.error_description);
      return res.status(401).type('text').send(`Sign-in refused: ${req.query.error_description || req.query.error}`);
    }
    if (PROVIDER === 'entra') return await entraFlow(req, res);
    return await oidcFlow(req, res);
  } catch (e) { console.error('Login failed:', e.message); res.status(500).send('Login failed'); }
});

async function entraFlow(req, res) {
  if (req.query.code) {
    if (!req.session.state || req.query.state !== req.session.state) return res.status(400).send('Bad state');
    const r = await cca.acquireTokenByCode({ code: req.query.code, scopes: ['openid', 'profile'], redirectUri: REDIRECT_URI });
    req.session.user = { id: r.account.homeAccountId, name: r.account.name || r.account.username };
    delete req.session.state;
    return res.redirect('/');
  }
  if (!req.query.login) return res.type('html').send(home());
  req.session.state = crypto.randomBytes(16).toString('hex');
  res.redirect(await cca.getAuthCodeUrl({ scopes: ['openid', 'profile'], redirectUri: REDIRECT_URI, state: req.session.state }));
}

async function oidcFlow(req, res) {
  const client = await oidc();
  if (req.query.code) {
    const chk = req.session.oidc || {};
    const ts = await client.callback(REDIRECT_URI, client.callbackParams(req),
      { state: chk.state, nonce: chk.nonce, code_verifier: chk.verifier });
    const c = ts.claims();
    if (ALLOWED_DOMAIN && c.hd !== ALLOWED_DOMAIN && !String(c.email || '').endsWith('@' + ALLOWED_DOMAIN))
      return res.status(403).type('text').send(`Account not allowed: only ${ALLOWED_DOMAIN} accounts can sign in.`);
    req.session.user = { id: `${PROVIDER}:${c.sub}`, name: c.name || c.email || c.preferred_username || c.sub };
    delete req.session.oidc;
    return res.redirect('/');
  }
  if (!req.query.login) return res.type('html').send(home());
  const o = { state: generators.state(), nonce: generators.nonce(), verifier: generators.codeVerifier() };
  req.session.oidc = o;
  const params = { scope: 'openid email profile', state: o.state, nonce: o.nonce,
    code_challenge: generators.codeChallenge(o.verifier), code_challenge_method: 'S256' };
  if (PROVIDER === 'google' && ALLOWED_DOMAIN) params.hd = ALLOWED_DOMAIN;
  res.redirect(client.authorizationUrl(params));
}

// 2. Logout: clears the app session (and signs out of Entra when using Entra)
app.get('/logout', (req, res) =>
  req.session.destroy(() => res.redirect(PROVIDER === 'entra'
    ? `https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/logout` : '/')));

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
