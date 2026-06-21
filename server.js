require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { ethers } = require('ethers');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.use(cors());
app.use(express.json());

const CONFIG = {
  ALCHEMY_SEI: process.env.ALCHEMY_SEI,
  SUPABASE_URL: process.env.SUPABASE_URL,
  SUPABASE_KEY: process.env.SUPABASE_KEY,
  JWT_SECRET: process.env.JWT_SECRET || 'novuz_secret_key_2026_latam',
  USDC_CONTRACT: '0x3894085Ef7Ff0f0aeDf52E2A2704928d1Ec074F',
  USDY_CONTRACT: '0x96F6ef951840721AdBF46Ac996b59E0235CB985C',
  PORT: process.env.PORT || 3000
};

const provider = new ethers.JsonRpcProvider(CONFIG.ALCHEMY_SEI);
const supabase = createClient(CONFIG.SUPABASE_URL, CONFIG.SUPABASE_KEY);

function createUserWallet() {
  const wallet = ethers.Wallet.createRandom();
  return { address: wallet.address, privateKey: wallet.privateKey };
}

function verifyToken(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No autorizado' });
  try {
    req.user = jwt.verify(token, CONFIG.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalido' });
  }
}

app.post('/auth/register', async (req, res) => {
  try {
    const { name, email, password, country } = req.body;
    const { data: existing } = await supabase.from('users').select('id').eq('email', email).single();
    if (existing) return res.status(400).json({ error: 'Email ya registrado' });
    const passwordHash = await bcrypt.hash(password, 12);
    const wallet = createUserWallet();
    const { data: user, error } = await supabase.from('users').insert({
      name, email, password_hash: passwordHash, country,
      wallet_address: wallet.address, balance_usdy: 0,
      created_at: new Date().toISOString()
    }).select().single();
    if (error) throw error;
    const token = jwt.sign({ id: user.id, email: user.email }, CONFIG.JWT_SECRET, { expiresIn: '30d' });
    res.json({ success: true, token, user: { id: user.id, name: user.name, email: user.email, country: user.country, wallet_address: wallet.address } });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Error al registrar' });
  }
});

app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const { data: user } = await supabase.from('users').select('*').eq('email', email).single();
    if (!user) return res.status(401).json({ error: 'Credenciales invalidas' });
    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) return res.status(401).json({ error: 'Credenciales invalidas' });
    const token = jwt.sign({ id: user.id, email: user.email }, CONFIG.JWT_SECRET, { expiresIn: '30d' });
    res.json({ success: true, token, user: { id: user.id, name: user.name, email: user.email, country: user.country, wallet_address: user.wallet_address, balance_usdy: user.balance_usdy } });
  } catch (err) {
    res.status(500).json({ error: 'Error al iniciar sesion' });
  }
});

app.get('/balance', verifyToken, async (req, res) => {
  try {
    const { data: user } = await supabase.from('users').select('balance_usdy, wallet_address').eq('id', req.user.id).single();
    const bal = user?.balance_usdy || 0;
    res.json({ success: true, balance_usdy: bal, balance_usd: bal, earned_monthly: bal * 0.0465 / 12, apy: 4.65, wallet_address: user?.wallet_address });
  } catch (err) {
    res.status(500).json({ error: 'Error al obtener balance' });
  }
});

app.post('/send', verifyToken, async (req, res) => {
  try {
    const { to_email, amount } = req.body;
    const { data: recipient } = await supabase.from('users').select('id, balance_usdy, name').eq('email', to_email).single();
    if (!recipient) return res.status(404).json({ error: 'Usuario no encontrado' });
    const { data: sender } = await supabase.from('users').select('balance_usdy, name').eq('id', req.user.id).single();
    if (sender.balance_usdy < amount) return res.status(400).json({ error: 'Balance insuficiente' });
    await supabase.from('users').update({ balance_usdy: sender.balance_usdy - amount }).eq('id', req.user.id);
    await supabase.from('users').update({ balance_usdy: recipient.balance_usdy + amount }).eq('id', recipient.id);
    await supabase.from('transactions').insert([
      { user_id: req.user.id, type: 'send', amount_usdy: amount, status: 'confirmed', created_at: new Date().toISOString() },
      { user_id: recipient.id, type: 'receive', amount_usdy: amount, status: 'confirmed', created_at: new Date().toISOString() }
    ]);
    res.json({ success: true, amount, recipient_name: recipient.name });
  } catch (err) {
    res.status(500).json({ error: 'Error al enviar: ' + err.message });
  }
});

app.get('/transactions', verifyToken, async (req, res) => {
  try {
    const { data: txs } = await supabase.from('transactions').select('*').eq('user_id', req.user.id).order('created_at', { ascending: false }).limit(20);
    res.json({ success: true, transactions: txs || [] });
  } catch (err) {
    res.status(500).json({ error: 'Error al obtener historial' });
  }
});

app.get('/health', async (req, res) => {
  res.json({ status: 'ok', network: 'SEI Mainnet', app: 'Novuz', timestamp: new Date().toISOString() });
});

app.listen(CONFIG.PORT, () => {
  console.log('Novuz Backend corriendo en puerto ' + CONFIG.PORT);
});

module.exports = app;
