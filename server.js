const express = require('express');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- Usuarios (en memoria) ----------
const hashear = (pass, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(pass, salt, 64).toString('hex');
const verificar = (pass, guardado) => {
  const [salt, h] = guardado.split(':');
  return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(pass, salt, 64));
};

const usuarios = [
  { usuario: 'admin', nombre: 'Administrador', rol: 'administrador',
    clave: hashear(process.env.ADMIN_PASSWORD || 'admin123') },
  { usuario: 'usuario', nombre: 'Usuario Demo', rol: 'usuario',
    clave: hashear('usuario123') }
];

// ---------- Sesiones ----------
const sesiones = new Map(); // token -> { usuario, expira }

function crearSesion(u) {
  const token = crypto.randomBytes(24).toString('hex');
  sesiones.set(token, { usuario: u.usuario, expira: Date.now() + 8 * 3600 * 1000 });
  return { token, usuario: u.usuario, nombre: u.nombre, rol: u.rol };
}

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const s = sesiones.get(token);
  if (!s || s.expira < Date.now()) {
    sesiones.delete(token);
    return res.status(401).json({ error: 'Sesión no válida' });
  }
  req.token = token;
  req.user = usuarios.find(u => u.usuario === s.usuario);
  next();
}

const soloAdmin = (req, res, next) =>
  req.user.rol === 'administrador'
    ? next()
    : res.status(403).json({ error: 'Solo para administradores' });

// ---------- Autenticación ----------
app.post('/api/login', (req, res) => {
  const { usuario = '', password = '' } = req.body || {};
  const u = usuarios.find(x => x.usuario === String(usuario).trim().toLowerCase());
  if (!u || !verificar(String(password), u.clave)) {
    return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
  }
  res.json(crearSesion(u));
});

// Las cuentas nuevas siempre son rol "usuario"
app.post('/api/registro', (req, res) => {
  const { nombre = '', usuario = '', password = '' } = req.body || {};
  const user = String(usuario).trim().toLowerCase();
  if (nombre.trim().length < 2) return res.status(400).json({ error: 'Escribe tu nombre' });
  if (!/^[a-z0-9_]{3,20}$/.test(user)) {
    return res.status(400).json({ error: 'Usuario: 3 a 20 letras, números o guion bajo' });
  }
  if (String(password).length < 6) {
    return res.status(400).json({ error: 'La contraseña debe tener al menos 6 caracteres' });
  }
  if (usuarios.some(u => u.usuario === user)) {
    return res.status(409).json({ error: 'Ese usuario ya existe' });
  }
  const nuevo = { usuario: user, nombre: nombre.trim().slice(0, 40), rol: 'usuario', clave: hashear(String(password)) };
  usuarios.push(nuevo);
  res.status(201).json(crearSesion(nuevo));
});

app.post('/api/logout', auth, (req, res) => {
  sesiones.delete(req.token);
  res.json({ ok: true });
});

app.get('/api/yo', auth, (req, res) => {
  const { usuario, nombre, rol } = req.user;
  res.json({ usuario, nombre, rol });
});

// ---------- IMC ----------
let historial = [];
let siguienteId = 1;

function clasificar(imc) {
  if (imc < 18.5) return 'Bajo peso';
  if (imc < 25) return 'Peso normal';
  if (imc < 30) return 'Sobrepeso';
  return 'Obesidad';
}

app.post('/api/imc', auth, (req, res) => {
  const p = Number(String((req.body || {}).peso).replace(',', '.'));
  let a = Number(String((req.body || {}).altura).replace(',', '.'));
  if (a > 3) a /= 100; // si escribe 170, lo toma como centímetros
  if (!(p >= 1 && p <= 500) || !(a >= 0.5 && a <= 2.5)) {
    return res.status(400).json({ error: 'Revisa el peso (kg) y la estatura (m)' });
  }
  const imc = +(p / (a * a)).toFixed(2);
  const registro = {
    id: siguienteId++,
    usuario: req.user.usuario,
    nombre: req.user.nombre,
    peso: p,
    altura: a,
    imc,
    categoria: clasificar(imc),
    fecha: new Date().toLocaleString('es-MX', { timeZone: 'America/Mexico_City' })
  };
  historial.push(registro);
  res.status(201).json(registro);
});

// Administrador: todo el historial. Usuario: solo el suyo.
app.get('/api/historial', auth, (req, res) => {
  const lista = req.user.rol === 'administrador'
    ? historial
    : historial.filter(r => r.usuario === req.user.usuario);
  res.json([...lista].reverse());
});

app.delete('/api/historial/:id', auth, soloAdmin, (req, res) => {
  historial = historial.filter(r => r.id !== Number(req.params.id));
  res.json({ ok: true });
});

app.get('/api/usuarios', auth, soloAdmin, (req, res) => {
  res.json(usuarios.map(u => ({
    usuario: u.usuario,
    nombre: u.nombre,
    rol: u.rol,
    registros: historial.filter(r => r.usuario === u.usuario).length
  })));
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});