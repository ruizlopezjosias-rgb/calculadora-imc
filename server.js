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

function clasificar(imc, edad) {
  if (edad < 20) return 'Menor de 20 años';
  if (imc < 18.5) return 'Bajo peso';
  if (imc < 25) return 'Peso saludable';
  if (imc < 30) return 'Sobrepeso';
  return 'Obesidad';
}

const MENSAJES = { 'Peso saludable': 'Peso normal, sigue alimentándote sanamente.' };

const CONSEJOS = {
  'Bajo peso': [
    'Come 5 veces al día: tres comidas principales y dos colaciones, sin saltarte ninguna.',
    'Aumenta las porciones poco a poco e incluye alimentos nutritivos: nueces, aguacate, aceite de oliva, lácteos, huevo y legumbres.',
    'Incluye una fuente de proteína en cada comida: huevo, pollo, pescado, frijoles o lentejas.',
    'Haz ejercicio de fuerza 2 o 3 veces por semana para ganar masa muscular.',
    'Duerme de 7 a 9 horas y evita llenarte de refrescos o dulces antes de comer.',
    'Si bajas de peso sin explicación o no logras subir, consulta a un médico o nutriólogo.'
  ],
  'Sobrepeso': [
    'Reduce refrescos, jugos azucarados, frituras y productos ultraprocesados; toma agua simple.',
    'Llena la mitad del plato con verduras y elige proteínas magras (pollo, pescado, huevo, legumbres).',
    'Cuida las porciones y come despacio, sin distracciones.',
    'Camina o haz actividad moderada al menos 150 minutos por semana, más ejercicio de fuerza 2 días.',
    'Baja de peso poco a poco (máximo 0.5 a 1 kg por semana), sin dietas extremas.',
    'Duerme de 7 a 9 horas: dormir poco aumenta el apetito.',
    'Consulta a un nutriólogo para un plan adaptado a ti.'
  ],
  'Obesidad': [
    'Consulta a un médico o nutriólogo para valorar tu salud y armar un plan personalizado.',
    'Elimina refrescos, jugos azucarados, frituras y ultraprocesados; toma agua simple.',
    'Come más verduras, frutas, legumbres y proteínas magras, en porciones moderadas.',
    'Empieza con caminatas diarias de 20 a 30 minutos y aumenta poco a poco.',
    'Baja de peso de forma gradual, sin dietas extremas ni pastillas milagro.',
    'Duerme de 7 a 9 horas y lleva un registro de lo que comes.'
  ],
  'Menor de 20 años': [
    'Consulta a tu pediatra o médico: en menores de 20 años el IMC se interpreta con tablas por edad y sexo (percentiles).',
    'Mantén una alimentación variada, actividad física diaria y buen descanso.',
    'No inicies dietas por tu cuenta: el cuerpo todavía está en crecimiento.'
  ]
};

const DESCRIPCIONES = {
  'Bajo peso': 'Tu IMC está por debajo del rango saludable para adultos. Puede deberse a muchos factores (alimentación, genética, estrés o salud) y no es un diagnóstico.',
  'Peso saludable': 'Tu IMC está dentro del rango recomendado para adultos. Mantener hábitos saludables ayuda a conservarlo.',
  'Sobrepeso': 'Tu IMC está un poco por encima del rango saludable. Pequeños cambios sostenidos en tu alimentación y actividad física ayudan a cuidar tu salud.',
  'Obesidad': 'Tu IMC está en el rango de obesidad, una condición frecuente y tratable. Un profesional de la salud puede orientarte con un plan adecuado para ti.',
  'Menor de 20 años': 'En menores de 20 años el IMC no se clasifica con las categorías de adultos: se interpreta con tablas de IMC por edad y sexo. Un profesional de la salud puede ayudarte a interpretarlo.'
};

// Platillos de ejemplo (calorías aproximadas por la porción indicada)
const d = (nombre, emoji, foto, ingredientes, porcion, kcal, beneficios, consumo) =>
  ({ nombre, emoji, foto: 'img/' + foto + '.jpg', ingredientes, porcion, kcal, beneficios, consumo });

const PLATOS_BAJO = [
  d('Avena con plátano, leche y nueces', '🥣', 'avena-platano', 'Avena, leche entera, plátano y nueces', '1 tazón (≈350 g)', 500, 'Energía sostenida, fibra, calcio y grasas saludables.', 'Desayuno, varias veces por semana.'),
  d('Pollo con arroz y verduras', '🍗', 'pollo-arroz', 'Pechuga de pollo, arroz, zanahoria, calabacita y 1 cucharadita de aceite', '1 plato (≈350 g)', 480, 'Proteína para el músculo, carbohidratos para energía y vitaminas.', 'Comida principal, 3 a 4 veces por semana.'),
  d('Aguacate con huevo y pan integral', '🥑', 'aguacate-huevo', '2 huevos, ½ aguacate y 2 rebanadas de pan integral', '1 plato', 430, 'Proteína completa, grasas saludables y fibra.', 'Desayuno o cena ligera.'),
  d('Licuado de plátano con crema de cacahuate', '🥤', 'licuado-platano', 'Plátano, leche y 1 cucharada de crema de cacahuate', '1 vaso (≈350 ml)', 350, 'Calorías y proteína fáciles de tomar; potasio del plátano.', 'Colación entre comidas, sin sustituir las comidas principales.')
];
const PLATOS_SALUD = [
  d('Pechuga de pollo con ensalada', '🥗', 'pollo-ensalada', 'Pechuga a la plancha, lechuga, jitomate, pepino y 1 cucharadita de aceite de oliva', '1 plato (≈300 g)', 260, 'Proteína magra, vitaminas y fibra con pocas calorías.', 'Comida o cena, 2 a 3 veces por semana.'),
  d('Pescado con verduras al vapor', '🐟', 'pescado-verduras', 'Filete de pescado blanco, brócoli, zanahoria y calabacita', '1 plato (≈300 g)', 210, 'Proteína de fácil digestión y minerales.', 'Comida o cena, 2 veces por semana.'),
  d('Tostadas de aguacate', '🍞', 'tostadas-aguacate', '2 rebanadas de pan integral tostado, ½ aguacate, limón y sal', '2 tostadas', 280, 'Grasas saludables, fibra y potasio.', 'Desayuno o colación.'),
  d('Ensalada de atún', '🥗', 'ensalada-atun', 'Atún en agua, lechuga, jitomate, pepino y 1 cucharadita de aceite de oliva', '1 plato (≈280 g)', 210, 'Proteína magra y poca grasa saturada.', 'Comida o cena ligera.')
];
const PLATOS_CONTROL = [
  d('Ensalada de pollo', '🥗', 'ensalada-pollo', 'Pollo cocido desmenuzado, lechuga, pepino, jitomate y 1 cucharadita de aceite', '1 plato (≈300 g)', 230, 'Fibra y proteína que ayudan a sentirte satisfecho.', 'Comida o cena.'),
  d('Pescado a la plancha con verduras', '🐟', 'pescado-plancha', 'Filete de pescado, calabacita, brócoli y 1 cucharadita de aceite', '1 plato (≈300 g)', 230, 'Proteína de calidad con pocas calorías.', '2 a 3 veces por semana.'),
  d('Tacos de pollo con tortilla de maíz', '🌮', 'tacos-pollo', '3 tortillas de maíz, pollo deshebrado, lechuga, jitomate y salsa', '3 tacos pequeños', 310, 'El maíz aporta fibra y calcio; el pollo, proteína.', 'Comida, acompañados de verduras y agua.'),
  d('Sopa de verduras', '🍲', 'sopa-verduras', 'Caldo, zanahoria, calabacita, chayote, jitomate y cebolla', '1 plato hondo (≈350 ml)', 100, 'Hidrata, aporta fibra y vitaminas, y llena con pocas calorías.', 'Como entrada antes de la comida.'),
  d('Avena con fruta natural', '🥣', 'avena-fruta', 'Avena cocida en agua y fruta picada (manzana, papaya o fresa)', '1 tazón (≈300 g)', 220, 'Fibra soluble que ayuda a la saciedad.', 'Desayuno.')
];
const PLATOS = {
  'Bajo peso': PLATOS_BAJO,
  'Peso saludable': PLATOS_SALUD,
  'Sobrepeso': PLATOS_CONTROL,
  'Obesidad': PLATOS_CONTROL
};

app.post('/api/imc', auth, (req, res) => {
  const b = req.body || {};
  const p = Number(String(b.peso).replace(',', '.'));
  let a = Number(String(b.altura).replace(',', '.'));
  const edad = Number(b.edad);
  const genero = b.genero;
  if (a > 3) a /= 100; // si escribe 170, lo toma como centímetros
  if (genero !== 'Masculino' && genero !== 'Femenino') {
    return res.status(400).json({ error: 'Selecciona el género' });
  }
  if (!Number.isInteger(edad) || edad < 5 || edad > 100) {
    return res.status(400).json({ error: 'La edad debe estar entre 5 y 100 años' });
  }
  if (!(p >= 1 && p <= 500) || !(a >= 0.5 && a <= 2.5)) {
    return res.status(400).json({ error: 'Revisa el peso (kg) y la estatura (m)' });
  }
  const imc = +(p / (a * a)).toFixed(2);
  const categoria = clasificar(imc, edad);

  // Rango de peso saludable y grasa estimada: solo para adultos (20 años o más)
  let meta = '';
  let grasa = null;
  if (edad >= 20) {
    const minN = +(18.5 * a * a).toFixed(1);
    const maxN = +(24.9 * a * a).toFixed(1);
    meta = `Rango de peso saludable para tu estatura: ${minN} a ${maxN} kg.`;
    if (imc < 18.5) meta += ` Te faltan aproximadamente ${(minN - p).toFixed(1)} kg para llegar a él.`;
    else if (imc >= 25) meta += ` Necesitas bajar aproximadamente ${(p - maxN).toFixed(1)} kg para llegar a él.`;
    // Fórmula de Deurenberg (adultos): usa edad y sexo
    grasa = +(1.2 * imc + 0.23 * edad - 10.8 * (genero === 'Masculino' ? 1 : 0) - 5.4).toFixed(1);
  }

  const registro = {
    id: siguienteId++,
    usuario: req.user.usuario,
    nombre: req.user.nombre,
    genero,
    edad,
    peso: p,
    altura: a,
    imc,
    categoria,
    grasa,
    meta,
    mensaje: MENSAJES[categoria] || '',
    consejos: CONSEJOS[categoria] || [],
    descripcion: DESCRIPCIONES[categoria],
    platos: PLATOS[categoria] || [],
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