const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '7mb' })); // las fotos llegan en base64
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
  BD.perfiles[req.user.usuario] = { edad, genero, peso: p, altura: a, imc, categoria }; // para objetivos nutricionales
  guardarBD();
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

// ================= MI ALIMENTACIÓN INTELIGENTE =================
// Los datos se guardan en la carpeta /data (JSON + fotos). Las fotos solo las ve su dueño.
const DATA = path.join(__dirname, 'data');
const FOTOS = path.join(DATA, 'fotos');
fs.mkdirSync(FOTOS, { recursive: true });
const ARCH = path.join(DATA, 'nutricion.json');
let BD = { alimentos: [], perfiles: {}, sig: 1 };
try { BD = { ...BD, ...JSON.parse(fs.readFileSync(ARCH, 'utf8')) }; } catch (e) { /* primera vez */ }
const guardarBD = () => fs.writeFileSync(ARCH, JSON.stringify(BD));

const MODELO = process.env.ANTHROPIC_MODEL || 'claude-haiku-5-5';
const COMIDAS = { Desayuno: 0.25, Comida: 0.4, Cena: 0.3 }; // parte aproximada del día

// Objetivos diarios calculados con el perfil del usuario (Mifflin-St Jeor, actividad ligera)
function objetivos(usuario) {
  const pf = BD.perfiles[usuario];
  let kcal = 2000, ref = 70, nota = 'Referencia general: calcula tu IMC para personalizar tus objetivos.';
  if (pf) {
    let t = (10 * pf.peso + 6.25 * pf.altura * 100 - 5 * pf.edad + (pf.genero === 'Masculino' ? 5 : -161)) * 1.4;
    if (pf.edad >= 20) { if (pf.imc < 18.5) t += 300; else if (pf.imc >= 25) t -= 300; }
    kcal = Math.round(Math.max(t, pf.genero === 'Masculino' ? 1500 : 1200) / 50) * 50;
    ref = pf.imc >= 25 ? 24.9 * pf.altura * pf.altura : pf.peso;
    nota = 'Objetivos estimados con tu edad, sexo, peso y estatura (actividad ligera). Son orientativos; un profesional puede ajustarlos.';
  }
  return {
    kcal, proteinas: Math.round(ref), carbohidratos: Math.round(kcal * 0.5 / 4), grasas: Math.round(kcal * 0.3 / 9),
    grasasSat: Math.round(kcal * 0.1 / 9), fibra: Math.round(14 * kcal / 1000), azucares: Math.round(kcal * 0.1 / 4),
    sodio: 2000, nota
  };
}

// Evaluación por nutriente (verde / amarillo / rojo) respecto a lo que le tocaría a esa comida
function evaluar(n, comida, o) {
  const f = COMIDAS[comida] || 0.3;
  const R = {
    kcal: ['Calorías', 'kcal', r => r < 0.6 ? ['amarillo', 'bajas para esta comida'] : r <= 1.2 ? ['verde', 'adecuadas'] : r <= 1.5 ? ['amarillo', 'algo elevadas para esta comida'] : ['rojo', 'elevadas para esta comida']],
    proteinas: ['Proteínas', 'g', r => r < 0.7 ? ['amarillo', 'posiblemente insuficientes'] : ['verde', 'suficientes']],
    carbohidratos: ['Carbohidratos', 'g', r => r < 0.5 ? ['amarillo', 'bajos para esta comida'] : r <= 1.3 ? ['verde', 'adecuados'] : ['amarillo', 'altos para esta comida']],
    grasas: ['Grasas totales', 'g', r => r <= 1.3 ? ['verde', 'adecuadas'] : r <= 1.6 ? ['amarillo', 'algo elevadas'] : ['rojo', 'elevadas']],
    grasasSat: ['Grasas saturadas', 'g', r => r <= 1 ? ['verde', 'dentro de lo recomendado'] : r <= 1.5 ? ['amarillo', 'conviene prestar atención'] : ['rojo', 'elevadas']],
    fibra: ['Fibra', 'g', r => r >= 0.7 ? ['verde', 'adecuada'] : ['amarillo', 'baja']],
    azucares: ['Azúcares', 'g', r => r <= 1 ? ['verde', 'moderados'] : r <= 1.5 ? ['amarillo', 'conviene prestar atención'] : ['rojo', 'elevados']],
    sodio: ['Sodio', 'mg', r => r <= 1 ? ['verde', 'adecuado'] : r <= 1.5 ? ['amarillo', 'conviene prestar atención'] : ['rojo', 'elevado']]
  };
  return Object.entries(R).map(([k, [etiqueta, unidad, fn]]) => {
    const [nivel, texto] = fn(n[k] / (o[k] * f));
    return { k, etiqueta, valor: n[k], unidad, nivel, texto };
  });
}

// Valida y normaliza el análisis (sea de la IA o enviado por el cliente)
function limpiar(j) {
  const num = v => { v = Number(v); return Number.isFinite(v) && v >= 0 && v < 100000 ? +v.toFixed(1) : 0; };
  const lista = v => (Array.isArray(v) ? v : []).slice(0, 8).map(x => String(x).slice(0, 160));
  const n = j.nutrientes || {};
  return {
    identificado: j.identificado !== false,
    mensaje: String(j.mensaje || '').slice(0, 300),
    alimentos: (Array.isArray(j.alimentos) ? j.alimentos : []).slice(0, 12).map(a => ({
      nombre: String(a.nombre || '').slice(0, 80), porcion: String(a.porcion || '').slice(0, 60), gramos: num(a.gramos) })),
    confianza: ['alta', 'media', 'baja'].includes(j.confianza) ? j.confianza : 'baja',
    notas: String(j.notas || '').slice(0, 300),
    nutrientes: { kcal: num(n.kcal), proteinas: num(n.proteinas), carbohidratos: num(n.carbohidratos), grasas: num(n.grasas),
      grasasSat: num(n.grasasSat), fibra: num(n.fibra), azucares: num(n.azucares), sodio: num(n.sodio) },
    aporta: lista(j.aporta), beneficios: lista(j.beneficios), faltantes: lista(j.faltantes),
    sugeridos: lista(j.sugeridos), alternativas: lista(j.alternativas)
  };
}

// Imágenes: solo JPG, PNG o WEBP de hasta 4 MB, verificando la firma del archivo
function leerImagen(dataUrl) {
  const m = /^data:(image\/(jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl || ''));
  if (!m) return null;
  const buf = Buffer.from(m[3], 'base64');
  if (buf.length < 100 || buf.length > 4 * 1024 * 1024) return null;
  const ok = (m[2] === 'jpeg' && buf[0] === 0xff && buf[1] === 0xd8) ||
             (m[2] === 'png' && buf.subarray(0, 4).toString('hex') === '89504e47') ||
             (m[2] === 'webp' && buf.subarray(0, 4).toString() === 'RIFF');
  return ok ? { tipo: m[1], ext: m[2] === 'jpeg' ? 'jpg' : m[2], buf, b64: m[3] } : null;
}
const rutaFoto = r => path.join(FOTOS, r.id + '.' + r.fotoExt);
const tipoDe = ext => 'image/' + (ext === 'jpg' ? 'jpeg' : ext);
function borrarFoto(r) {
  if (r.fotoExt) { try { fs.unlinkSync(rutaFoto(r)); } catch (e) {} r.fotoExt = null; }
}

// ---------- Integración con la IA (la clave vive solo en el servidor) ----------
const SISTEMA = `Eres un asistente de nutrición que analiza fotografías de comidas. Responde ÚNICAMENTE con un objeto JSON válido, sin texto adicional ni bloques de código, con esta forma:
{"identificado":true,"mensaje":"si identificado es false, qué información adicional necesitas","alimentos":[{"nombre":"","porcion":"","gramos":0}],"confianza":"alta|media|baja","notas":"por qué esa confianza y qué no se puede saber desde la foto","nutrientes":{"kcal":0,"proteinas":0,"carbohidratos":0,"grasas":0,"grasasSat":0,"fibra":0,"azucares":0,"sodio":0},"aporta":[""],"beneficios":[""],"faltantes":[""],"sugeridos":[""],"alternativas":[""]}
Unidades: kcal; proteinas, carbohidratos, grasas, grasasSat, fibra y azucares en gramos; sodio en miligramos.
Reglas: identifica solo lo que se ve; estima porciones y nutrientes a partir de los alimentos y porciones detectados, de forma coherente (kcal aproximadamente 4 x proteinas + 4 x carbohidratos + 9 x grasas); son estimaciones porque la foto no permite conocer el peso exacto ni ingredientes ocultos; si la imagen no es comida o no se distingue bien, pon identificado en false y pide más datos; lo que escribió el usuario (nombre, porción, ingredientes) prevalece sobre lo que ves; usa un tono neutro y respetuoso y nunca llames "malo" o "peligroso" a un alimento por sus calorías; las recomendaciones deben ser moderadas, sin dietas extremas, restricciones peligrosas ni diagnósticos; adapta las sugerencias al perfil del usuario si se proporciona; escribe en español.`;

async function analizarConIA(img, texto) {
  const clave = process.env.ANTHROPIC_API_KEY;
  if (!clave) {
    const e = new Error('La IA no está configurada en el servidor (falta ANTHROPIC_API_KEY).');
    e.estado = 503; throw e;
  }
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': clave, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({
      model: MODELO, max_tokens: 1800, system: SISTEMA,
      messages: [{ role: 'user', content: [
        { type: 'image', source: { type: 'base64', media_type: img.tipo, data: img.b64 } },
        { type: 'text', text: texto }
      ] }]
    }),
    signal: AbortSignal.timeout(60000)
  });
  if (!r.ok) {
    console.error('Error de la IA:', r.status, (await r.text()).slice(0, 300));
    const e = new Error('No se pudo analizar la imagen con la IA. Intenta de nuevo.');
    e.estado = 502; throw e;
  }
  const d = await r.json();
  const t = (d.content || []).map(c => c.text || '').join('');
  const i = t.indexOf('{'), j = t.lastIndexOf('}');
  if (i < 0 || j < i) {
    const e = new Error('La IA no devolvió un resultado válido. Intenta con otra foto.');
    e.estado = 502; throw e;
  }
  return limpiar(JSON.parse(t.slice(i, j + 1)));
}

// Límite diario por usuario para proteger el uso de la clave
const usoIA = new Map();
function dentroDelLimite(usuario) {
  const k = usuario + new Date().toISOString().slice(0, 10);
  const n = (usoIA.get(k) || 0) + 1;
  usoIA.set(k, n);
  return n <= 20;
}

app.post('/api/alimentos/analizar', auth, async (req, res) => {
  const b = req.body || {};
  const txt = v => String(v || '').trim().slice(0, 200);
  if (!COMIDAS[b.comida]) return res.status(400).json({ error: 'Elige desayuno, comida o cena' });
  let img = null;
  if (b.imagen) {
    img = leerImagen(b.imagen);
    if (!img) return res.status(400).json({ error: 'Imagen no válida: usa JPG, PNG o WEBP de hasta 4 MB' });
  } else if (b.id) {
    const r = BD.alimentos.find(x => x.id === Number(b.id) && x.usuario === req.user.usuario);
    if (r && r.fotoExt) { try { img = { tipo: tipoDe(r.fotoExt), b64: fs.readFileSync(rutaFoto(r)).toString('base64') }; } catch (e) {} }
  }
  if (!img) return res.status(400).json({ error: 'Sube o toma una fotografía del platillo' });
  if (!dentroDelLimite(req.user.usuario)) return res.status(429).json({ error: 'Alcanzaste el límite de 20 análisis por día. Intenta mañana.' });

  const o = objetivos(req.user.usuario);
  const pf = BD.perfiles[req.user.usuario];
  const texto = `Comida: ${b.comida}.` +
    (txt(b.nombre) ? ` Nombre indicado por el usuario: "${txt(b.nombre)}".` : '') +
    (txt(b.porcion) ? ` Porción indicada: "${txt(b.porcion)}".` : '') +
    (txt(b.ingredientes) ? ` Ingredientes adicionales: "${txt(b.ingredientes)}".` : '') +
    (pf ? ` Perfil del usuario: ${pf.edad} años, ${pf.genero}, ${pf.peso} kg, ${pf.altura} m, IMC ${pf.imc} (${pf.categoria}); objetivo calórico diario aproximado ${o.kcal} kcal.` : '') +
    ' Analiza la fotografía y responde solo con el JSON indicado.';
  try {
    const analisis = await analizarConIA(img, texto);
    res.json({ analisis, evaluacion: analisis.identificado ? evaluar(analisis.nutrientes, b.comida, o) : [] });
  } catch (e) {
    res.status(e.estado || 502).json({ error: e.estado ? e.message : 'No se pudo interpretar la respuesta de la IA. Intenta de nuevo.' });
  }
});

// ---------- Historial nutricional ----------
function datosRegistro(b) {
  const txt = (v, n) => String(v || '').trim().slice(0, n);
  if (!COMIDAS[b.comida] || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(b.fecha || '') || !b.analisis) return null;
  return { comida: b.comida, nombre: txt(b.nombre, 80), porcion: txt(b.porcion, 80),
           ingredientes: txt(b.ingredientes, 200), fecha: b.fecha, analisis: limpiar(b.analisis) };
}

function vista(r, o) {
  let foto = null;
  if (r.fotoExt) { try { foto = `data:${tipoDe(r.fotoExt)};base64,` + fs.readFileSync(rutaFoto(r)).toString('base64'); } catch (e) {} }
  return { id: r.id, comida: r.comida, nombre: r.nombre, porcion: r.porcion, ingredientes: r.ingredientes,
           fecha: r.fecha, analisis: r.analisis, evaluacion: evaluar(r.analisis.nutrientes, r.comida, o), foto };
}

const esDia = d => /^\d{4}-\d{2}-\d{2}$/.test(String(d || ''));
const delDia = (u, dia) => BD.alimentos.filter(r => r.usuario === u && r.fecha.startsWith(dia));

app.get('/api/alimentos', auth, (req, res) => {
  if (!esDia(req.query.fecha)) return res.status(400).json({ error: 'Fecha no válida' });
  const o = objetivos(req.user.usuario);
  res.json(delDia(req.user.usuario, req.query.fecha).sort((a, b) => a.fecha.localeCompare(b.fecha)).map(r => vista(r, o)));
});

app.get('/api/resumen', auth, (req, res) => {
  if (!esDia(req.query.fecha)) return res.status(400).json({ error: 'Fecha no válida' });
  const t = { kcal: 0, proteinas: 0, carbohidratos: 0, grasas: 0, grasasSat: 0, fibra: 0, azucares: 0, sodio: 0 };
  delDia(req.user.usuario, req.query.fecha).forEach(r => Object.keys(t).forEach(k => { t[k] += r.analisis.nutrientes[k] || 0; }));
  Object.keys(t).forEach(k => { t[k] = +t[k].toFixed(1); });
  res.json({ totales: t, objetivos: objetivos(req.user.usuario) });
});

// La foto solo se guarda si el usuario lo autoriza (guardarFoto: true)
app.post('/api/alimentos', auth, (req, res) => {
  const b = req.body || {};
  const d = datosRegistro(b);
  if (!d) return res.status(400).json({ error: 'Datos incompletos' });
  const r = { id: BD.sig++, usuario: req.user.usuario, ...d, fotoExt: null };
  if (b.guardarFoto === true && b.imagen) {
    const img = leerImagen(b.imagen);
    if (!img) return res.status(400).json({ error: 'Imagen no válida' });
    fs.writeFileSync(path.join(FOTOS, r.id + '.' + img.ext), img.buf);
    r.fotoExt = img.ext;
  }
  BD.alimentos.push(r);
  guardarBD();
  res.status(201).json({ id: r.id });
});

app.put('/api/alimentos/:id', auth, (req, res) => {
  const r = BD.alimentos.find(x => x.id === Number(req.params.id) && x.usuario === req.user.usuario);
  if (!r) return res.status(404).json({ error: 'Registro no encontrado' });
  const b = req.body || {};
  const d = datosRegistro(b);
  if (!d) return res.status(400).json({ error: 'Datos incompletos' });
  if (b.guardarFoto === true && b.imagen) {
    const img = leerImagen(b.imagen);
    if (!img) return res.status(400).json({ error: 'Imagen no válida' });
    borrarFoto(r);
    fs.writeFileSync(path.join(FOTOS, r.id + '.' + img.ext), img.buf);
    r.fotoExt = img.ext;
  }
  Object.assign(r, d);
  guardarBD();
  res.json({ ok: true });
});

app.delete('/api/alimentos/:id/foto', auth, (req, res) => {
  const r = BD.alimentos.find(x => x.id === Number(req.params.id) && x.usuario === req.user.usuario);
  if (!r) return res.status(404).json({ error: 'Registro no encontrado' });
  borrarFoto(r);
  guardarBD();
  res.json({ ok: true });
});

app.delete('/api/alimentos/:id', auth, (req, res) => {
  const r = BD.alimentos.find(x => x.id === Number(req.params.id) && x.usuario === req.user.usuario);
  if (!r) return res.status(404).json({ error: 'Registro no encontrado' });
  borrarFoto(r);
  BD.alimentos = BD.alimentos.filter(x => x.id !== r.id);
  guardarBD();
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});