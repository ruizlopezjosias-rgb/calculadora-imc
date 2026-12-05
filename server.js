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

// ================= ALMACENAMIENTO =================
// El perfil que se guarda al calcular el IMC y los registros de actividad física viven en data/datos.json
const DATA = path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });
const ARCH = path.join(DATA, 'datos.json');
let BD = { perfiles: {}, act: null };
for (const f of ['datos.json', 'nutricion.json']) {   // nutricion.json: archivo de versiones anteriores
  try { BD = { ...BD, ...JSON.parse(fs.readFileSync(path.join(DATA, f), 'utf8')) }; break; } catch (e) { /* no existe aún */ }
}
const guardarBD = () => fs.writeFileSync(ARCH, JSON.stringify({ perfiles: BD.perfiles, act: BD.act }));
const esDia = d => /^\d{4}-\d{2}-\d{2}$/.test(String(d || ''));

// ================= ACTIVIDAD FÍSICA, MOVILIDAD Y EVALUACIÓN PERSONALIZADA =================
// Reutiliza la misma "base de datos" (data/nutricion.json) y el perfil que se guarda al calcular el IMC.
BD.act = BD.act || { perfiles: {}, registros: [], sig: 1 };

const NIVELES = {
  sedentario: { n: 'Sedentario', f: 1.2, d: 'Poca o ninguna actividad física' },
  ligero: { n: 'Ligeramente activo', f: 1.375, d: 'Actividad física ligera, 1 a 3 días por semana' },
  moderado: { n: 'Moderadamente activo', f: 1.55, d: 'Ejercicio regular, 3 a 5 días por semana' },
  activo: { n: 'Muy activo', f: 1.725, d: 'Actividad física frecuente e intensa, 6 a 7 días por semana' },
  extremo: { n: 'Extremadamente activo', f: 1.9, d: 'Actividades de alta exigencia física' }
};
const MOVILIDAD = {
  independiente: 'Movilidad independiente', reducida: 'Movilidad reducida', baston: 'Utiliza bastón',
  muletas: 'Utiliza muletas', andador: 'Utiliza andador', silla_manual: 'Utiliza silla de ruedas manual',
  silla_electrica: 'Utiliza silla de ruedas eléctrica', temporal: 'Movilidad temporalmente limitada',
  otra: 'Otra condición', nr: 'Prefiero no responder'
};
const OBJ_PERSONAL = {
  salud: 'Mantener mi salud', condicion: 'Mejorar mi condición física', bajar: 'Bajar de peso de forma gradual',
  subir: 'Aumentar de peso de forma saludable', fuerza: 'Ganar fuerza y masa muscular',
  movilidad: 'Mejorar mi movilidad y flexibilidad', bienestar: 'Sentirme mejor y reducir el estrés', nr: 'Prefiero no responder'
};
const FUENTES = [
  'Valores MET de adultos: Ainsworth BE et al. 2011 Compendium of Physical Activities (Med Sci Sports Exerc 2011;43:1575-81). Versión vigente en pacompendium.com.',
  'Valores para usuarios de silla de ruedas manual (METWC, 1 METWC = 0.992 kcal/kg/h): Conger SA, Bassett DR (Adapt Phys Activ Q 2011;28:310-25) y Conger SA et al. 2024 Wheelchair Compendium (J Sport Health Sci 2024;13:18-23, doi 10.1016/j.jshs.2023.11.003).',
  'Calorías del ejercicio con MET: (MET x 3.5 x peso en kg x minutos) / 200. Con METWC: METWC x 0.992 x peso en kg x horas.',
  'Tasa metabólica basal: Mifflin MD et al. (Am J Clin Nutr 1990;51:241-7).',
  'Factores de actividad (1.2, 1.375, 1.55, 1.725 y 1.9): factores de uso común derivados de la propuesta de Harris-Benedict; son orientativos.',
  'Clasificación del IMC en adultos y grados de obesidad: OMS (WHO Technical Report Series 894, 2000).',
  'Circunferencia de cintura (94/102 cm hombres, 80/88 cm mujeres): OMS, Waist Circumference and Waist-Hip Ratio, 2008. Relación cintura-estatura de 0.5 como referencia general.',
  'Recomendación general de actividad física en adultos (150 minutos semanales de actividad moderada y fuerza 2 días): OMS, Guidelines on Physical Activity and Sedentary Behaviour, 2020.',
  'Equivalencia aproximada de 7,700 kcal por kg de peso corporal: regla simplificada (Wishnofsky, 1958). Tiende a sobrestimar los cambios a largo plazo porque el cuerpo se adapta (Hall KD et al., Lancet 2011;378:826-37).'
];

const esSilla = u => { const p = BD.act.perfiles[u]; return !!p && (p.movilidad === 'silla_manual' || p.movilidad === 'silla_electrica'); };
const haceDias = n => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10);
const dias = (fin, n) => Array.from({ length: n }, (_, i) => new Date(new Date(fin + 'T12:00:00Z').getTime() - (n - 1 - i) * 864e5).toISOString().slice(0, 10));

// Catálogo: met (adultos) y metWC (silla de ruedas manual). null = no hay datos confiables para estimar.
const A = (id, n, ico, int, met, metWC, dur, ben, pre) => ({ id, n, ico, int, met, metWC, dur, ben, pre });
const ACT = [
  A('caminar', 'Caminar', '🚶', ['ligera', 'moderada'], { ligera: 2.8, moderada: 3.5 }, null, 30, 'Mejora la salud del corazón y el ánimo con bajo impacto en las articulaciones.', 'Usa calzado cómodo y evita superficies resbalosas.'),
  A('rapido', 'Caminar a paso rápido', '🥾', ['moderada', 'vigorosa'], { moderada: 4.3, vigorosa: 5.0 }, null, 30, 'Fortalece el corazón y mejora la resistencia.', 'Aumenta el ritmo poco a poco; detente si hay dolor o falta de aire excesiva.'),
  A('trotar', 'Trotar', '🏃', ['moderada'], { moderada: 7.0 }, null, 20, 'Mejora la capacidad cardiorrespiratoria y fortalece piernas y huesos.', 'Calienta antes y progresa de forma gradual: hay impacto en rodillas y tobillos.'),
  A('correr', 'Correr', '🏃‍♂️', ['moderada', 'vigorosa'], { moderada: 8.3, vigorosa: 9.8 }, null, 20, 'Mejora la resistencia cardiovascular y la capacidad aeróbica.', 'Alta exigencia: progresa gradualmente y consulta si tienes problemas cardiacos o articulares.'),
  A('bicicleta', 'Andar en bicicleta', '🚴', ['ligera', 'moderada', 'vigorosa'], { ligera: 4.0, moderada: 6.8, vigorosa: 8.0 }, null, 30, 'Fortalece las piernas y el corazón con poco impacto articular.', 'Usa casco y cuida la postura y la altura del asiento.'),
  A('nadar', 'Nadar', '🏊', ['moderada', 'vigorosa'], { moderada: 5.8, vigorosa: 9.8 }, null, 30, 'Ejercita todo el cuerpo con muy bajo impacto.', 'Nada acompañado/a o con vigilancia y respeta tus límites.'),
  A('bailar', 'Bailar', '💃', ['ligera', 'moderada', 'vigorosa'], { ligera: 3.0, moderada: 5.5, vigorosa: 7.3 }, null, 30, 'Mejora la coordinación, el ánimo y la salud cardiovascular.', 'Usa calzado adecuado y un espacio libre de obstáculos.'),
  A('cuerda', 'Saltar la cuerda', '⚡', ['ligera', 'moderada', 'vigorosa'], { ligera: 8.8, moderada: 11.8, vigorosa: 12.3 }, null, 10, 'Mejora la coordinación y la resistencia cardiovascular.', 'Alto impacto en rodillas y tobillos: empieza con sesiones cortas.'),
  A('pesas', 'Entrenamiento con pesas', '🏋️', ['ligera', 'moderada', 'vigorosa'], { ligera: 3.5, moderada: 3.5, vigorosa: 6.0 }, null, 45, 'Aumenta la fuerza y la masa muscular y favorece la salud de los huesos.', 'Aprende la técnica correcta, aumenta la carga poco a poco y descansa entre sesiones.'),
  A('aerobicos', 'Ejercicios aeróbicos', '🤸', ['moderada', 'vigorosa'], { moderada: 5.0, vigorosa: 7.3 }, null, 30, 'Mejora la resistencia y el estado de ánimo.', 'Calienta antes y elige el impacto que tu cuerpo tolere.'),
  A('yoga', 'Yoga', '🧘', ['ligera', 'moderada'], { ligera: 2.5, moderada: 4.0 }, null, 30, 'Mejora la flexibilidad, el equilibrio y el manejo del estrés.', 'Adapta las posturas a tus capacidades y evita forzar articulaciones.'),
  A('movilidad', 'Ejercicios de movilidad', '🙆', ['ligera'], { ligera: 2.3 }, null, 15, 'Mantiene el rango de movimiento articular y reduce la rigidez.', 'Movimientos suaves y sin dolor.'),
  A('brazos', 'Ejercicios de brazos', '💪', ['ligera', 'moderada', 'vigorosa'], { ligera: 3.5, moderada: 3.5, vigorosa: 6.0 }, null, 20, 'Fortalece hombros, brazos y espalda alta; útil para la autonomía diaria. (Calorías aproximadas con la referencia de fuerza ligera a vigorosa.)', 'Cuida hombros y muñecas; aumenta la resistencia poco a poco.'),
  A('silla_adaptados', 'Ejercicios adaptados en silla de ruedas', '🧑‍🦽', ['ligera', 'moderada', 'vigorosa'], null, null, 20, 'Fortalece el tronco y los brazos y mejora la condición cardiovascular.', 'Depende de tus capacidades; cuida piel, postura y hombros. Puede requerir orientación profesional.'),
  A('silla_propulsion', 'Propulsión manual de silla de ruedas', '🧑‍🦽', ['ligera'], null, { ligera: 2.2 }, 20, 'Ejercita brazos y hombros y mejora la resistencia.', 'Cuida muñecas y hombros, usa guantes si lo necesitas y alterna el esfuerzo.'),
  A('silla_baloncesto', 'Baloncesto en silla de ruedas', '🏀', ['moderada', 'vigorosa'], null, null, 45, 'Deporte adaptado que mejora la fuerza, la coordinación y la socialización.', 'Intenso e intermitente; requiere silla adecuada y orientación del equipo o entrenador.'),
  A('otra', 'Otra actividad', '➕', ['ligera', 'moderada', 'vigorosa'], null, null, 30, 'Cualquier movimiento que disfrutes suma a tu salud.', 'Respeta tus límites y capacidades.'),
  A('ninguna', 'Ninguna actividad física', '🛋️', [], null, null, 0, 'Registrar un día sin actividad también es útil para tu seguimiento.', 'Si puedes, empieza con movimientos suaves y progresivos.')
];
const ADAPTADAS = ['Ejercicios de brazos', 'Ejercicios con bandas elásticas', 'Estiramientos adaptados', 'Entrenamiento de fuerza adaptado', 'Actividades deportivas adaptadas', 'Ejercicios de movilidad articular'];

function kcalActividad(a, inten, min, peso, u) {
  if (a.id === 'ninguna') return 0;
  const mov = (BD.act.perfiles[u] || {}).movilidad;
  if (mov === 'silla_electrica') return null;
  if (mov === 'silla_manual') { const m = a.metWC && a.metWC[inten]; return m ? Math.round(m * 0.992 * peso * min / 60) : null; }
  const m = a.met && a.met[inten];
  return m ? Math.round(m * 3.5 * peso * min / 200) : null;
}
const SIN_DATOS = 'Sin datos suficientes para estimar con confianza las calorías de esta actividad.';

const categoriaAdulto = imc => imc < 18.5 ? 'Bajo peso' : imc < 25 ? 'Peso saludable' : imc < 30 ? 'Sobrepeso'
  : imc < 35 ? 'Obesidad grado I' : imc < 40 ? 'Obesidad grado II' : 'Obesidad grado III';

function energia(p, nivel) {
  if (p.edad < 20) return null;
  const tmb = 10 * p.peso + 6.25 * p.altura * 100 - 5 * p.edad + (p.genero === 'Masculino' ? 5 : -161);
  const f = NIVELES[nivel].f;
  return { tmb: Math.round(tmb), factor: f, get: Math.round(tmb * f) };
}

const CASOS = {
  1: ['Peso saludable y activo/a', 'Tu IMC está en el rango saludable y realizas actividad física: es una combinación favorable que conviene mantener.',
    ['Conserva una alimentación equilibrada con verduras, frutas, legumbres, cereales integrales y proteína.', 'Procura al menos 150 minutos semanales de actividad moderada y 2 días de fuerza, según tus capacidades.', 'Cuida el descanso y la hidratación.']],
  2: ['Peso saludable sin ejercicio', 'Tener un IMC saludable no garantiza una buena condición física: la actividad regular también cuida el corazón, los músculos, los huesos y el ánimo.',
    ['Empieza de forma progresiva, por ejemplo 10 minutos diarios, y aumenta poco a poco.', 'Elige actividades que disfrutes y se adapten a tus capacidades.', 'Si tienes alguna condición de salud, consulta antes a un profesional.']],
  3: ['Sobrepeso con ejercicio regular', 'El IMC no distingue entre masa muscular y grasa corporal: una persona activa o con mucha masa muscular puede tener un IMC elevado sin exceso de grasa.',
    ['Considera una evaluación complementaria de la composición corporal (cintura, pliegues o bioimpedancia) con un profesional.', 'Mantén tu actividad y una alimentación equilibrada.', 'Evita cambios bruscos en tu entrenamiento sin orientación.']],
  4: ['Sobrepeso sin ejercicio', 'Cambios pequeños y sostenidos en la alimentación y la actividad física ayudan a cuidar tu salud.',
    ['Aumenta tu actividad de forma gradual (por ejemplo, caminar 10 a 15 minutos y sumar tiempo cada semana).', 'Prioriza verduras, proteína magra, fibra y agua simple; reduce bebidas azucaradas y ultraprocesados.', 'Un nutriólogo puede ayudarte con un plan personalizado.']],
  5: ['Obesidad con ejercicio', 'La actividad física beneficia tu salud sea cual sea tu peso: ayuda a la presión arterial, la glucosa y el ánimo, aunque el IMC cambie poco.',
    ['Prefiere actividades de bajo impacto (caminata, bicicleta, natación, fuerza adaptada).', 'Aumenta duración e intensidad poco a poco con orientación profesional.', 'Programa revisiones médicas periódicas.']],
  6: ['Obesidad sin ejercicio', 'Mantener obesidad durante mucho tiempo se asocia con mayor riesgo de diabetes tipo 2, presión alta y enfermedades cardiovasculares, entre otras. No significa que las vayas a desarrollar.',
    ['Consulta a un médico o nutriólogo para una valoración y un plan personalizado.', 'Empieza con actividades suaves y progresivas (caminar unos minutos, movilidad, ejercicios sentado/a).', 'Evita dietas extremas o productos milagro.']],
  7: ['Silla de ruedas con peso saludable', 'El IMC tiene limitaciones en usuarios de silla de ruedas: la composición corporal puede ser distinta y el IMC puede no reflejar bien la grasa corporal. Usar silla de ruedas no significa ser sedentario/a.',
    ['Mantén una alimentación equilibrada con proteína suficiente y fibra.', 'Incluye actividades adaptadas: brazos, bandas elásticas, estiramientos y fuerza adaptada.', 'La actividad depende de tus capacidades individuales y puede requerir orientación profesional.']],
  8: ['Silla de ruedas con sobrepeso', 'Conviene mirar el IMC junto con tu movilidad, tu actividad física y las posibles diferencias de composición corporal: el mismo IMC puede corresponder a más o menos grasa que en otras personas.',
    ['Solicita una valoración complementaria de composición corporal y cintura con un profesional.', 'Combina una alimentación equilibrada con actividad adaptada (brazos, bandas, deportes adaptados).', 'No se aplican restricciones calóricas automáticas: cualquier plan debe guiarlo un profesional.']],
  9: ['Silla de ruedas con obesidad', 'Más que perseguir una cifra, conviene cuidar la alimentación equilibrada, la actividad adaptada y el seguimiento profesional.',
    ['Alimentación equilibrada, sin restricciones calóricas automáticas.', 'Actividades adaptadas y progresivas (brazos, bandas, movilidad articular, deportes adaptados).', 'Busca orientación de médico, nutriólogo y rehabilitación; cuida la piel y la postura al ejercitarte.']],
  10: ['Bajo peso', 'Un IMC bajo puede tener muchas causas. Lo importante es cubrir tus necesidades nutricionales y energéticas considerando tu actividad física y tu condición de movilidad.',
    ['Distribuye 5 comidas al día con alimentos nutritivos y proteína en cada una.', 'Ajusta lo que comes a lo que gastas: si te ejercitas más, necesitarás más energía.', 'Prefiere fuerza adaptada a tu capacidad para ganar masa muscular.', 'Si pierdes peso sin explicación, consulta a un profesional.']]
};

function interpretar(p, a, u) {
  if (p.edad < 20) return { caso: 0, titulo: 'Menor de 20 años', texto: 'En menores de 20 años el IMC se interpreta con tablas de IMC por edad y sexo (percentiles), no con las categorías de adultos. Esta aplicación todavía no incluye esas tablas.', rec: ['Consulta a tu pediatra o médico para interpretar tu IMC.', 'Mantén una alimentación variada, actividad física diaria y buen descanso.'] };
  const cat = categoriaAdulto(p.imc), silla = esSilla(u);
  const activo = a.nivel !== 'sedentario' || BD.act.registros.some(r => r.usuario === u && r.minutos > 0 && r.fecha.slice(0, 10) >= haceDias(7));
  const c = cat === 'Bajo peso' ? 10
    : cat === 'Peso saludable' ? (silla ? 7 : activo ? 1 : 2)
    : cat === 'Sobrepeso' ? (silla ? 8 : activo ? 3 : 4)
    : (silla ? 9 : activo ? 5 : 6);
  const [titulo, texto, rec] = CASOS[c];
  const extra = (!silla && !['independiente', 'nr'].includes(a.movilidad))
    ? ['Adapta las actividades a tu condición de movilidad (por ejemplo, ejercicios sentado/a o con apoyo) y consulta a un profesional.'] : [];
  return { caso: c, titulo: 'Caso ' + c + ' · ' + titulo, texto, rec: rec.concat(extra) };
}

function evalCintura(a, p) {
  if (!a.cintura) return null;
  const hombre = p.genero === 'Masculino', [m1, m2] = hombre ? [94, 102] : [80, 88];
  const nivel = a.cintura >= m2 ? 'riesgo sustancialmente aumentado' : a.cintura >= m1 ? 'riesgo aumentado' : 'sin aumento de riesgo';
  const ice = +(a.cintura / (p.altura * 100)).toFixed(2);
  let texto = `Tu cintura de ${a.cintura} cm corresponde a ${nivel} según los puntos de corte de la OMS (${m1} y ${m2} cm para ${hombre ? 'hombres' : 'mujeres'}). Relación cintura-estatura: ${ice} (desde 0.5 se asocia con mayor riesgo cardiometabólico). Es un indicador complementario y no sustituye una valoración profesional.`;
  if (!['independiente', 'nr'].includes(a.movilidad)) texto += ' Con silla de ruedas, amputaciones u otras condiciones estos puntos de corte pueden no ser aplicables.';
  return { cm: a.cintura, nivel, indice: ice, texto };
}

function recomendadas(p, a, u) {
  const silla = esSilla(u);
  let ids;
  if (silla) ids = ['brazos', 'silla_adaptados', 'silla_propulsion', 'movilidad', 'silla_baloncesto'];
  else if (['reducida', 'baston', 'muletas', 'andador', 'temporal', 'otra'].includes(a.movilidad)) ids = ['movilidad', 'brazos', 'yoga', 'nadar', 'pesas'];
  else if (p.edad >= 20 && p.imc < 18.5) ids = ['pesas', 'caminar', 'yoga', 'nadar'];
  else if (p.edad >= 20 && p.imc < 25) ids = ['caminar', 'rapido', 'bicicleta', 'pesas', 'yoga'];
  else ids = ['caminar', 'nadar', 'bicicleta', 'pesas', 'yoga'];
  return ids.map(id => {
    const x = ACT.find(y => y.id === id), inten = x.int.includes('moderada') ? 'moderada' : x.int[0];
    return { id, n: x.n, ico: x.ico, foto: 'img/ej-' + id + '.jpg', dur: x.dur, intensidad: inten,
      kcal: kcalActividad(x, inten, x.dur, p.peso, u), ben: x.ben, pre: x.pre };
  });
}

// ---------- Rutas ----------
app.get('/api/actividad/config', auth, (req, res) => {
  res.json({
    niveles: Object.entries(NIVELES).map(([k, v]) => ({ k, n: v.n, d: v.d })),
    movilidad: Object.entries(MOVILIDAD).map(([k, n]) => ({ k, n })),
    objetivos: Object.entries(OBJ_PERSONAL).map(([k, n]) => ({ k, n })),
    actividades: ACT.map(x => ({ id: x.id, n: x.n, ico: x.ico, int: x.int })),
    fuentes: FUENTES
  });
});

app.get('/api/actividad/perfil', auth, (req, res) => {
  res.json({ datos: BD.perfiles[req.user.usuario] || null, act: BD.act.perfiles[req.user.usuario] || null });
});

app.put('/api/actividad/perfil', auth, (req, res) => {
  const b = req.body || {};
  if (!BD.perfiles[req.user.usuario]) return res.status(400).json({ error: 'Primero calcula tu IMC en la calculadora.' });
  if (!NIVELES[b.nivel]) return res.status(400).json({ error: 'Elige tu nivel de actividad física' });
  if (!MOVILIDAD[b.movilidad]) return res.status(400).json({ error: 'Elige tu condición de movilidad' });
  if (!OBJ_PERSONAL[b.objetivo]) return res.status(400).json({ error: 'Elige tu objetivo de salud' });
  let cintura = null;
  if (b.cintura !== '' && b.cintura != null) {
    cintura = Number(String(b.cintura).replace(',', '.'));
    if (!(cintura >= 40 && cintura <= 250)) return res.status(400).json({ error: 'La cintura debe estar entre 40 y 250 cm' });
  }
  BD.act.perfiles[req.user.usuario] = { cintura, nivel: b.nivel, movilidad: b.movilidad, objetivo: b.objetivo };
  guardarBD();
  res.json({ ok: true });
});

app.get('/api/actividad/evaluacion', auth, (req, res) => {
  const u = req.user.usuario, p = BD.perfiles[u], a = BD.act.perfiles[u];
  if (!p) return res.status(400).json({ error: 'Primero calcula tu IMC en la calculadora.' });
  if (!a) return res.status(400).json({ error: 'Guarda tus datos de actividad y movilidad para ver la evaluación.' });
  const adulto = p.edad >= 20, silla = esSilla(u);
  const avisos = [];
  if (!['independiente', 'nr'].includes(a.movilidad)) avisos.push('Con movilidad reducida, lesiones medulares, amputaciones u otras condiciones que afectan la composición corporal, las fórmulas de energía y de calorías del ejercicio pueden ser menos precisas. No se aplican factores de corrección por discapacidad.');
  if (!adulto) avisos.push('La ecuación de Mifflin-St Jeor es para adultos; en menores de 20 años no se calcula el gasto energético.');
  res.json({
    imc: p.imc, categoria: adulto ? categoriaAdulto(p.imc) : 'Menor de 20 años', edad: p.edad,
    interpretacion: interpretar(p, a, u), cintura: evalCintura(a, p), energia: energia(p, a.nivel),
    nivel: NIVELES[a.nivel].n, movilidad: MOVILIDAD[a.movilidad], objetivo: OBJ_PERSONAL[a.objetivo], silla,
    adaptadas: silla ? ADAPTADAS : [], avisos, recomendadas: recomendadas(p, a, u),
    aviso: 'El IMC es una herramienta orientativa y no un diagnóstico. La actividad física y la condición de movilidad no modifican el IMC: se usan solo en la interpretación complementaria.'
  });
});

// ---------- Registro de actividad física ----------
const vistaAct = r => {
  const x = ACT.find(y => y.id === r.actividad);
  return { ...r, nombre: x.n, ico: x.ico, ben: x.ben, pre: x.pre, aviso: r.kcal === null ? SIN_DATOS : '' };
};

function datosActividad(b) {
  const a = ACT.find(x => x.id === b.actividad);
  if (!a) return { error: 'Elige una actividad' };
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(b.fecha || '')) return { error: 'Fecha y hora no válidas' };
  let intensidad = '-', minutos = 0, frecuencia = 0;
  if (a.id !== 'ninguna') {
    intensidad = String(b.intensidad);
    if (!a.int.includes(intensidad)) return { error: 'Elige una intensidad válida para esta actividad' };
    minutos = Number(b.minutos); frecuencia = Number(b.frecuencia);
    if (!Number.isInteger(minutos) || minutos < 1 || minutos > 600) return { error: 'La duración debe estar entre 1 y 600 minutos' };
    if (!Number.isInteger(frecuencia) || frecuencia < 1 || frecuencia > 7) return { error: 'Los días por semana deben ser de 1 a 7' };
  }
  return { a, fecha: b.fecha, intensidad, minutos, frecuencia, nota: String(b.nota || '').trim().slice(0, 80) };
}
const regPropio = (req) => BD.act.registros.find(x => x.id === Number(req.params.id) && x.usuario === req.user.usuario);

app.get('/api/actividad/registros', auth, (req, res) => {
  if (!esDia(req.query.fecha)) return res.status(400).json({ error: 'Fecha no válida' });
  res.json(BD.act.registros.filter(r => r.usuario === req.user.usuario && r.fecha.startsWith(req.query.fecha))
    .sort((a, b) => a.fecha.localeCompare(b.fecha)).map(vistaAct));
});

app.post('/api/actividad/registros', auth, (req, res) => {
  const u = req.user.usuario, p = BD.perfiles[u];
  if (!p) return res.status(400).json({ error: 'Primero calcula tu IMC en la calculadora.' });
  const d = datosActividad(req.body || {});
  if (d.error) return res.status(400).json({ error: d.error });
  const r = { id: BD.act.sig++, usuario: u, fecha: d.fecha, actividad: d.a.id, intensidad: d.intensidad, minutos: d.minutos,
    frecuencia: d.frecuencia, nota: d.nota, peso: p.peso, imc: p.imc, kcal: kcalActividad(d.a, d.intensidad, d.minutos, p.peso, u) };
  BD.act.registros.push(r);
  guardarBD();
  res.status(201).json(vistaAct(r));
});

app.put('/api/actividad/registros/:id', auth, (req, res) => {
  const r = regPropio(req);
  if (!r) return res.status(404).json({ error: 'Registro no encontrado' });
  const d = datosActividad(req.body || {});
  if (d.error) return res.status(400).json({ error: d.error });
  Object.assign(r, { fecha: d.fecha, actividad: d.a.id, intensidad: d.intensidad, minutos: d.minutos, frecuencia: d.frecuencia,
    nota: d.nota, kcal: kcalActividad(d.a, d.intensidad, d.minutos, r.peso, r.usuario) });
  guardarBD();
  res.json(vistaAct(r));
});

app.delete('/api/actividad/registros/:id', auth, (req, res) => {
  const r = regPropio(req);
  if (!r) return res.status(404).json({ error: 'Registro no encontrado' });
  BD.act.registros = BD.act.registros.filter(x => x.id !== r.id);
  guardarBD();
  res.json({ ok: true });
});

// ---------- Resumen energético y de actividad ----------
const gastoDia = (u, dia) => {
  const rs = BD.act.registros.filter(r => r.usuario === u && r.fecha.startsWith(dia));
  return { kcal: rs.reduce((s, r) => s + (r.kcal || 0), 0), minutos: rs.reduce((s, r) => s + r.minutos, 0), sinEstimar: rs.filter(r => r.kcal === null).length, n: rs.length };
};
const semanaDe = (u, fin) => {
  const ds = dias(fin, 7), rs = BD.act.registros.filter(r => r.usuario === u && ds.includes(r.fecha.slice(0, 10)));
  return { kcal: rs.reduce((s, r) => s + (r.kcal || 0), 0), minutos: rs.reduce((s, r) => s + r.minutos, 0),
    minModVig: rs.filter(r => r.intensidad === 'moderada' || r.intensidad === 'vigorosa').reduce((s, r) => s + r.minutos, 0),
    dias: new Set(rs.filter(r => r.minutos > 0).map(r => r.fecha.slice(0, 10))).size };
};

app.get('/api/actividad/resumen', auth, (req, res) => {
  if (!esDia(req.query.fecha)) return res.status(400).json({ error: 'Fecha no válida' });
  const u = req.user.usuario, p = BD.perfiles[u], a = BD.act.perfiles[u];
  if (!p || !a) return res.status(400).json({ error: 'Primero calcula tu IMC y guarda tus datos de actividad.' });
  const g = gastoDia(u, req.query.fecha), w = semanaDe(u, req.query.fecha), en = energia(p, a.nivel);
  const recs = [], avisos = [];
  recs.push(w.minModVig >= 150 ? 'En los últimos 7 días alcanzaste 150 minutos o más de actividad moderada o vigorosa, la referencia general de la OMS para adultos.'
    : `En los últimos 7 días llevas ${w.minModVig} de 150 minutos de actividad moderada o vigorosa (referencia general de la OMS para adultos). Suma poco a poco, según tus capacidades.`);
  if (g.n && g.kcal) recs.push(`Registraste ${g.kcal} kcal de ejercicio. Ya forman parte de tu gasto energético estimado según tu nivel de actividad, por eso no se suman otra vez.`);
  if (g.sinEstimar) avisos.push(`${g.sinEstimar} actividad(es) sin datos suficientes para estimar calorías.`);
  if (!['independiente', 'nr'].includes(a.movilidad)) avisos.push('Con tu condición de movilidad, las fórmulas pueden ser menos precisas.');
  if (!en) avisos.push('El gasto energético no se calcula en menores de 20 años.');
  avisos.push('Las calorías y el gasto energético son estimaciones; la salud no se evalúa solo con calorías gastadas.');
  res.json({ fecha: req.query.fecha, ejercicio: g, semana: w, energia: en, recomendaciones: recs, avisos });
});

app.get('/api/actividad/graficas', auth, (req, res) => {
  if (!esDia(req.query.fecha)) return res.status(400).json({ error: 'Fecha no válida' });
  const u = req.user.usuario, n = req.query.rango === 'mes' ? 30 : 7;
  res.json({
    rango: n === 30 ? 'mes' : 'semana',
    dias: dias(req.query.fecha, n).map(f => ({ f, gastadas: gastoDia(u, f).kcal, minutos: gastoDia(u, f).minutos })),
    imc: historial.filter(r => r.usuario === u).slice(-30).map(r => ({ f: r.fecha, imc: r.imc }))
  });
});

// ---------- Simulador (escenario matemático, no es una predicción médica) ----------
app.post('/api/actividad/simular', auth, (req, res) => {
  const p = BD.perfiles[req.user.usuario];
  if (!p) return res.status(400).json({ error: 'Primero calcula tu IMC en la calculadora.' });
  const peso = Number(String((req.body || {}).peso).replace(',', '.'));
  if (!(peso >= 10 && peso <= 400)) return res.status(400).json({ error: 'Escribe un peso hipotético entre 10 y 400 kg' });
  const imcSim = +(peso / (p.altura * p.altura)).toFixed(2), adulto = p.edad >= 20;
  res.json({
    pesoActual: p.peso, imcActual: p.imc, pesoSim: peso, imcSim, difPeso: +(peso - p.peso).toFixed(1), difImc: +(imcSim - p.imc).toFixed(2),
    categoriaActual: adulto ? categoriaAdulto(p.imc) : 'Menor de 20 años', categoriaSim: adulto ? categoriaAdulto(imcSim) : 'Menor de 20 años',
    aviso: 'Es un escenario matemático con tu estatura actual (IMC = peso / estatura²). No predice cuánto peso se perdería o ganaría con ejercicio ni es una predicción médica.'
  });
});

// ---------- ¿Cómo varía el IMC con el ejercicio? (escenario teórico) ----------
// El ejercicio no cambia la fórmula del IMC: solo cambia si cambia el peso. Se asume que la ingesta y el resto de la
// actividad no cambian y que ~7,700 kcal equivalen a ~1 kg (regla simplificada que suele sobrestimar a largo plazo).
app.post('/api/actividad/proyeccion', auth, (req, res) => {
  const u = req.user.usuario, p = BD.perfiles[u];
  if (!p) return res.status(400).json({ error: 'Primero calcula tu IMC en la calculadora.' });
  const b = req.body || {}, a = ACT.find(x => x.id === b.actividad);
  if (!a || a.id === 'ninguna') return res.status(400).json({ error: 'Elige una actividad' });
  const inten = String(b.intensidad), min = Number(b.minutos), frec = Number(b.frecuencia), sem = Number(b.semanas);
  if (!a.int.includes(inten)) return res.status(400).json({ error: 'Elige una intensidad válida para esta actividad' });
  if (!Number.isInteger(min) || min < 1 || min > 600) return res.status(400).json({ error: 'La duración debe estar entre 1 y 600 minutos' });
  if (!Number.isInteger(frec) || frec < 1 || frec > 7) return res.status(400).json({ error: 'Los días por semana deben ser de 1 a 7' });
  if (![4, 8, 12, 24].includes(sem)) return res.status(400).json({ error: 'Elige 4, 8, 12 o 24 semanas' });
  const porSesion = kcalActividad(a, inten, min, p.peso, u);
  const base = { actividad: a.n, ico: a.ico, imcActual: p.imc, pesoActual: p.peso, minutos: min, frecuencia: frec, semanas: sem, intensidad: inten };
  if (porSesion === null) return res.json({ ...base, sinDatos: true, mensaje: SIN_DATOS + ' Por eso no se proyecta el cambio del IMC con esta actividad.' });
  const semanal = porSesion * frec, adulto = p.edad >= 20, puntos = [];
  for (let w = 0; w <= sem; w += 4) {
    const peso = +(p.peso - semanal * w / 7700).toFixed(1), imc = +(peso / (p.altura * p.altura)).toFixed(2);
    puntos.push({ semana: w, peso, imc, categoria: adulto ? categoriaAdulto(imc) : 'Menor de 20 años' });
  }
  const f = puntos[puntos.length - 1], avisos = [];
  if (adulto && f.imc < 18.5) avisos.push('En este escenario el IMC bajaría del rango saludable. En la práctica conviene compensar el gasto con la alimentación y consultar a un profesional.');
  if (adulto && p.imc < 25) avisos.push('Con un IMC que no es de sobrepeso, el objetivo no tiene que ser bajar de peso: la actividad física también aporta beneficios para la salud.');
  res.json({ ...base, sinDatos: false, porSesion, semanal, puntos, difImc: +(f.imc - p.imc).toFixed(2), difPeso: +(f.peso - p.peso).toFixed(1), avisos,
    supuestos: ['La fórmula del IMC no cambia: el IMC solo varía si cambia el peso.', 'Se supone que lo que comes y tu otra actividad se mantienen igual.',
      'Se usa la equivalencia aproximada de 7,700 kcal por kg de peso; en la práctica el cuerpo se adapta y el cambio suele ser menor.',
      'Si ganas masa muscular, el peso y el IMC pueden cambiar poco aunque mejore tu composición corporal.'],
    aviso: 'Es un escenario matemático, no una predicción médica ni una promesa de resultados.' });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});