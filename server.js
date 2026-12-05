require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const dataDir = path.join(ROOT, 'data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, 'academy.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'student', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS progress (
 user_id INTEGER NOT NULL, lesson_id INTEGER NOT NULL, best_score INTEGER NOT NULL DEFAULT 0,
 passed INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(user_id, lesson_id), FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS certificates (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL UNIQUE, code TEXT NOT NULL UNIQUE,
 final_score INTEGER NOT NULL, issued_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS practice_submissions (
 user_id INTEGER NOT NULL, lesson_id INTEGER NOT NULL, code TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(user_id,lesson_id), FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
`);
const lessons = JSON.parse(fs.readFileSync(path.join(dataDir, 'lessons.json'), 'utf8'));
const byId = new Map(lessons.map(x => [x.id, x]));

const adminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || '';
if (adminEmail && adminPassword && !db.prepare('SELECT id FROM users WHERE email=?').get(adminEmail)) {
  const hash = bcrypt.hashSync(adminPassword, 12);
  db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)').run(process.env.ADMIN_NAME || 'Academy Admin', adminEmail, hash, 'admin');
}

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", 'https://cdn.jsdelivr.net'], styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'], fontSrc: ["'self'", 'https://fonts.gstatic.com'], connectSrc: ["'self'"], imgSrc: ["'self'", 'data:'] } } }));
app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: dataDir }),
  secret: process.env.SESSION_SECRET || 'development-only-change-this-secret-before-deploying',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 24 * 7 }
}));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'محاولات كثيرة. حاول مرة أخرى بعد قليل.' } });
const safeUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });
function requireAuth(req, res, next) {
  const user = req.session.user;
  if (!user) return res.status(401).json({ error: 'سجّل الدخول أولاً.' });
  const current = db.prepare('SELECT id,name,email,role FROM users WHERE id=?').get(user.id);
  if (!current) { req.session.destroy(() => {}); return res.status(401).json({ error: 'انتهت الجلسة. سجّل الدخول من جديد.' }); }
  req.user = current; next();
}
function requireAdmin(req, res, next) { if (req.user?.role !== 'admin') return res.status(403).json({ error: 'هذه الصفحة للإدارة فقط.' }); next(); }
function publicLesson(l, req) { const { quiz, ...rest } = l; req.session.lessonQuizKeys ||= {}; const randomized = quiz.map(([question, options, answer]) => { const shuffled = options.map((value,index)=>({value,index})).sort(()=>Math.random()-.5); req.session.lessonQuizKeys[l.id] = req.session.lessonQuizKeys[l.id] || []; req.session.lessonQuizKeys[l.id].push(shuffled.findIndex(x=>x.index===answer)); return { question, options: shuffled.map(x=>x.value) }; }); req.session.lessonQuizKeys[l.id] = randomized.map((_,i)=>req.session.lessonQuizKeys[l.id][i]); return { ...rest, quiz: randomized }; }
function scoreQuiz(lesson, answers, correctKeys) {
  if (!Array.isArray(answers) || answers.length !== lesson.quiz.length) return null;
  let score = 0;
  for (let i=0;i<lesson.quiz.length;i++) if (Number(answers[i]) === correctKeys?.[i]) score++;
  return Math.round(score / lesson.quiz.length * 100);
}
function allLessonsPassed(userId) { return db.prepare('SELECT COUNT(*) AS n FROM progress WHERE user_id=? AND passed=1').get(userId).n === lessons.length; }
function issueCertificate(userId, score) {
  const existing = db.prepare('SELECT * FROM certificates WHERE user_id=?').get(userId);
  if (existing) return existing;
  const code = `IAT-${new Date().getFullYear()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  db.prepare('INSERT INTO certificates(user_id,code,final_score) VALUES(?,?,?)').run(userId, code, score);
  return db.prepare('SELECT * FROM certificates WHERE user_id=?').get(userId);
}

app.get('/api/health', (req,res) => res.json({ status:'ok', academy:'IATCHRON INSTITUTE', version:'2.0.0' }));
app.post('/api/register', authLimiter, async (req,res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (name.length < 2 || name.length > 60) return res.status(400).json({error:'الاسم يجب أن يكون بين حرفين و60 حرفاً.'});
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 190) return res.status(400).json({error:'البريد الإلكتروني غير صالح.'});
  if (password.length < 10 || password.length > 72) return res.status(400).json({error:'كلمة المرور يجب ألا تقل عن 10 أحرف.'});
  if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return res.status(409).json({error:'هذا البريد مسجل بالفعل.'});
  const hash = await bcrypt.hash(password, 12);
  const result = db.prepare('INSERT INTO users(name,email,password_hash) VALUES(?,?,?)').run(name,email,hash);
  const user = db.prepare('SELECT id,name,email,role FROM users WHERE id=?').get(result.lastInsertRowid);
  req.session.user = safeUser(user); res.status(201).json({user:safeUser(user)});
});
app.post('/api/login', authLimiter, async (req,res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:'البريد أو كلمة المرور غير صحيحة.'});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:'تعذر إنشاء الجلسة.'});
    req.session.user = safeUser(user); res.json({user:safeUser(user)});
  });
});
app.post('/api/logout', (req,res) => req.session.destroy(() => { res.clearCookie('connect.sid'); res.json({ok:true}); }));
app.get('/api/me', (req,res) => {
  if (!req.session.user) return res.json({user:null});
  const user = db.prepare('SELECT id,name,email,role FROM users WHERE id=?').get(req.session.user.id);
  if (!user) return res.json({user:null});
  const completed = db.prepare('SELECT COUNT(*) n FROM progress WHERE user_id=? AND passed=1').get(user.id).n;
  const cert = db.prepare('SELECT code,final_score,issued_at FROM certificates WHERE user_id=?').get(user.id) || null;
  res.json({user:safeUser(user), completed, total:lessons.length, certificate:cert});
});
app.get('/api/lessons', requireAuth, (req,res) => { req.session.lessonQuizKeys = {}; res.json(lessons.map(l=>publicLesson(l,req))); });
app.get('/api/progress', requireAuth, (req,res) => {
  const rows = db.prepare('SELECT lesson_id,best_score,passed,attempts,updated_at FROM progress WHERE user_id=?').all(req.user.id);
  const map = Object.fromEntries(rows.map(r => [r.lesson_id,r]));
  res.json({items:lessons.map(l => ({lessonId:l.id,...(map[l.id] || {best_score:0,passed:0,attempts:0})}))});
});
app.post('/api/lessons/:id/practice', requireAuth, (req,res) => {
  const id = Number(req.params.id);
  if (!byId.has(id)) return res.status(404).json({error:'الدرس غير موجود.'});
  const code = String(req.body.code || '');
  if (code.length > 12000) return res.status(400).json({error:'الكود أطول من الحد المسموح.'});
  db.prepare(`INSERT INTO practice_submissions(user_id,lesson_id,code) VALUES(?,?,?) ON CONFLICT(user_id,lesson_id) DO UPDATE SET code=excluded.code,updated_at=CURRENT_TIMESTAMP`).run(req.user.id,id,code);
  res.json({ok:true,message:'تم حفظ تطبيقك العملي في حسابك.'});
});
app.post('/api/lessons/:id/submit', requireAuth, (req,res) => {
  const id = Number(req.params.id), lesson = byId.get(id);
  if (!lesson) return res.status(404).json({error:'الدرس غير موجود.'});
  const score = scoreQuiz(lesson, req.body.answers, req.session.lessonQuizKeys?.[id]);
  if (score === null) return res.status(400).json({error:`أرسل إجابات الأسئلة الـ${lesson.quiz.length} كاملة.`});
  const passed = score >= 70 ? 1 : 0;
  db.prepare(`INSERT INTO progress(user_id,lesson_id,best_score,passed,attempts) VALUES(?,?,?,?,1)
    ON CONFLICT(user_id,lesson_id) DO UPDATE SET best_score=MAX(best_score,excluded.best_score), passed=MAX(passed,excluded.passed), attempts=attempts+1, updated_at=CURRENT_TIMESTAMP`).run(req.user.id,id,score,passed);
  res.json({score,passed:!!passed,threshold:70,message:passed?'أحسنت! اجتزت اختبار الدرس.':'لم تصل إلى 70%. راجع الدرس وحاول مرة أخرى.'});
});
app.get('/api/final-exam', requireAuth, (req,res) => {
  if (!allLessonsPassed(req.user.id)) return res.status(403).json({error:'أكمل واجتز جميع اختبارات الدروس أولاً.'});
  const questions = lessons.flatMap(l => l.quiz.map(([question,options,answer]) => { const shuffled=options.map((value,index)=>({value,index})).sort(()=>Math.random()-.5); return {lessonId:l.id,question,options:shuffled.map(x=>x.value),answer:shuffled.findIndex(x=>x.index===answer)}; })).sort(() => Math.random()-.5).slice(0,30);
  req.session.finalExam = { questions, createdAt: Date.now() };
  res.json({questions:questions.map(({answer,...q})=>q), durationMinutes:45, passMark:75});
});
app.post('/api/final-exam/submit', requireAuth, (req,res) => {
  if (!allLessonsPassed(req.user.id)) return res.status(403).json({error:'أكمل جميع الدروس أولاً.'});
  const exam = req.session.finalExam;
  if (!exam || Date.now()-exam.createdAt > 60*60*1000) return res.status(400).json({error:'انتهت صلاحية الاختبار. ابدأ اختباراً جديداً.'});
  const answers = req.body.answers;
  if (!Array.isArray(answers) || answers.length !== exam.questions.length) return res.status(400).json({error:'أجب عن جميع أسئلة الاختبار.'});
  let correct=0; exam.questions.forEach((q,i)=>{if(Number(answers[i])===q.answer)correct++;});
  const score = Math.round(correct/exam.questions.length*100);
  req.session.finalExam = null;
  if (score < 75) return res.json({score,passed:false,message:'لم تجتز الاختبار النهائي. راجع الدروس ثم أعد المحاولة.'});
  const cert = issueCertificate(req.user.id,score);
  res.json({score,passed:true,certificate:{code:cert.code,final_score:cert.final_score,issued_at:cert.issued_at}});
});
app.get('/api/certificate/:code', (req,res) => {
  const cert = db.prepare(`SELECT c.code,c.final_score,c.issued_at,u.name FROM certificates c JOIN users u ON u.id=c.user_id WHERE c.code=?`).get(String(req.params.code).toUpperCase());
  if (!cert) return res.status(404).json({valid:false,error:'لم يتم العثور على شهادة بهذا الرقم.'});
  res.json({valid:true,academy:'IATCHRON INSTITUTE',type:'شهادة إتمام أكاديمية غير رسمية',...cert});
});
app.get('/api/admin/overview', requireAuth, requireAdmin, (req,res) => {
  const students = db.prepare("SELECT COUNT(*) n FROM users WHERE role='student'").get().n;
  const certificates = db.prepare('SELECT COUNT(*) n FROM certificates').get().n;
  const attempts = db.prepare('SELECT COALESCE(SUM(attempts),0) n FROM progress').get().n;
  const recent = db.prepare(`SELECT u.name,u.email,u.created_at,COALESCE(p.done,0) completed FROM users u LEFT JOIN (SELECT user_id,COUNT(*) done FROM progress WHERE passed=1 GROUP BY user_id) p ON p.user_id=u.id WHERE u.role='student' ORDER BY u.created_at DESC LIMIT 50`).all();
  res.json({students,certificates,attempts,recent});
});
app.get('/api/admin/students/:id', requireAuth, requireAdmin, (req,res) => {
  const student = db.prepare("SELECT id,name,email,created_at FROM users WHERE id=? AND role='student'").get(Number(req.params.id));
  if (!student) return res.status(404).json({error:'الطالب غير موجود.'});
  const progress = db.prepare('SELECT lesson_id,best_score,passed,attempts FROM progress WHERE user_id=? ORDER BY lesson_id').all(student.id);
  res.json({student,progress});
});
app.use(express.static(path.join(ROOT,'public'), { extensions:['html'] }));
app.get('*', (req,res) => res.sendFile(path.join(ROOT,'public','index.html')));
app.listen(PORT, () => console.log(`IATCHRON INSTITUTE listening on ${PORT}`));
