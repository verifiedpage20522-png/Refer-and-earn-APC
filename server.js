require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const path = require("path");

const app = express();app.set("trust proxy", 1);
const db = new Database("apc.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 referral_code TEXT NOT NULL UNIQUE, referred_by INTEGER,
 verified INTEGER NOT NULL DEFAULT 0, is_admin INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS wallets (
 user_id INTEGER PRIMARY KEY, balance INTEGER NOT NULL DEFAULT 0,
 lifetime_earned INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS verification_tokens (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
 amount INTEGER NOT NULL, kind TEXT NOT NULL, note TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS withdrawals (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
 amount INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 admin_note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const REWARD = 500000; // ₦5,000, stored in kobo
const MIN_WITHDRAWAL = 1500000; // ₦15,000, stored in kobo
const naira = n => "₦" + (n / 100).toLocaleString("en-NG", {minimumFractionDigits:2, maximumFractionDigits:2});
const makeCode = () => crypto.randomBytes(5).toString("hex").toUpperCase();
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const mailer = process.env.SMTP_HOST ? nodemailer.createTransport({
 host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
 secure: Number(process.env.SMTP_PORT) === 465,
 auth: {user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}
}) : null;

if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
 const email = process.env.ADMIN_EMAIL.toLowerCase();
 if (!db.prepare("SELECT id FROM users WHERE email=?").get(email)) {
  const r = db.prepare("INSERT INTO users(name,email,password_hash,referral_code,verified,is_admin) VALUES(?,?,?,?,1,1)")
   .run("APC Administrator", email, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12), "ADMIN" + makeCode());
  db.prepare("INSERT INTO wallets(user_id) VALUES(?)").run(r.lastInsertRowid);
 }
}
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"20kb"}));
app.use(express.urlencoded({extended:false,limit:"20kb"}));
app.use(session({
 name:"apc.sid", secret:process.env.SESSION_SECRET || "change-this-before-deploying",
 resave:false, saveUninitialized:false,
 store:new SQLiteStore({db:"sessions.sqlite"}),
 cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*86400000}
}));
app.use(express.static(path.join(__dirname,"public")));
const auth=(req,res,next)=>req.session.uid?next():res.status(401).json({error:"Please sign in."});
const admin=(req,res,next)=>req.session.admin?next():res.status(403).json({error:"Administrator access required."});
const token=()=>crypto.randomBytes(32).toString("hex");

app.post("/api/register", async (req,res)=>{
 try {
  const name=String(req.body.name||"").trim(), email=String(req.body.email||"").trim().toLowerCase(), password=String(req.body.password||"");
  if(name.length<2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<10)
   return res.status(400).json({error:"Enter your name, valid email and password of at least 10 characters."});
  if(db.prepare("SELECT id FROM users WHERE email=?").get(email)) return res.status(409).json({error:"Email already registered."});
  const ref=req.body.ref ? db.prepare("SELECT id FROM users WHERE referral_code=? AND verified=1").get(String(req.body.ref).toUpperCase()) : null;
  const result=db.prepare("INSERT INTO users(name,email,password_hash,referral_code,referred_by) VALUES(?,?,?,?,?)")
   .run(name,email,bcrypt.hashSync(password,12),makeCode(),ref?.id||null);
  const uid=Number(result.lastInsertRowid);
  db.prepare("INSERT INTO wallets(user_id) VALUES(?)").run(uid);
  const raw=token();
  db.prepare("INSERT INTO verification_tokens(token_hash,user_id,expires) VALUES(?,?,?)").run(sha(raw),uid,Date.now()+86400000);
  if(!mailer) return res.status(503).json({error:"Email verification is not configured yet. The administrator must configure SMTP before registrations can go live."});
  const link=`${process.env.BASE_URL}/verify?token=${raw}`;
  await mailer.sendMail({from:process.env.SMTP_FROM,to:email,subject:"Verify your APC account",text:`Verify your email to activate your APC account: ${link}\nThis link expires in 24 hours.`});
  res.json({message:"Registration successful. Check your email to verify your account."});
 } catch(e){console.error(e);res.status(500).json({error:"Registration could not be completed."});}
});
app.get("/verify",(req,res)=>{
 const raw=String(req.query.token||"");
 const row=db.prepare("SELECT user_id,expires FROM verification_tokens WHERE token_hash=?").get(sha(raw));
 if(!row || row.expires<Date.now()) return res.status(400).send("Verification link invalid or expired.");
 const tx=db.transaction(()=>{
  db.prepare("UPDATE users SET verified=1 WHERE id=?").run(row.user_id);
  db.prepare("DELETE FROM verification_tokens WHERE user_id=?").run(row.user_id);
  // Credit the new member's one-time signup reward exactly once.
  const signupExists=db.prepare("SELECT id FROM ledger WHERE user_id=? AND kind='signup_bonus'").get(row.user_id);
  if(!signupExists){
   db.prepare("UPDATE wallets SET balance=balance+?,lifetime_earned=lifetime_earned+? WHERE user_id=?").run(REWARD,REWARD,row.user_id);
   db.prepare("INSERT INTO ledger(user_id,amount,kind,note) VALUES(?,?,?,?)").run(row.user_id,REWARD,"signup_bonus","₦5,000 verified signup bonus");
  }
  const u=db.prepare("SELECT referred_by FROM users WHERE id=?").get(row.user_id);
  if(u?.referred_by){
   const exists=db.prepare("SELECT id FROM ledger WHERE user_id=? AND kind='referral' AND note=?").get(u.referred_by,`Verified referral #${row.user_id}`);
   if(!exists){
    db.prepare("UPDATE wallets SET balance=balance+?,lifetime_earned=lifetime_earned+? WHERE user_id=?").run(REWARD,REWARD,u.referred_by);
    db.prepare("INSERT INTO ledger(user_id,amount,kind,note) VALUES(?,?,?,?)").run(u.referred_by,REWARD,"referral",`Verified referral #${row.user_id}`);
   }
  }
 });
 tx();
 res.send("<h2>Email verified successfully</h2><p>Your APC account is active. You can now sign in.</p><a href='/'>Open APC</a>");
});
app.post("/api/login",(req,res)=>{
 const email=String(req.body.email||"").toLowerCase(), password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!u || !bcrypt.compareSync(password,u.password_hash)) return res.status(401).json({error:"Incorrect email or password."});
 if(!u.verified) return res.status(403).json({error:"Verify your email before signing in."});
 req.session.regenerate(err=>{
  if(err)return res.status(500).json({error:"Could not create session."});
  req.session.uid=u.id;req.session.admin=!!u.is_admin;res.json({message:"Signed in."});
 });
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({message:"Signed out."})));
app.get("/api/me",auth,(req,res)=>{
 const u=db.prepare("SELECT id,name,email,referral_code,is_admin FROM users WHERE id=?").get(req.session.uid);
 const wallet=db.prepare("SELECT balance,lifetime_earned FROM wallets WHERE user_id=?").get(u.id);
 const referrals=db.prepare("SELECT COUNT(*) n FROM users WHERE referred_by=? AND verified=1").get(u.id).n;
 res.json({user:u,wallet,referrals,reward:REWARD,minWithdrawal:MIN_WITHDRAWAL});
});
app.get("/api/ledger",auth,(req,res)=>res.json(db.prepare("SELECT amount,kind,note,created_at FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 40").all(req.session.uid)));
app.get("/api/withdrawal-details",auth,(req,res)=>{
 res.json({bank:"Moniepoint",accountName:"Omefe Samuel Chukwuma",accountNumber:"8104928559",minimum:MIN_WITHDRAWAL,
 message:"These are the displayed account details. Sending money to this account does not automatically pay out your wallet balance."});
});
app.get("/api/admin",auth,admin,(req,res)=>{
 const users=db.prepare("SELECT COUNT(*) n FROM users WHERE is_admin=0").get().n;
 const requests=db.prepare("SELECT w.id,w.amount,w.status,w.created_at,u.name,u.email FROM withdrawals w JOIN users u ON u.id=w.user_id ORDER BY w.id DESC LIMIT 100").all();
 res.json({users,requests});
});
app.post("/api/admin/withdrawals/:id",auth,admin,(req,res)=>{
 const id=Number(req.params.id), action=req.body.action, note=String(req.body.note||"").slice(0,300);
 const w=db.prepare("SELECT * FROM withdrawals WHERE id=? AND status='pending'").get(id);
 if(!w)return res.status(404).json({error:"Pending request not found."});
 const tx=db.transaction(()=>{
  if(action==="approve")db.prepare("UPDATE withdrawals SET status='approved',admin_note=? WHERE id=?").run(note,id);
  else if(action==="reject"){
   db.prepare("UPDATE withdrawals SET status='rejected',admin_note=? WHERE id=?").run(note,id);
   db.prepare("UPDATE wallets SET balance=balance+? WHERE user_id=?").run(w.amount,w.user_id);
   db.prepare("INSERT INTO ledger(user_id,amount,kind,note) VALUES(?,?,?,?)").run(w.user_id,w.amount,"refund",`Refund for rejected withdrawal #${id}`);
  } else throw new Error("Invalid action.");
 });
 try{tx();res.json({message:"Request updated."});}catch(e){res.status(400).json({error:e.message});}
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=Number(process.env.PORT||3000);
app.listen(port,()=>console.log(`APC running on port ${port}`));
