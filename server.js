// server.js — backend для Telegram Mini App login + Telegram Stars donations
// npm i express firebase-admin
// ENV: BOT_TOKEN, PORT; GOOGLE_APPLICATION_CREDENTIALS указывает на service account JSON.
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const admin = require('firebase-admin');
const app = express();
app.use(express.json({limit:'32kb'}));
// Serve the game and API from the same HTTPS origin (avoids browser CORS issues).
app.use(express.static(path.join(__dirname, 'public')));
admin.initializeApp({credential:admin.credential.applicationDefault()});

const BOT_TOKEN = process.env.BOT_TOKEN;
if (!BOT_TOKEN) throw new Error('BOT_TOKEN is required');

function validateInitData(initData) {
  const params = new URLSearchParams(initData || '');
  const hash = params.get('hash');
  if (!hash) throw new Error('Missing Telegram hash');
  params.delete('hash');
  const authDate = Number(params.get('auth_date'));
  if (!authDate || Math.abs(Date.now()/1000-authDate) > 86400) throw new Error('Expired Telegram initData');
  const dataCheckString = [...params.entries()].sort(([a],[b])=>a.localeCompare(b))
    .map(([k,v])=>`${k}=${v}`).join('\n');
  const secret = crypto.createHmac('sha256','WebAppData').update(BOT_TOKEN).digest();
  const expected = crypto.createHmac('sha256',secret).update(dataCheckString).digest('hex');
  const a=Buffer.from(expected,'hex'), b=Buffer.from(hash,'hex');
  if (a.length!==b.length || !crypto.timingSafeEqual(a,b)) throw new Error('Invalid Telegram signature');
  const user = JSON.parse(params.get('user') || 'null');
  if (!user || !user.id) throw new Error('Telegram user missing');
  return user;
}
async function verifiedUser(req,res,next) {
  try { req.tgUser=validateInitData(req.body.initData); next(); }
  catch(e) { res.status(401).json({error:'Telegram verification failed'}); }
}

app.post('/api/telegram/auth', verifiedUser, async (req,res) => {
  try {
    const u=req.tgUser, uid=`tg_${u.id}`;
    const customToken=await admin.auth().createCustomToken(uid,{
      telegramId:String(u.id), username:u.username||'', firstName:u.first_name||''
    });
    res.json({customToken});
  } catch(e) { console.error(e); res.status(500).json({error:'Auth token creation failed'}); }
});

app.post('/api/telegram/donate-invoice', verifiedUser, async (req,res) => {
  try {
    const payload=`tipy_donation_${req.tgUser.id}_${crypto.randomUUID()}`;
    const r=await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/createInvoiceLink`,{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({
        title:'Поддержка проекта ТИПЫ',
        description:'Добровольный донат на развитие проекта',
        payload,provider_token:'',currency:'XTR',
        prices:[{label:'Поддержка проекта',amount:100}]
      })
    });
    const data=await r.json();
    if(!data.ok || !data.result) throw new Error(data.description||'Telegram invoice error');
    res.json({invoiceLink:data.result});
  } catch(e) { console.error(e);res.status(502).json({error:'Invoice creation failed'}); }
});

// В production обязательно добавь webhook Telegram Bot API:
// отвечай на pre_checkout_query через answerPreCheckoutQuery и фиксируй successful_payment.
// Проверяй payload/telegram_payment_charge_id и не доверяй клиентскому callback openInvoice.
app.listen(process.env.PORT||3000,()=>console.log('ТИПЫ Telegram backend listening'));
