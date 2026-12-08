import crypto from "node:crypto";

const SITE_KEY = process.env.HG_PUBLIC_KEY || "hg_public_v1";
const SECRET = process.env.HG_SIGNING_SECRET || "";
const CHALLENGE_SECONDS = 120;
const VERIFY_SECONDS = 180;

// All answers are checked on the server. Challenge content is intentionally
// text/symbol based so the API works without image hosting or third parties.
const TASKS = [
  { id:"visual-shapes-01", category:"visual", type:"pattern", difficulty:"easy", q:"🔺 🔵 🔺 🔵 🔺  এরপর কোনটি আসবে?", options:["🔺","🔵","🟩","⭐"], answer:0 },
  { id:"visual-shapes-02", category:"visual", type:"odd-one-out", difficulty:"easy", q:"কোন চিহ্নটি অন্যগুলোর মতো নয়?", options:["⬟","⬟","●","⬟"], answer:2 },
  { id:"visual-shapes-03", category:"visual", type:"pattern", difficulty:"medium", q:"⬆️ ➡️ ⬇️ ⬅️  এরপর কোন দিক?", options:["⬆️","➡️","⬇️","⬅️"], answer:0 },
  { id:"visual-shapes-04", category:"visual", type:"pattern", difficulty:"medium", q:"ছোট থেকে বড় হওয়ার ধারাটি সম্পূর্ণ করুন: ▪️ ◾ ⬛ ?", options:["▫️","⬛","🔳","◽"], answer:2 },
  { id:"logic-01", category:"logic", type:"sequence", difficulty:"easy", q:"২, ৪, ৬, ৮, এরপর কত?", options:["৯","১০","১১","১২"], answer:1 },
  { id:"logic-02", category:"logic", type:"sequence", difficulty:"medium", q:"৩, ৬, ১২, ২৪, এরপর কত?", options:["৩০","৩৬","৪৮","৫২"], answer:2 },
  { id:"logic-03", category:"logic", type:"reasoning", difficulty:"easy", q:"সব গোলাপ ফুল। নিচের কোনটি নিশ্চিতভাবে সত্য?", options:["সব ফুল গোলাপ","গোলাপ ফুল","সব গাছ গোলাপ","কোনো গোলাপ ফুল নয়"], answer:1 },
  { id:"logic-04", category:"logic", type:"reasoning", difficulty:"medium", q:"আজ সোমবার হলে ৩ দিন পর কী বার?", options:["মঙ্গলবার","বুধবার","বৃহস্পতিবার","শুক্রবার"], answer:2 },
  { id:"logic-05", category:"logic", type:"math", difficulty:"easy", q:"৫ + ৭ × ২ = কত?", options:["২৪","১৯","১৭","১৪"], answer:1 },
  { id:"logic-06", category:"logic", type:"math", difficulty:"medium", q:"একটি সংখ্যার অর্ধেক ৯। সংখ্যাটি কত?", options:["১৬","১৮","২০","২৭"], answer:1 },
  { id:"memory-01", category:"memory", type:"memory", difficulty:"easy", q:"মনে রাখুন: 🔑 🌙 🍀। এখন কোনটি দ্বিতীয় ছিল?", options:["🔑","🌙","🍀","⭐"], answer:1 },
  { id:"memory-02", category:"memory", type:"memory", difficulty:"medium", q:"ধারাটি মনে রাখুন: 🟦 🟨 🟥 🟩। তৃতীয় চিহ্নটি কোনটি?", options:["🟦","🟨","🟥","🟩"], answer:2 },
  { id:"attention-01", category:"attention", type:"attention", difficulty:"easy", q:"নিচের কোন অপশনে ঠিক দুটি ★ আছে?", options:["★ ☆ ★","★★★","☆ ☆ ★","★ ★ ★ ★"], answer:0 },
  { id:"attention-02", category:"attention", type:"attention", difficulty:"medium", q:"যে অপশনে ৪টি অক্ষরই আলাদা, সেটি বাছুন।", options:["A A B C","A B C D","A B B D","A C C D"], answer:1 },
  { id:"language-01", category:"language", type:"word", difficulty:"easy", q:"'দিন'-এর বিপরীত শব্দ কোনটি?", options:["সকাল","রাত","সময়","আলো"], answer:1 },
  { id:"language-02", category:"language", type:"word", difficulty:"medium", q:"কোন জোড়াটি একই ধরনের সম্পর্ক দেখায়: পাখি : বাসা", options:["মাছ : পানি","মানুষ : ঘর","সূর্য : আলো","গাছ : পাতা"], answer:1 },
  { id:"spatial-01", category:"spatial", type:"spatial", difficulty:"easy", q:"একটি তীর ⬆️ ১৮০° ঘোরালে কোনটি হবে?", options:["⬇️","⬅️","➡️","⬆️"], answer:0 },
  { id:"spatial-02", category:"spatial", type:"spatial", difficulty:"medium", q:"আয়নায় বাম-ডান উল্টালে ➡️ কোন দিকে দেখাবে?", options:["⬆️","⬇️","⬅️","➡️"], answer:2 },
  { id:"number-01", category:"number", type:"sequence", difficulty:"easy", q:"১, ১, ২, ৩, ৫, এরপর কত?", options:["৬","৭","৮","৯"], answer:2 },
  { id:"number-02", category:"number", type:"sequence", difficulty:"hard", q:"২, ৫, ১০, ১৭, ২৬, এরপর কত?", options:["৩৫","৩৬","৩৭","৩৮"], answer:2 }
];

const CATEGORIES = ["visual","logic","memory","attention","language","spatial","number"];
const encode = value => Buffer.from(value).toString("base64url");
const equal = (a,b) => { const x=Buffer.from(String(a??"")); const y=Buffer.from(String(b??"")); return x.length===y.length && crypto.timingSafeEqual(x,y); };
function sign(data) {
  const body=encode(JSON.stringify(data));
  const signature=crypto.createHmac("sha256",SECRET).update(body).digest("base64url");
  return `${body}.${signature}`;
}
function unsign(token) {
  if(typeof token!=="string"||token.length>5000)return null;
  const [body,signature,extra]=token.split(".");
  if(!body||!signature||extra)return null;
  const expected=crypto.createHmac("sha256",SECRET).update(body).digest("base64url");
  if(!equal(signature,expected))return null;
  try{return JSON.parse(Buffer.from(body,"base64url").toString("utf8"));}catch{return null;}
}
function send(res,status,data) {
  res.statusCode=status;
  res.setHeader("content-type","application/json; charset=utf-8");
  res.setHeader("cache-control","no-store");
  res.setHeader("access-control-allow-origin","*");
  res.setHeader("access-control-allow-methods","GET,POST,OPTIONS");
  res.setHeader("access-control-allow-headers","content-type,x-hg-site-key");
  res.setHeader("x-content-type-options","nosniff");
  res.end(JSON.stringify(data));
}
async function readBody(req) {
  if(req.body!==undefined){if(typeof req.body==="object"&&req.body!==null)return req.body;if(typeof req.body==="string")return req.body?JSON.parse(req.body):{};}
  let raw="";for await(const chunk of req){raw+=chunk.toString();if(Buffer.byteLength(raw)>12000)throw new Error("BODY_TOO_LARGE");}
  return raw?JSON.parse(raw):{};
}
function hasLeadingZeroBits(hex,bits) {
  let count=0;for(const char of hex){const n=parseInt(char,16);if(n===0)count+=4;else{count+=Math.clz32(n)-28;break;}}return count>=bits;
}
function checkWork(seed,nonce,bits) {
  if(typeof nonce!=="string"||nonce.length>120)return false;
  const hash=crypto.createHash("sha256").update(`${seed}:${nonce}`).digest("hex");
  return hasLeadingZeroBits(hash,bits);
}
function chooseTask(body) {
  const category=typeof body.category==="string"?body.category.toLowerCase():"random";
  const difficulty=typeof body.difficulty==="string"?body.difficulty.toLowerCase():"random";
  if(category!=="random"&&!CATEGORIES.includes(category))return {error:"INVALID_CATEGORY"};
  if(!["random","easy","medium","hard"].includes(difficulty))return {error:"INVALID_DIFFICULTY"};
  let pool=TASKS.filter(t=>(category==="random"||t.category===category)&&(difficulty==="random"||t.difficulty===difficulty));
  if(!pool.length)pool=TASKS.filter(t=>category==="random"||t.category===category);
  return pool[crypto.randomInt(pool.length)];
}
export async function handleApi(req,res) {
  if(req.method==="OPTIONS"){res.statusCode=204;res.setHeader("access-control-allow-origin","*");res.setHeader("access-control-allow-methods","GET,POST,OPTIONS");res.setHeader("access-control-allow-headers","content-type,x-hg-site-key");res.setHeader("access-control-max-age","86400");return res.end();}
  const pathname=new URL(req.url||"/","https://api.invalid").pathname;
  if(!SECRET||SECRET.length<32)return send(res,503,{ok:false,error:"SERVER_NOT_CONFIGURED",message:"HG_SIGNING_SECRET is missing or too short. Set it in Vercel and redeploy."});
  if(req.method==="GET"&&pathname==="/api/v1/health")return send(res,200,{ok:true,name:"HumanGuard",version:"3.0.0",database:false,challengeCount:TASKS.length,categories:CATEGORIES});
  if(req.method==="GET"&&pathname==="/api/v1/challenge-types")return send(res,200,{ok:true,categories:CATEGORIES,difficulties:["easy","medium","hard"],challengeCount:TASKS.length});
  if(req.method!=="POST")return send(res,404,{ok:false,error:"NOT_FOUND"});
  try {
    const body=await readBody(req);
    const suppliedKey=req.headers["x-hg-site-key"]||body.siteKey||"";
    if(!equal(suppliedKey,SITE_KEY))return send(res,401,{ok:false,error:"INVALID_SITE_KEY"});
    if(pathname==="/api/v1/challenge") {
      const task=chooseTask(body);
      if(task.error)return send(res,400,{ok:false,error:task.error});
      const now=Math.floor(Date.now()/1000),seed=crypto.randomBytes(18).toString("hex"),difficultyBits=12;
      const challengeToken=sign({type:"challenge",id:crypto.randomUUID(),taskId:task.id,answer:task.answer,category:task.category,challengeType:task.type,difficulty:task.difficulty,seed,difficultyBits,exp:now+CHALLENGE_SECONDS});
      return send(res,200,{ok:true,challengeToken,challenge:{id:task.id,type:task.type,category:task.category,difficulty:task.difficulty,question:task.q,options:task.options},proofOfWork:{algorithm:"SHA-256",seed,leadingZeroBits:difficultyBits},expiresIn:CHALLENGE_SECONDS});
    }
    if(pathname==="/api/v1/verify") {
      const challenge=unsign(body.challengeToken),now=Math.floor(Date.now()/1000);
      if(!challenge||challenge.type!=="challenge"||challenge.exp<now)return send(res,400,{ok:false,error:"CHALLENGE_INVALID_OR_EXPIRED"});
      if(!Number.isInteger(Number(body.answer))||Number(body.answer)!==challenge.answer)return send(res,403,{ok:false,error:"WRONG_ANSWER"});
      if(!checkWork(challenge.seed,body.workNonce,challenge.difficultyBits))return send(res,403,{ok:false,error:"PROOF_OF_WORK_FAILED"});
      const verificationToken=sign({type:"verification",id:challenge.id,iat:now,exp:now+VERIFY_SECONDS,category:challenge.category});
      return send(res,200,{ok:true,verified:true,verificationToken,expiresIn:VERIFY_SECONDS,challenge:{category:challenge.category,type:challenge.challengeType,difficulty:challenge.difficulty},riskSignals:["challenge_answer_correct","proof_of_work_valid"],warning:"Stateless tokens can be reused until expiry."});
    }
    if(pathname==="/api/v1/validate") {
      const token=unsign(body.verificationToken),now=Math.floor(Date.now()/1000);
      const valid=Boolean(token&&token.type==="verification"&&token.exp>=now);
      return send(res,valid?200:403,{ok:true,valid,expiresAt:valid?token.exp:null});
    }
    return send(res,404,{ok:false,error:"NOT_FOUND"});
  } catch(error) {
    return send(res,error.message==="BODY_TOO_LARGE"?413:400,{ok:false,error:error.message==="BODY_TOO_LARGE"?"BODY_TOO_LARGE":"INVALID_JSON_OR_REQUEST"});
  }
}
