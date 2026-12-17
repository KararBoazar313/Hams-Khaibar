import { Pool } from "pg";
import { attachDatabasePool } from "@neon/functions";
import { randomBytes, scrypt as scryptCb, timingSafeEqual, createHmac, createHash } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCb);
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5, idleTimeoutMillis: 30000 });
attachDatabasePool(pool);

const allowedOrigins = new Set(["https://kararboazar313.github.io"]);
const secret = process.env.HAMS_SESSION_SECRET;
const cookieName = "hk_session";
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
const hash = (v) => createHash("sha256").update(v).digest("hex");
const b64 = (v) => Buffer.from(v).toString("base64url");
const unb64 = (v) => Buffer.from(v,"base64url").toString();
const randomToken = (n=32) => randomBytes(n).toString("base64url");
function cors(req, headers={}) {
  const origin=req.headers.get("origin")||"";
  const h={...headers,"vary":"Origin"};
  if(allowedOrigins.has(origin)){h["access-control-allow-origin"]=origin;h["access-control-allow-credentials"]="true";}
  h["access-control-allow-headers"]="content-type";
  h["access-control-allow-methods"]="GET,POST,DELETE,OPTIONS";
  return h;
}
function cookie(req){const s=req.headers.get("cookie")||"";return s.split(";").map(x=>x.trim()).find(x=>x.startsWith(cookieName+"="))?.slice(cookieName.length+1)||"";}
function sessionCookie(value,maxAge=604800){return `${cookieName}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;}
function signed(ownerId,expires){const payload=b64(JSON.stringify({sub:ownerId,exp:expires}));const sig=createHmac("sha256",secret).update(payload).digest("base64url");return payload+"."+sig;}
function verify(token){if(!secret||!token)return null;const [p,s]=token.split(".");if(!p||!s)return null;const expected=createHmac("sha256",secret).update(p).digest();let actual;try{actual=Buffer.from(s,"base64url")}catch{return null;}if(actual.length!==expected.length||!timingSafeEqual(actual,expected))return null;try{const x=JSON.parse(unb64(p));return x.exp>Date.now()/1000?x.sub:null;}catch{return null;}}
async function ownerId(req){const token=cookie(req);const id=verify(token);if(!id)return null;const r=await pool.query("SELECT id FROM owners WHERE id=$1 AND disabled_at IS NULL",[id]);return r.rowCount?r.rows[0].id:null;}
async function limit(key,max=12,seconds=60){const start=new Date(Math.floor(Date.now()/1000/seconds)*seconds*1000);const r=await pool.query("INSERT INTO request_limits(bucket_key,window_start,hit_count) VALUES($1,$2,1) ON CONFLICT(bucket_key,window_start) DO UPDATE SET hit_count=request_limits.hit_count+1 RETURNING hit_count",[hash(key),start]);return r.rows[0].hit_count<=max;}
async function body(req){try{return await req.json()}catch{return null}}
const slugOk=s=>typeof s==="string"&&/^[a-z0-9][a-z0-9-]{2,47}$/.test(s);
const textOk=s=>typeof s==="string"&&s.trim().length>0&&s.length<=2000;
const routes=async(req)=>{
 const url=new URL(req.url), path=url.pathname.replace(/^\/api\/?/,""), method=req.method;
 if(path==="health"&&method==="GET"){await pool.query("SELECT 1");return json({ok:true,service:"hams-khaibar-api"});}
 const ip=(req.headers.get("cf-connecting-ip")||req.headers.get("x-forwarded-for")||"unknown").split(",")[0].slice(0,80);
 if(method==="POST"&&!await limit(ip,20,60))return json({error:"تمهل قليلاً ثم حاول مجدداً."},429);
 if(path==="owners/register"&&method==="POST"){
  const x=await body(req);if(!x||typeof x.display_name!=="string"||x.display_name.trim().length<2||x.display_name.length>80||typeof x.passcode!=="string"||x.passcode.length<8||x.passcode.length>128)return json({error:"أدخل اسماً ورمزاً من 8 أحرف على الأقل."},400);
  const existing=await pool.query("SELECT 1 FROM owners LIMIT 1");if(existing.rowCount)return json({error:"حساب صاحب الموقع موجود مسبقاً. استخدم تسجيل الدخول."},409);
  const salt=randomBytes(16), derived=await scrypt(x.passcode,salt,64), stored="scrypt$"+salt.toString("hex")+"$"+Buffer.from(derived).toString("hex");
  const r=await pool.query("INSERT INTO owners(display_name,owner_code_hash) VALUES($1,$2) RETURNING id,display_name",[x.display_name.trim(),stored]);
  const expires=Math.floor(Date.now()/1000)+604800, token=signed(r.rows[0].id,expires);
  await pool.query("INSERT INTO owner_sessions(owner_id,token_hash,expires_at) VALUES($1,$2,to_timestamp($3))",[r.rows[0].id,hash(token),expires]);
  return json({ok:true,owner:r.rows[0]},201,cors(req,{"set-cookie":sessionCookie(token)}));
 }
 if(path==="owners/login"&&method==="POST"){
  const x=await body(req);if(!x||typeof x.passcode!=="string")return json({error:"بيانات الدخول غير صحيحة."},400);
  const r=await pool.query("SELECT id,owner_code_hash FROM owners WHERE disabled_at IS NULL ORDER BY created_at LIMIT 1");
  if(!r.rowCount)return json({error:"لا يوجد حساب بعد."},404);
  const [kind,saltHex,keyHex]=(r.rows[0].owner_code_hash||"").split("$");if(kind!=="scrypt")return json({error:"تعذر التحقق من الرمز."},500);
  const actual=Buffer.from(await scrypt(x.passcode,Buffer.from(saltHex,"hex"),64)), expected=Buffer.from(keyHex,"hex");
  if(actual.length!==expected.length||!timingSafeEqual(actual,expected))return json({error:"بيانات الدخول غير صحيحة."},401);
  const expires=Math.floor(Date.now()/1000)+604800,token=signed(r.rows[0].id,expires);
  await pool.query("INSERT INTO owner_sessions(owner_id,token_hash,expires_at) VALUES($1,$2,to_timestamp($3))",[r.rows[0].id,hash(token),expires]);
  return json({ok:true},200,cors(req,{"set-cookie":sessionCookie(token)}));
 }
 if(path==="owners/logout"&&method==="POST")return json({ok:true},200,cors(req,{"set-cookie":sessionCookie("",0)}));
 if(path==="links"&&method==="POST"){
  const oid=await ownerId(req);if(!oid)return json({error:"سجّل الدخول أولاً."},401);
  const x=await body(req);if(!x||!slugOk(x.slug)||typeof x.display_name!=="string"||x.display_name.trim().length<2||x.display_name.length>80)return json({error:"تحقق من الاسم والرابط."},400);
  try{const r=await pool.query("INSERT INTO public_links(owner_id,slug,display_name) VALUES($1,$2,$3) RETURNING id,slug,display_name,created_at",[oid,x.slug,x.display_name.trim()]);return json({link:r.rows[0]},201);}catch(e){if(e.code==="23505")return json({error:"هذا الرابط مستخدم، اختر اسماً آخر."},409);throw e;}
 }
 if(path==="owner/links"&&method==="GET"){
  const oid=await ownerId(req);if(!oid)return json({error:"سجّل الدخول أولاً."},401);
  const r=await pool.query("SELECT id,slug,display_name,template_key,created_at FROM public_links WHERE owner_id=$1 ORDER BY created_at DESC",[oid]);return json({links:r.rows});
 }
 if(path.startsWith("links/")&&method==="GET"){
  const slug=path.slice(6);if(!slugOk(slug))return json({error:"الرابط غير صالح."},400);
  const r=await pool.query("SELECT slug,display_name FROM public_links WHERE slug=$1 AND active=true",[slug]);if(!r.rowCount)return json({error:"الرابط غير موجود."},404);
  return json({link:r.rows[0]});
 }
 if(path==="messages"&&method==="POST"){
  const x=await body(req);if(!x||!slugOk(x.slug)||!textOk(x.body))return json({error:"الرسالة غير صالحة."},400);
  const link=await pool.query("SELECT id FROM public_links WHERE slug=$1 AND active=true",[x.slug]);if(!link.rowCount)return json({error:"الرابط غير موجود أو متوقف."},404);
  if(!await limit("link:"+link.rows[0].id,8,60))return json({error:"تم تجاوز عدد الرسائل المسموح مؤقتاً."},429);
  const receipt=randomToken(32),r=await pool.query("INSERT INTO messages(link_id,body,receipt_token_hash,moderation_status) VALUES($1,$2,$3,'visible') RETURNING id,created_at",[link.rows[0].id,x.body.trim(),hash(receipt)]);
  return json({ok:true,id:r.rows[0].id,receipt_token:receipt,created_at:r.rows[0].created_at},201);
 }
 if(path.startsWith("receipts/")&&method==="GET"){
  const token=path.slice(9);if(token.length<30)return json({error:"الرابط غير صالح."},404);
  const r=await pool.query("SELECT seen_at,replied_at,reply_body,created_at FROM messages WHERE receipt_token_hash=$1 AND moderation_status='visible'",[hash(token)]);
  if(!r.rowCount)return json({error:"الرسالة غير موجودة."},404);
  return json({status:r.rows[0].replied_at?"replied":r.rows[0].seen_at?"seen":"sent",seen_at:r.rows[0].seen_at,replied_at:r.rows[0].replied_at,reply:r.rows[0].reply_body});
 }
 if(path==="owner/messages"&&method==="GET"){
  const oid=await ownerId(req);if(!oid)return json({error:"سجّل الدخول أولاً."},401);
  const linkId=url.searchParams.get("link_id");const own=await pool.query("SELECT id FROM public_links WHERE id=$1 AND owner_id=$2",[linkId,oid]);if(!own.rowCount)return json({error:"الرابط غير تابع لحسابك."},403);
  const r=await pool.query("SELECT id,body,created_at,seen_at,reply_body,replied_at FROM messages WHERE link_id=$1 AND moderation_status='visible' ORDER BY created_at DESC LIMIT 200",[linkId]);return json({messages:r.rows});
 }
 if(path.startsWith("owner/messages/")&&method==="POST"){
  const oid=await ownerId(req);if(!oid)return json({error:"سجّل الدخول أولاً."},401);
  const parts=path.split("/");const id=parts[2],action=parts[3],x=await body(req);
  const own=await pool.query("SELECT m.id FROM messages m JOIN public_links l ON l.id=m.link_id WHERE m.id=$1 AND l.owner_id=$2",[id,oid]);if(!own.rowCount)return json({error:"الرسالة غير موجودة."},404);
  if(action==="seen"){await pool.query("UPDATE messages SET seen_at=COALESCE(seen_at,now()) WHERE id=$1",[id]);return json({ok:true});}
  if(action==="reply"){if(!x||!textOk(x.reply))return json({error:"اكتب رداً صالحاً."},400);await pool.query("UPDATE messages SET reply_body=$2,replied_at=now() WHERE id=$1",[id,x.reply.trim()]);return json({ok:true});}
  return json({error:"مسار غير معروف."},404);
 }
 if(path.startsWith("messages/")&&path.endsWith("/report")&&method==="POST"){
  const id=path.split("/")[1],x=await body(req);const reason=typeof x?.reason==="string"?x.reason.slice(0,80):"unspecified";
  const r=await pool.query("SELECT id FROM messages WHERE id=$1",[id]);if(!r.rowCount)return json({error:"الرسالة غير موجودة."},404);
  await pool.query("INSERT INTO message_reports(message_id,reason) VALUES($1,$2)",[id,reason]);await pool.query("UPDATE messages SET moderation_status='review',reported_at=now() WHERE id=$1",[id]);return json({ok:true});
 }
 return json({error:"المسار غير موجود."},404);
};
export default { async fetch(req) {
 const origin=req.headers.get("origin")||"";
 if(origin&&!allowedOrigins.has(origin))return json({error:"Origin not allowed"},403);
 const headers=cors(req);
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 if(!secret)return json({error:"Server configuration incomplete."},503,headers);
 try{const response=await routes(req);const h=new Headers(response.headers);for(const [k,v] of Object.entries(headers))h.set(k,v);return new Response(response.body,{status:response.status,headers:h});}
 catch(e){console.error("Hams API error",e?.code||e?.name||"unknown");return json({error:"حدث خطأ داخلي. حاول لاحقاً."},500,headers);}
}};
