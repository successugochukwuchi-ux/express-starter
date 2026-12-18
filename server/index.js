import express from "express";
import crypto from "node:crypto";
import pg from "pg";

const { Pool } = pg;
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: false, limit: "32kb" }));

const PORT = Number(process.env.PORT || 8080);
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/+$/, "");
const SECRET = process.env.OAUTH_SECRET || "";
const USER_PASSWORD = process.env.PIXELBRIDGE_USER_PASSWORD || "";
const PAIRING_TOKEN = process.env.AGENT_PAIRING_TOKEN || "";
const TTL = Math.max(300, Number(process.env.ACCESS_TOKEN_TTL_SECONDS || 3600));
if (!SECRET || SECRET.length < 32) throw new Error("OAUTH_SECRET must be at least 32 characters.");
if (!USER_PASSWORD) throw new Error("PIXELBRIDGE_USER_PASSWORD is required.");
if (!PAIRING_TOKEN || PAIRING_TOKEN.length < 32) throw new Error("AGENT_PAIRING_TOKEN must be at least 32 characters.");
if (!process.env.DB_HOST || !process.env.DB_NAME || !process.env.DB_USERNAME || !process.env.DB_PASSWORD) {
  throw new Error("Wasmer PostgreSQL credentials are missing. Deploy with capabilities.database.engine=postgres.");
}

const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USERNAME,
  password: process.env.DB_PASSWORD,
  ssl: process.env.DB_SSL === "false" ? false : { rejectUnauthorized: false },
  max: 5,
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 10000
});

const b64 = v => Buffer.from(v).toString("base64url");
const unb64 = v => Buffer.from(v, "base64url").toString();
const sha = v => crypto.createHash("sha256").update(v).digest("base64url");
const mac = v => crypto.createHmac("sha256", SECRET).update(v).digest("base64url");
const safeEqual = (a, b) => { const x=Buffer.from(String(a)); const y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); };
function sign(payload) { const body=b64(JSON.stringify(payload)); return `${body}.${mac(body)}`; }
function verify(token) {
  const [body,sig]=String(token||"").split(".");
  if(!body||!sig||!safeEqual(mac(body),sig))return null;
  try { const p=JSON.parse(unb64(body)); if(p.exp&&p.exp<Date.now()/1000)return null; return p; } catch { return null; }
}
function origin(req) { return PUBLIC_URL || `${req.protocol}://${req.get("host")}`; }
function validRedirect(uri) {
  try { const u=new URL(uri); return u.protocol==="https:" || (u.protocol==="http:" && ["localhost","127.0.0.1","[::1]"].includes(u.hostname)); } catch { return false; }
}
function html(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>body{font:16px system-ui;background:#101827;color:#eef2ff;display:grid;place-items:center;min-height:100vh;margin:0}.card{background:#1b2940;padding:28px;border-radius:16px;max-width:480px;width:calc(100% - 56px)}input,button{box-sizing:border-box;width:100%;padding:12px;margin-top:12px;border-radius:8px;border:1px solid #52627b}input{background:#0d1728;color:white}button{background:#16a36a;color:white;font-weight:700;cursor:pointer}small{color:#aebbd0}</style></head><body><div class="card">${body}</div></body></html>`;
}
function bearer(req) {
  const h=req.get("authorization")||"";
  if(!h.toLowerCase().startsWith("bearer "))return null;
  const p=verify(h.slice(7));
  return p?.typ==="access"?p:null;
}
function agentAuth(req,res,next) {
  const h=req.get("authorization")||"";
  const supplied=h.replace(/^Bearer\s+/i,"");
  if(!safeEqual(supplied,PAIRING_TOKEN))return res.status(401).json({error:"unauthorized"});
  next();
}
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pb_oauth_clients (
      client_id text PRIMARY KEY, redirect_uris jsonb NOT NULL, client_name text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS pb_oauth_codes (
      code_hash text PRIMARY KEY, client_id text NOT NULL, redirect_uri text NOT NULL, code_challenge text NOT NULL, state text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL
    );
    CREATE TABLE IF NOT EXISTS pb_refresh_tokens (
      token_hash text PRIMARY KEY, client_id text NOT NULL, expires_at timestamptz NOT NULL
    );
    CREATE TABLE IF NOT EXISTS pb_agent_state (
      agent_id text PRIMARY KEY, last_seen timestamptz NOT NULL DEFAULT now(), tools jsonb NOT NULL DEFAULT '[]'::jsonb
    );
    CREATE TABLE IF NOT EXISTS pb_jobs (
      id uuid PRIMARY KEY, kind text NOT NULL, payload jsonb NOT NULL, status text NOT NULL DEFAULT 'queued',
      result jsonb, error text, created_at timestamptz NOT NULL DEFAULT now(), claimed_at timestamptz, completed_at timestamptz
    );
    CREATE INDEX IF NOT EXISTS pb_jobs_queue_idx ON pb_jobs(status, created_at);
    CREATE INDEX IF NOT EXISTS pb_oauth_codes_exp_idx ON pb_oauth_codes(expires_at);
    CREATE INDEX IF NOT EXISTS pb_refresh_exp_idx ON pb_refresh_tokens(expires_at);
  `);
}

app.get("/health", async (_req,res)=>{
  try {
    const q=await pool.query("SELECT last_seen, tools FROM pb_agent_state ORDER BY last_seen DESC LIMIT 1");
    const a=q.rows[0];
    const alive=!!a && Date.now()-new Date(a.last_seen).getTime()<45000;
    res.json({ok:true,service:"PixelBridge",database:"connected",agentConnected:alive,agentLastSeen:a?.last_seen||null,tools:Array.isArray(a?.tools)?a.tools.length:0,transport:"https-polling"});
  } catch(e) { res.status(503).json({ok:false,database:"error",error:e.message}); }
});
app.get("/", async (_req,res)=>{
  let state="offline", count=0;
  try { const q=await pool.query("SELECT last_seen,tools FROM pb_agent_state ORDER BY last_seen DESC LIMIT 1"); if(q.rows[0]){state=Date.now()-new Date(q.rows[0].last_seen).getTime()<45000?"online":"offline";count=q.rows[0].tools?.length||0;} } catch {}
  res.type("html").send(html("PixelBridge",`<h1>PixelBridge</h1><p>Wasmer Edge relay for your local Pixelorama-MCP installation.</p><p>Windows agent: <b>${state}</b></p><p>Tools discovered: ${count}</p><small>OAuth and command queue are stored in PostgreSQL.</small>`));
});

app.get("/.well-known/oauth-protected-resource",(req,res)=>{
 const o=origin(req);res.set("Cache-Control","no-store").json({resource:`${o}/mcp`,authorization_servers:[o],bearer_methods_supported:["header"],scopes_supported:["mcp:tools"],resource_name:"PixelBridge"});
});
app.get("/.well-known/oauth-protected-resource/mcp",(req,res)=>{
 const o=origin(req);res.set("Cache-Control","no-store").json({resource:`${o}/mcp`,authorization_servers:[o],bearer_methods_supported:["header"],scopes_supported:["mcp:tools"],resource_name:"PixelBridge"});
});
app.get("/.well-known/oauth-authorization-server",(req,res)=>{
 const o=origin(req);res.set("Cache-Control","no-store").json({issuer:o,authorization_endpoint:`${o}/oauth/authorize`,token_endpoint:`${o}/oauth/token`,registration_endpoint:`${o}/oauth/register`,revocation_endpoint:`${o}/oauth/revoke`,response_types_supported:["code"],grant_types_supported:["authorization_code","refresh_token"],token_endpoint_auth_methods_supported:["none"],code_challenge_methods_supported:["S256"],scopes_supported:["mcp:tools"]});
});
app.post("/oauth/register",async(req,res)=>{
 const b=req.body||{}, redirects=Array.isArray(b.redirect_uris)?b.redirect_uris:[];
 if(!redirects.length||redirects.some(x=>!validRedirect(x)))return res.status(400).json({error:"invalid_redirect_uri"});
 const client_id=crypto.randomUUID(),client_name=String(b.client_name||"MCP Client").slice(0,100);
 await pool.query("INSERT INTO pb_oauth_clients(client_id,redirect_uris,client_name) VALUES($1,$2,$3)",[client_id,JSON.stringify(redirects),client_name]);
 res.status(201).json({client_id,client_name,redirect_uris:redirects,token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]});
});
app.get("/oauth/authorize",async(req,res)=>{
 const {client_id,redirect_uri,response_type,code_challenge,code_challenge_method,state}=req.query;
 const q=await pool.query("SELECT redirect_uris FROM pb_oauth_clients WHERE client_id=$1",[String(client_id||"")]);
 const redirects=q.rows[0]?.redirect_uris||[];
 if(!q.rows[0]||!redirects.includes(String(redirect_uri))||response_type!=="code"||!code_challenge||code_challenge_method!=="S256")return res.status(400).send("Invalid OAuth authorization request.");
 const hidden={client_id,redirect_uri,code_challenge,state:String(state||"")};
 res.type("html").send(html("Authorize PixelBridge",`<h1>Authorize PixelBridge</h1><p>Allow ChatGPT to control Pixelorama through your paired Windows computer?</p><p><small>Approve only on a device you trust.</small></p><form method="post" action="/oauth/authorize">${Object.entries(hidden).map(([k,v])=>`<input type="hidden" name="${k}" value="${String(v).replaceAll('"',"&quot;")}">`).join("")}<label>PixelBridge password</label><input type="password" name="password" required autocomplete="current-password"><button name="approve" value="yes">Authorize</button></form>`));
});
app.post("/oauth/authorize",async(req,res)=>{
 const {client_id,redirect_uri,code_challenge,state,password}=req.body||{};
 const q=await pool.query("SELECT redirect_uris FROM pb_oauth_clients WHERE client_id=$1",[String(client_id||"")]);
 if(!q.rows[0]||!q.rows[0].redirect_uris.includes(String(redirect_uri))||!safeEqual(password||"",USER_PASSWORD))return res.status(403).send("Authorization denied. Check the password and retry.");
 const code=crypto.randomBytes(32).toString("base64url");
 await pool.query("INSERT INTO pb_oauth_codes(code_hash,client_id,redirect_uri,code_challenge,state,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '5 minutes')",[sha(code),client_id,redirect_uri,code_challenge,String(state||"")]);
 const u=new URL(redirect_uri);u.searchParams.set("code",code);if(state)u.searchParams.set("state",state);res.redirect(u.toString());
});
app.post("/oauth/token",async(req,res)=>{
 const {grant_type,code,redirect_uri,client_id,code_verifier,refresh_token}=req.body||{};
 if(grant_type==="authorization_code"){
  const key=sha(String(code||""));const c=await pool.query("DELETE FROM pb_oauth_codes WHERE code_hash=$1 AND expires_at>now() RETURNING *",[key]);const row=c.rows[0];
  if(!row||row.client_id!==client_id||row.redirect_uri!==redirect_uri||!code_verifier||sha(code_verifier)!==row.code_challenge)return res.status(400).json({error:"invalid_grant"});
  const access_token=sign({typ:"access",sub:"pixelbridge-user",client_id,scope:"mcp:tools",iat:Date.now()/1000,exp:Date.now()/1000+TTL,jti:crypto.randomUUID()});
  const refresh=crypto.randomBytes(40).toString("base64url");await pool.query("INSERT INTO pb_refresh_tokens(token_hash,client_id,expires_at) VALUES($1,$2,now()+interval '30 days')",[sha(refresh),client_id]);
  return res.json({access_token,token_type:"Bearer",expires_in:TTL,refresh_token:refresh,scope:"mcp:tools"});
 }
 if(grant_type==="refresh_token"){
  const key=sha(String(refresh_token||""));const old=await pool.query("DELETE FROM pb_refresh_tokens WHERE token_hash=$1 AND client_id=$2 AND expires_at>now() RETURNING client_id",[key,client_id]);
  if(!old.rows[0])return res.status(400).json({error:"invalid_grant"});
  const access_token=sign({typ:"access",sub:"pixelbridge-user",client_id,scope:"mcp:tools",iat:Date.now()/1000,exp:Date.now()/1000+TTL,jti:crypto.randomUUID()});
  const next=crypto.randomBytes(40).toString("base64url");await pool.query("INSERT INTO pb_refresh_tokens(token_hash,client_id,expires_at) VALUES($1,$2,now()+interval '30 days')",[sha(next),client_id]);
  return res.json({access_token,token_type:"Bearer",expires_in:TTL,refresh_token:next,scope:"mcp:tools"});
 }
 res.status(400).json({error:"unsupported_grant_type"});
});
app.post("/oauth/revoke",async(req,res)=>{await pool.query("DELETE FROM pb_refresh_tokens WHERE token_hash=$1",[sha(String(req.body?.token||""))]);res.status(200).end();});

// Windows agent: stateless HTTP polling. All state and jobs live in PostgreSQL.
app.post("/agent/register",agentAuth,async(req,res)=>{
 const {agent_id,tools=[]}=req.body||{};if(typeof agent_id!=="string"||!agent_id)return res.status(400).json({error:"agent_id_required"});
 await pool.query(`INSERT INTO pb_agent_state(agent_id,last_seen,tools) VALUES($1,now(),$2)
  ON CONFLICT(agent_id) DO UPDATE SET last_seen=now(),tools=EXCLUDED.tools`,[agent_id,JSON.stringify(Array.isArray(tools)?tools:[])]);
 res.json({ok:true});
});
app.post("/agent/heartbeat",agentAuth,async(req,res)=>{
 const {agent_id}=req.body||{};await pool.query("UPDATE pb_agent_state SET last_seen=now() WHERE agent_id=$1",[agent_id]);res.json({ok:true});
});
app.post("/agent/next",agentAuth,async(req,res)=>{
 const {agent_id}=req.body||{};if(!agent_id)return res.status(400).json({error:"agent_id_required"});
 const c=await pool.connect();
 try{
  await c.query("BEGIN");
  const q=await c.query(`WITH picked AS (SELECT id FROM pb_jobs WHERE status='queued' ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
    UPDATE pb_jobs j SET status='running',claimed_at=now() FROM picked WHERE j.id=picked.id RETURNING j.id,j.kind,j.payload`);
  await c.query("UPDATE pb_agent_state SET last_seen=now() WHERE agent_id=$1",[agent_id]);
  await c.query("COMMIT");res.json({job:q.rows[0]||null});
 }catch(e){await c.query("ROLLBACK");res.status(500).json({error:e.message});}finally{c.release();}
});
app.post("/agent/result",agentAuth,async(req,res)=>{
 const {id,result,error}=req.body||{};
 const q=await pool.query("UPDATE pb_jobs SET status=$2,result=$3,error=$4,completed_at=now() WHERE id=$1 AND status='running' RETURNING id",[id,error?"failed":"done",result===undefined?null:JSON.stringify(result),error?String(error).slice(0,4000):null]);
 if(!q.rowCount)return res.status(404).json({error:"job_not_found"});res.json({ok:true});
});

async function waitForJob(id, timeoutMs=120000){
 const until=Date.now()+timeoutMs;
 while(Date.now()<until){
  const q=await pool.query("SELECT status,result,error FROM pb_jobs WHERE id=$1",[id]);const row=q.rows[0];
  if(!row)throw new Error("Job disappeared from the queue.");
  if(row.status==="done")return row.result;
  if(row.status==="failed")throw new Error(row.error||"Local Pixelorama tool failed.");
  await new Promise(r=>setTimeout(r,400));
 }
 await pool.query("UPDATE pb_jobs SET status='expired',error='Timed out waiting for the Windows agent',completed_at=now() WHERE id=$1 AND status IN ('queued','running')",[id]);
 throw new Error("Timed out waiting for your Windows agent. Check that PixelBridge Agent is running.");
}
app.post("/mcp",async(req,res)=>{
 const auth=bearer(req);if(!auth)return res.status(401).set("WWW-Authenticate",`Bearer resource_metadata="${origin(req)}/.well-known/oauth-protected-resource"`).json({error:"unauthorized"});
 const msg=req.body;if(!msg||typeof msg!=="object"||!msg.method)return res.status(400).json({error:"invalid_request"});
 res.set("Cache-Control","no-store").type("application/json");
 if(msg.method==="initialize")return res.json({jsonrpc:"2.0",id:msg.id,result:{protocolVersion:"2025-03-26",capabilities:{tools:{listChanged:false}},serverInfo:{name:"PixelBridge",version:"1.1.0"}}});
 if(msg.method==="notifications/initialized"||msg.method==="notifications/cancelled")return res.status(202).end();
 if(msg.method==="ping")return res.json({jsonrpc:"2.0",id:msg.id,result:{}});
 if(msg.method==="tools/list"){
  const q=await pool.query("SELECT tools FROM pb_agent_state ORDER BY last_seen DESC LIMIT 1");const tools=q.rows[0]?.tools||[];
  return res.json({jsonrpc:"2.0",id:msg.id,result:{tools}});
 }
 if(msg.method==="tools/call"){
  const name=msg.params?.name;const args=msg.params?.arguments||{};
  const q=await pool.query("SELECT tools FROM pb_agent_state ORDER BY last_seen DESC LIMIT 1");const tools=q.rows[0]?.tools||[];
  if(typeof name!=="string"||!tools.some(t=>t.name===name))return res.status(400).json({jsonrpc:"2.0",id:msg.id,error:{code:-32602,message:"Unknown tool. Call tools/list first."}});
  const id=crypto.randomUUID();await pool.query("INSERT INTO pb_jobs(id,kind,payload) VALUES($1,'call_tool',$2)",[id,JSON.stringify({name,arguments:args})]);
  try{const result=await waitForJob(id);return res.json({jsonrpc:"2.0",id:msg.id,result});}
  catch(e){return res.status(503).json({jsonrpc:"2.0",id:msg.id,error:{code:-32002,message:e.message}});}
 }
 return res.status(400).json({jsonrpc:"2.0",id:msg.id,error:{code:-32601,message:"Method not supported"}});
});
app.get("/mcp",(_req,res)=>res.status(405).set("Allow","POST").end());
app.delete("/mcp",(_req,res)=>res.status(405).end());

await initDb();
app.listen(PORT,"0.0.0.0",()=>console.log(`PixelBridge Wasmer relay listening on ${PORT}`));
