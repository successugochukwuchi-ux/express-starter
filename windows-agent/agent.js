import "dotenv/config";
import crypto from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import fs from "node:fs";

const base=(process.env.PIXELBRIDGE_URL||"").replace(/\/+$/ ,"");
const pairing=process.env.PIXELBRIDGE_PAIRING_TOKEN||"";
const mcpEntry=process.env.PIXELORAMA_MCP_ENTRY||"C:/Users/DELL/Pixelorama-MCP/mcp-server/dist/index.js";
const nodeExe=process.env.NODE_EXE||"node";
const pollMs=Math.max(300,Number(process.env.POLL_INTERVAL_MS||800));
if(!base||!pairing)throw new Error("Set PIXELBRIDGE_URL and PIXELBRIDGE_PAIRING_TOKEN in .env.");
if(!fs.existsSync(mcpEntry))throw new Error(`Pixelorama MCP entry not found: ${mcpEntry}`);

const agentId=crypto.randomUUID();
let client,transport,stopping=false;
async function startLocalMcp(){
 transport=new StdioClientTransport({command:nodeExe,args:["--max-old-space-size=4096",mcpEntry],stderr:"inherit"});
 client=new Client({name:"PixelBridge-Windows-Agent",version:"1.1.0"});
 await client.connect(transport);
}
async function closeLocal(){try{await client?.close()}catch{};try{await transport?.close()}catch{};client=null;transport=null;}
async function api(path,body){
 const response=await fetch(`${base}${path}`,{method:"POST",headers:{"content-type":"application/json",authorization:`Bearer ${pairing}`},body:JSON.stringify(body)});
 if(!response.ok)throw new Error(`${path}: HTTP ${response.status} ${await response.text()}`);
 return response.json();
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function main(){
 await startLocalMcp();
 const listed=await client.listTools();
 await api("/agent/register",{agent_id:agentId,tools:listed.tools||[]});
 console.log(`[PixelBridge] Ready. Registered ${(listed.tools||[]).length} Pixelorama tools. Polling Wasmer relay.`);
 let lastHeartbeat=0;
 while(!stopping){
  try{
   const now=Date.now();
   if(now-lastHeartbeat>15000){await api("/agent/heartbeat",{agent_id:agentId});lastHeartbeat=now;}
   const response=await api("/agent/next",{agent_id:agentId});
   const job=response.job;
   if(!job){await sleep(pollMs);continue;}
   try{
    let result;
    if(job.kind==="call_tool")result=await client.callTool({name:job.payload.name,arguments:job.payload.arguments||{}});
    else throw new Error(`Unsupported job kind: ${job.kind}`);
    await api("/agent/result",{id:job.id,result});
   }catch(e){await api("/agent/result",{id:job.id,error:e?.message||String(e)});}
  }catch(e){console.error("[PixelBridge] Relay connection:",e.message);await sleep(3000);}
 }
}
process.on("SIGINT",async()=>{stopping=true;await closeLocal();process.exit(0);});
process.on("SIGTERM",async()=>{stopping=true;await closeLocal();process.exit(0);});
main().catch(async e=>{console.error("[PixelBridge] Fatal:",e);await closeLocal();process.exit(1);});
