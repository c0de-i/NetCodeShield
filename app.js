// app.js — NetCodeShield

import express from 'express';
import ws from 'express-ws';
import axios from 'axios';
import nodemailer from 'nodemailer';
import cron from 'node-cron';
import https from 'https';
import fs from 'fs';
import path from 'path';
import dotenv from 'dotenv';
import dgram from 'dgram';
import os from 'os';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';
import NetworkDiscovery from './network-discovery.js';

const require   = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config();

const logger = {
    info:  m => console.log(`[${new Date().toISOString()}] [INFO]  ${m}`),
    error: m => console.error(`[${new Date().toISOString()}] [ERROR] ${m}`),
    warn:  m => console.warn(`[${new Date().toISOString()}] [WARN]  ${m}`),
    debug: m => { if (process.env.DEBUG === 'true') console.debug(`[${new Date().toISOString()}] [DEBUG] ${m}`); }
};

// ── helpers ───────────────────────────────────────────────────────────────────
function isPrivateIP(ip) {
    if (!ip || ip === 'unknown') return true;
    const c = ip.replace(/^::ffff:/i, '');
    if (c === '::1' || c.startsWith('fe80:')) return true;
    if (c === '127.0.0.1' || c.startsWith('127.')) return true;
    if (c.startsWith('10.') || c.startsWith('192.168.')) return true;
    if (c.startsWith('172.')) { const n = parseInt(c.split('.')[1]); if (n >= 16 && n <= 31) return true; }
    return false;
}

const SVC_MAP = {
    21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',67:'DHCP-S',68:'DHCP-C',
    80:'HTTP',88:'Kerberos',110:'POP3',123:'NTP',135:'MS-RPC',137:'NetBIOS',
    139:'NetBIOS-SSN',143:'IMAP',161:'SNMP',389:'LDAP',443:'HTTPS',445:'SMB',
    636:'LDAPS',993:'IMAPS',995:'POP3S',1433:'MSSQL',1521:'Oracle',3306:'MySQL',
    3389:'RDP',4444:'Metasploit',5432:'PostgreSQL',5900:'VNC',6379:'Redis',
    8080:'HTTP-Alt',8443:'HTTPS-Alt',8888:'Jupyter',9200:'Elasticsearch',27017:'MongoDB'
};
const portSvc = p => SVC_MAP[parseInt(p)] || null;

// ── persistence ───────────────────────────────────────────────────────────────
class PersistenceManager {
    constructor(dir = './data') {
        this.dir = dir;
        this.stateFile = path.join(dir, 'state.json');
        this.wlFile    = path.join(dir, 'whitelist.json');
        this.wlMeta    = path.join(dir, 'whitelist_meta.json');
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    loadState() {
        try { if (fs.existsSync(this.stateFile)) return JSON.parse(fs.readFileSync(this.stateFile,'utf8')); }
        catch(e){ logger.error(`State load: ${e.message}`); }
        return { blockedIPs:[], ipReputation:[], alertHistory:[] };
    }
    saveState(s) { try { fs.writeFileSync(this.stateFile,JSON.stringify(s,null,2)); } catch(e){ logger.error(`State save: ${e.message}`); } }
    loadWhitelist() {
        const envList = (process.env.WHITELIST_IPS||'').split(',').map(i=>i.trim()).filter(Boolean);
        try { if (fs.existsSync(this.wlFile)) return [...new Set([...envList,...JSON.parse(fs.readFileSync(this.wlFile,'utf8'))])]; }
        catch(e){ logger.error(`WL load: ${e.message}`); }
        return envList;
    }
    saveWhitelist(list) { try { fs.writeFileSync(this.wlFile,JSON.stringify(list,null,2)); } catch(e){ logger.error(`WL save: ${e.message}`); } }
    loadWLMeta() { try { if (fs.existsSync(this.wlMeta)) return JSON.parse(fs.readFileSync(this.wlMeta,'utf8')); } catch { /* fall through */ } return []; }
    saveWLMeta(meta) { try { fs.writeFileSync(this.wlMeta,JSON.stringify(meta,null,2)); } catch {} }
}
const persistence = new PersistenceManager();

class WhitelistManager {
    constructor() { this.entries = new Set(persistence.loadWhitelist()); logger.info(`Whitelist: ${this.entries.size} entries`); }
    has(ip) { if (!ip) return false; const c = ip.replace(/^::ffff:/i,''); return this.entries.has(ip)||this.entries.has(c); }
    add(ip, note='', source='ui') {
        ip = ip.trim(); if (!ip) return;
        this.entries.add(ip);
        const meta = persistence.loadWLMeta().filter(e=>e.ip!==ip);
        meta.push({ ip, note, added:new Date().toISOString(), source });
        persistence.saveWLMeta(meta); persistence.saveWhitelist(Array.from(this.entries));
        logger.info(`Whitelisted: ${ip} [${source}]`);
    }
    remove(ip) { ip=ip.trim(); this.entries.delete(ip); const meta=persistence.loadWLMeta().filter(e=>e.ip!==ip); persistence.saveWLMeta(meta); persistence.saveWhitelist(Array.from(this.entries)); return true; }
    listRich() {
        const meta=persistence.loadWLMeta(), mm=new Map(meta.map(e=>[e.ip,e]));
        const env=new Set((process.env.WHITELIST_IPS||'').split(',').map(i=>i.trim()).filter(Boolean));
        return Array.from(this.entries).map(ip=>mm.get(ip)||{ip,note:'',added:null,source:env.has(ip)?'env':'ui'});
    }
}
const whitelist = new WhitelistManager();

// Auto-whitelist server interfaces + configured management IPs
function autoWhitelistLocalIPs() {
    Object.values(os.networkInterfaces()).flat().forEach(iface => {
        if (iface.address && !iface.internal && !whitelist.has(iface.address))
            whitelist.add(iface.address, 'auto: server interface', 'auto');
    });
    (process.env.AUTO_WHITELIST || '192.168.56.1,192.168.1.1').split(',').forEach(ip => {
        ip = ip.trim(); if (ip && !whitelist.has(ip)) whitelist.add(ip, 'auto: management', 'auto');
    });
}
autoWhitelistLocalIPs();
setInterval(autoWhitelistLocalIPs, 3600000);

// ── raw port extractor ────────────────────────────────────────────────────────
function extractPortsFromRaw(raw) {
    if (!raw) return { src_port:'unknown', dst_port:'unknown', method:'none' };
    const tabs = raw.split('\t');
    if (tabs.length >= 5 && /TCP|UDP|ICMP|Options/i.test(raw)) {
        const s=parseIPPortStr(tabs[3]||''), d=parseIPPortStr(tabs[4]||'');
        if (s.port!=='unknown'||d.port!=='unknown')
            return { src_port:s.port, dst_port:d.port, src_ip:s.ip, dst_ip:d.ip, method:'tab_format', flags:(tabs[5]||'').trim() };
    }
    const csvM = raw.match(/filterlog(?:\[\d+\])?:?\s*(?:\d+\s+\S+\s+\S+\s+)?(\d+,.*)/);
    if (csvM) {
        const f=csvM[1].split(','), ipver=f[8]||'';
        if (ipver==='4'&&f.length>21&&/^(tcp|udp)$/i.test(f[16]||'')) return {src_port:f[20]||'unknown',dst_port:f[21]||'unknown',src_ip:f[18],dst_ip:f[19],method:'filterlog_ipv4',flags:(f[23]||'').trim()};
        if (ipver==='6'&&f.length>18&&/^(tcp|udp)$/i.test(f[12]||'')) return {src_port:f[17]||'unknown',dst_port:f[18]||'unknown',src_ip:f[15],dst_ip:f[16],method:'filterlog_ipv6'};
    }
    const sshd=raw.match(/from\s+([\d.a-fA-F:]+)\s+port\s+(\d+)/i);
    if (sshd) return {src_port:sshd[2],dst_port:'22',src_ip:sshd[1],method:'sshd'};
    if (raw.includes('client:')&&raw.includes('request:')) return {src_port:'unknown',dst_port:/https/i.test(raw)?'443':'80',method:'nginx'};
    const sp=raw.match(/sport[=: ](\d{1,5})/i), dp=raw.match(/dport[=: ](\d{1,5})/i);
    if (sp||dp) return {src_port:sp?.[1]||'unknown',dst_port:dp?.[1]||'unknown',method:'sport_dport'};
    const ids=raw.match(/\{(\w+)\}\s+[\d.[\]a-fA-F:]+:(\d+)\s*->\s*[\d.[\]a-fA-F:]+:(\d+)/);
    if (ids) return {src_port:ids[2],dst_port:ids[3],method:'ids_flow'};
    return {src_port:'unknown',dst_port:'unknown',method:'not_found'};
}
function parseIPPortStr(str) {
    const b=str.match(/^\[([^\]]+)\]:(\d+)$/); if (b) return {ip:b[1],port:b[2]};
    const v4=str.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d+)$/); if (v4) return {ip:v4[1],port:v4[2]};
    return {ip:str,port:'unknown'};
}

// ── pfSense client
class pfSenseClient {
    constructor(baseUrl, apiKey) {
        this.baseUrl = baseUrl; this.apiKey = apiKey;
        this.available = false; this._lastProbe = 0; this._probeTTL = 60000;
        // Circuit breaker
        this._failures = 0; this._circuitOpen = false; this._circuitUntil = 0;
        this._inFlight = new Set();
        this._blockCooldown = new Map();
        this.client = axios.create({
            baseURL: baseUrl,
            httpsAgent: new https.Agent({ rejectUnauthorized: false }),
            timeout: 15000,
            headers: { 'Authorization': `Bearer ${apiKey}`, 'X-API-Key': apiKey, 'Content-Type': 'application/json', 'Accept': 'application/json' }
        });
    }

    _circuitCheck() {
        if (this._circuitOpen && Date.now() > this._circuitUntil) {
            this._circuitOpen = false; this._failures = 0;
            logger.info('Circuit breaker reset — retrying pfSense');
        }
        return this._circuitOpen;
    }
    _recordSuccess() { this._failures = 0; this._circuitOpen = false; }
    _recordFailure(context) {
        this._failures++;
        if (this._failures >= 5) {
            this._circuitOpen = true;
            this._circuitUntil = Date.now() + 300000; // 5 min cooldown
            logger.error(`[Circuit Breaker] OPEN after ${this._failures} failures in ${context}. Pausing pfSense calls for 5 min.`);
        }
    }

    async testConnection(force=false) {
        const now = Date.now();
        if (!force && now - this._lastProbe < this._probeTTL) return this.available;
        this._lastProbe = now;
        if (this._circuitCheck()) { this.available = false; return false; }
        for (const ep of ['/api/v2/status/system','/api/v2/system/status','/api/v2/ping']) {
            try {
                await this.client.get(ep);
                this.available = true; this._recordSuccess();
                logger.info(`pfSense OK at ${ep}`); return true;
            } catch(e) {
                if (e.response && e.response.status !== 404) { this.available = true; this._recordSuccess(); return true; }
            }
        }
        this._recordFailure('testConnection');
        this.available = false; logger.warn('pfSense unreachable — simulation mode'); return false;
    }

    _buildPayload(ip, descr, iface) {
        const v6 = ip.includes(':');
        return {
            type:'block', interface:[iface], ipprotocol:v6?'inet6':'inet', protocol:'any',
            source:v6?`${ip}/128`:`${ip}/32`, destination:'any', descr,
            disabled:false, log:true, statetype:'keep state', direction:'any', quick:true,
            floating:false, tcp_flags_any:true
        };
    }

    // BUG1 FIX: Separate network errors from HTTP errors
    async createRule(payload) {
        if (!this.available || this._circuitCheck()) {
            logger.warn(`[SIM] Create rule: ${payload.descr?.substring(0,60)}`);
            return { id:`sim-${Date.now()}`, simulated:true };
        }
        try {
            const res = await this.client.post('/api/v2/firewall/rule', payload);
            let id = res.data?.data?.id ?? res.data?.id ?? res.data?.[0]?.id;
            if (!id && res.data?.data?.rules) id = res.data.data.rules[0]?.id;
            if (!id) {
                // Fetch latest rule as fallback
                try {
                    const lr = await this.client.get('/api/v2/firewall/rule', { params:{ limit:1 } });
                    id = (lr.data?.data||[])[0]?.id;
                } catch {}
            }
            this._recordSuccess();
            logger.info(`Rule created id=${id} on ${payload.interface[0]}`);
            return { id, simulated:false };
        } catch(e) {
            // BUG1 FIX: e.response is undefined for network errors
            if (!e.response) {
                // Network-level: ECONNREFUSED, ETIMEDOUT, ENOTFOUND, etc.
                logger.error(`Create rule NETWORK ERROR (${e.code||e.message}) — pfSense unreachable`);
                this._recordFailure('createRule-network');
                this.available = false;
                return { id:`sim-${Date.now()}`, simulated:true };
            }
            const status = e.response.status;
            const body   = JSON.stringify(e.response.data||{}).substring(0,200);
            logger.error(`Create rule HTTP ${status}: ${body}`);
            this._recordFailure('createRule-http');
            throw new Error(`pfSense API ${status}: ${body}`);
        }
    }

    async deleteRule(id) {
        if (!this.available || String(id).startsWith('sim-')) return true;
        try { await this.client.delete('/api/v2/firewall/rule',{data:{id}}); this._recordSuccess(); return true; }
        catch(e) {
            if (!e.response) { logger.error(`Delete rule NETWORK ERROR: ${e.code||e.message}`); return false; }
            logger.error(`Delete rule ${id}: HTTP ${e.response.status}`); return false;
        }
    }

    // BUG2 FIX: Try fallback endpoint, log full error, don't retry on 502
    async applyChanges() {
        if (!this.available || this._circuitCheck()) { logger.warn('[SIM] Firewall apply skipped'); return true; }
        for (const ep of ['/api/v2/firewall/apply','/api/v2/firewall/apply_config']) {
            try {
                await this.client.post(ep, {});
                this._recordSuccess(); logger.info(`Firewall rules applied via ${ep}`); return true;
            } catch(e) {
                if (!e.response) {
                    logger.error(`Firewall apply NETWORK ERROR (${e.code||e.message}) — will retry`);
                    this._recordFailure('apply-network'); break;
                }
                const status = e.response.status;
                const bodyRaw = e.response.data;
                // Truncate HTML responses (like the 502 page in the logs)
                const body = typeof bodyRaw === 'string' ? bodyRaw.substring(0,120).replace(/\n/g,' ') : JSON.stringify(bodyRaw||{});
                logger.error(`Firewall apply failed: HTTP ${status} — "${body}"`);
                if (status === 502 || status === 503) {
                    this._recordFailure('apply-5xx');
                    logger.warn('pfSense 5xx on apply — circuit may open, rules may be staged but not activated');
                    return false; // Don't try alternate endpoint for 5xx
                }
                if (status === 403 || status === 404) continue; // Try alternate endpoint
            }
        }
        return false;
    }

    // BUG4 FIX: In-flight dedup + per-IP cooldown after failures
    async blockIP(ip, ttlMinutes=60, reason='AI Threat Detection') {
        ip = ip.trim();
        // Deduplicate: if already in-flight for this IP, wait for it
        if (this._inFlight.has(ip)) {
            logger.debug(`Block ${ip}: already in-flight, skipping duplicate`);
            return { ruleIds:[], ruleId:`dup-${Date.now()}`, expiresAt:new Date(Date.now()+ttlMinutes*60000), simulated:true, interfaces:[], ip };
        }
        // Per-IP cooldown after failure
        const cooldown = this._blockCooldown.get(ip);
        if (cooldown && Date.now() < cooldown) {
            logger.warn(`Block ${ip}: in cooldown for ${Math.round((cooldown-Date.now())/1000)}s after previous failure`);
            return { ruleIds:[], ruleId:`cooldown-${Date.now()}`, expiresAt:new Date(Date.now()+ttlMinutes*60000), simulated:true, interfaces:[], ip };
        }
        this._inFlight.add(ip);
        try {
            const expiresAt = new Date(Date.now() + ttlMinutes * 60000);
            const descr = `[AI-BLOCK] ${reason} | expires:${expiresAt.toISOString()}`;
            const ifaces = (process.env.PFSENSE_BLOCK_INTERFACES||'wan,lan').split(',').map(s=>s.trim()).filter(Boolean);
            const ruleIds = [];
            for (const iface of ifaces) {
                try { const r = await this.createRule(this._buildPayload(ip, descr, iface)); ruleIds.push(r.id); }
                catch(e) {
                    logger.error(`Block ${ip} on ${iface}: ${e.message}`);
                    this._blockCooldown.set(ip, Date.now() + 30000); // 30s cooldown on failure
                }
            }
            if (ruleIds.length > 0) await this.applyChanges();
            return { ruleIds, ruleId:ruleIds[0]||`sim-${Date.now()}`, expiresAt, simulated:!this.available||ruleIds.every(id=>String(id).startsWith('sim-')), interfaces:ifaces, ip };
        } finally {
            this._inFlight.delete(ip);
        }
    }

    async unblockIP(ids) { for (const id of (Array.isArray(ids)?ids:[ids])) await this.deleteRule(id); await this.applyChanges(); }
    async listRules() { if (!this.available) return []; try { return (await this.client.get('/api/v2/firewall/rule',{params:{limit:0}})).data?.data||[]; } catch { return []; } }
    async cleanupExpiredRules() {
        const now=new Date(); let n=0;
        for (const r of await this.listRules()) {
            const m=(r.descr||'').match(/expires:([^\s|]+)/);
            if (m) { const exp=new Date(m[1]); if (!isNaN(exp)&&exp<now) { await this.deleteRule(r.id); n++; } }
        }
        if (n>0) await this.applyChanges(); return n;
    }
    getStatus() { return { connected:this.available, url:this.baseUrl, simulation:!this.available, circuit_open:this._circuitOpen, interfaces:(process.env.PFSENSE_BLOCK_INTERFACES||'wan,lan').split(',') }; }
}

// ── Groq analyzer ─────────────────────────────────────────────────────────────
class GroqAnalyzer {
    constructor() {
        this.apiKey = process.env.GROQ_API_KEY||''; this.model = process.env.GROQ_MODEL||'llama-3.1-8b-instant';
        this.enabled = !!this.apiKey; this.cache = new Map(); this.CACHE_TTL = 300000; this.lastError = null;
        if (this.enabled) logger.info(`Groq AI: ${this.model}`); else logger.warn('Groq disabled — set GROQ_API_KEY');
    }
    async analyze(threatData, baseAnalysis, forceRun=false) {
        if (!this.enabled) return null;
        if (!forceRun && (baseAnalysis.risk_score||0) < 30) return null;
        const key = `${threatData.source_ip}_${baseAnalysis.type}_${Math.floor(Date.now()/60000)}`;
        if (!forceRun) { const c=this.cache.get(key); if (c&&Date.now()-c.ts<this.CACHE_TTL) return c.result; }
        const msg = (threatData.message||'No message').substring(0,400).replace(/[`"'\\]/g,' ');
        const prompt = `You are a senior network security analyst. Respond ONLY with valid JSON — no markdown, no explanation.
THREAT: IP=${threatData.source_ip||'?'} Type=${baseAnalysis.type} Severity=${baseAnalysis.severity} Risk=${baseAnalysis.risk_score}/100 SrcPort=${threatData.src_port||'?'} DstPort=${threatData.dst_port||'?'} Proto=${threatData.protocol||'?'}
Message: ${msg}
JSON: {"groq_severity":"critical|high|medium|low|info","groq_risk_score":<0-100>,"attack_category":"<name>","kill_chain_stage":"reconnaissance|weaponization|delivery|exploitation|installation|c2|exfiltration|unknown","recommended_action":"block_immediate|block_temporary|alert|monitor|allow","confidence":<0-100>,"reasoning":"<one sentence>","ttl_recommendation_minutes":<int>,"false_positive_likelihood":"high|medium|low","mitre_tactic":"<name or null>","mitre_technique":"<T1046 style or null>","indicators":["<ioc>"]}`;
        try {
            const res = await axios.post('https://api.groq.com/openai/v1/chat/completions',
                { model:this.model, messages:[{role:'user',content:prompt}], temperature:0.05, max_tokens:500 },
                { headers:{'Authorization':`Bearer ${this.apiKey}`,'Content-Type':'application/json'}, timeout:15000 }
            );
            const raw = res.data.choices[0].message.content.trim();
            const result = JSON.parse(raw.replace(/^```(?:json)?\s*/i,'').replace(/\s*```\s*$/i,'').trim());
            if (!result.groq_severity||result.groq_risk_score===undefined) throw new Error('Missing fields');
            this.cache.set(key,{result,ts:Date.now()}); this.lastError=null;
            logger.info(`Groq: ${threatData.source_ip} → ${result.attack_category} score=${result.groq_risk_score}`);
            return result;
        } catch(e) {
            this.lastError = e.message;
            if (e.response?.status===401) logger.error('Groq 401: invalid key');
            else if (e.response?.status===429) logger.warn('Groq 429: rate limited');
            else if (e instanceof SyntaxError) logger.error('Groq: JSON parse failed');
            else logger.warn(`Groq: ${e.message}`);
            return null;
        }
    }
}

// ── metrics ───────────────────────────────────────────────────────────────────
class MetricsCollector {
    constructor() { this.counters={}; this.gauges={}; this.startTime=Date.now(); }
    inc(name,labels={},val=1) { const k=name+JSON.stringify(labels); if (!this.counters[k]) this.counters[k]={name,labels,val:0}; this.counters[k].val+=val; }
    set(name,labels={},val) { this.gauges[name+JSON.stringify(labels)]={name,labels,val}; }
    _ls(l) { const p=Object.entries(l).map(([k,v])=>`${k}="${v}"`); return p.length?`{${p.join(',')}}` :''; }
    render(extra={}) {
        const lines=[`pfsense_ai_uptime_seconds ${Math.floor((Date.now()-this.startTime)/1000)}`];
        for (const [k,v] of Object.entries(extra)) lines.push(`${k} ${v}`);
        for (const m of Object.values(this.counters)) lines.push(`${m.name}${this._ls(m.labels)} ${m.val}`);
        for (const m of Object.values(this.gauges)) lines.push(`${m.name}${this._ls(m.labels)} ${m.val}`);
        return lines.join('\n')+'\n';
    }
}
const metrics = new MetricsCollector();

// ── EWMA for adaptive rate analysis ──────────────────────────────────────────
class EWMA {
    constructor(alpha=0.2) { this.alpha=alpha; this.mean=null; this.variance=null; }
    update(v) {
        if (this.mean===null) { this.mean=v; this.variance=0; return; }
        const d=v-this.mean; this.mean+=this.alpha*d; this.variance=(1-this.alpha)*(this.variance+this.alpha*d*d);
    }
    zScore(v) { return this.variance>0?(v-this.mean)/Math.sqrt(this.variance):0; }
    get stdDev() { return this.variance>0?Math.sqrt(this.variance):0; }
}

// ── Enhanced Rate Tracker (NDR multi-layer) ───────────────────────────────────
class RateTracker {
    constructor() { this.data = new Map(); }
    getOrCreate(ip) {
        if (!this.data.has(ip)) this.data.set(ip, {
            connections:[],     // [timestamp]
            ports:new Map(),    // port -> lastSeen  (vertical scan)
            failedAuths:[],     // [timestamp]
            requests:[],        // [timestamp]
            udpPackets:[],      // [timestamp]
            synPackets:[],      // [timestamp]
            completedHandshakes:[], // [timestamp]
            // horizontal scan: dstPort -> Map<dstIP, lastSeen>
            horizontal:new Map(),
            // C2 beaconing: "dstIP:dstPort" -> [timestamp]
            beaconTs:new Map(),
            // lateral movement: "dstIP:port" -> count (internal only)
            lateralEdges:new Map(),
            // EWMA for packet rate
            rateEWMA: new EWMA(0.2),
            lastRateSample:Date.now(),
            rateCount:0,
            // JA3 fingerprints seen
            ja3s:new Set(),
            // web server flag
            isWebServer:false,
            firstSeen:Date.now()
        });
        return this.data.get(ip);
    }

    record(ip, event) {
        // BUG3 FIX: never track private IPs for behavioral DDoS purposes
        if (isPrivateIP(ip) && process.env.BEHAV_PRIVATE==='false') return;
        const d = this.getOrCreate(ip), now = Date.now();

        if (event.type==='connection') {
            d.connections.push(now);
            d.rateCount++;
            if (now - d.lastRateSample >= 1000) {
                const rate = d.rateCount / ((now-d.lastRateSample)/1000);
                d.lastRate=rate; d.lastZ=d.rateEWMA.zScore(rate); d.rateEWMA.update(rate); d.rateCount=0; d.lastRateSample=now;
            }
            if (event.dst_ip && event.dst_port) {
                // Horizontal scan tracking
                const key = String(event.dst_port);
                if (!d.horizontal.has(key)) d.horizontal.set(key, new Map());
                d.horizontal.get(key).set(event.dst_ip, now);
                // Beaconing tracking
                const bkey = `${event.dst_ip}:${event.dst_port}`;
                if (!d.beaconTs.has(bkey)) d.beaconTs.set(bkey, []);
                const bts = d.beaconTs.get(bkey); bts.push(now); if (bts.length>500) bts.shift();
                // Lateral movement (internal→internal, sensitive ports)
                const LATERAL_PORTS = new Set([445,3389,5985,5986,22,23,3306,5432,1433]);
                if (isPrivateIP(event.dst_ip) && LATERAL_PORTS.has(parseInt(event.dst_port))) {
                    const ekey = `${event.dst_ip}:${event.dst_port}`;
                    d.lateralEdges.set(ekey, (d.lateralEdges.get(ekey)||0)+1);
                }
            }
        }
        if (event.type==='port') d.ports.set(event.port, now);
        if (event.type==='failed_auth') d.failedAuths.push(now);
        if (event.type==='request') { d.requests.push(now); if (event.path) { d.reqPaths=d.reqPaths||new Map(); d.reqPaths.set(event.path,now); if (d.reqPaths.size>2000) d.reqPaths.delete(d.reqPaths.keys().next().value); } }
        if (event.type==='udp_packet') d.udpPackets.push(now);
        if (event.type==='syn') d.synPackets.push(now);
        if (event.type==='ack') d.completedHandshakes.push(now);
        if (event.type==='ja3') d.ja3s.add(event.hash);
    }

    countRecent(arr,ms) { const c=Date.now()-ms; return (arr||[]).filter(t=>t>c).length; }
    recentPorts(portsMap,windowMs) { const c=Date.now()-windowMs; let n=0; for (const t of portsMap.values()) if (t>c) n++; return n; }

    analyze(ip) {
        const d = this.data.get(ip);
        if (!d) return { connRate:0, authFails:0, portCount:0, reqRate:0, udpRate:0, threats:[] };
        const now = Date.now();
        const connRate  = this.countRecent(d.connections,60000);
        const authFails = this.countRecent(d.failedAuths,300000);
        const portCount = this.recentPorts(d.ports,600000);  // 10-min window for port scan
        const reqRate   = this.countRecent(d.requests,10000);
        const udpRate   = this.countRecent(d.udpPackets,60000);
        const threats   = [];
        const PST = parseInt(process.env.PORT_SCAN_THRESHOLD)||5;
        const HST = parseInt(process.env.HORIZONTAL_SCAN_THRESHOLD)||10;
        const BFT = parseInt(process.env.BRUTE_FORCE_THRESHOLD)||20;

        // 1. Vertical port scan
        if (portCount > PST) {
            // Sequential port scan detection
            const sortedPorts = Array.from(d.ports.keys()).filter(p=>!isNaN(p)&&d.ports.get(p)>now-600000).map(Number).sort((a,b)=>a-b);
            let consecutive=0;
            for (let i=0;i<sortedPorts.length-1;i++) if (sortedPorts[i+1]===sortedPorts[i]+1) consecutive++;
            const type = sortedPorts.length>10&&consecutive/(sortedPorts.length-1)>0.6 ? 'sequential_scan' : 'port_scan';
            threats.push({ type, severity:'high', detail:`${portCount} ports (${consecutive} sequential)` });
        }

        // 2. Horizontal scan
        for (const [portStr, hostMap] of d.horizontal.entries()) {
            const recentHosts = Array.from(hostMap.values()).filter(ts=>ts>now-300000).length;
            if (recentHosts > HST) { threats.push({ type:'horizontal_scan', severity:'high', detail:`port ${portStr} → ${recentHosts} hosts` }); break; }
        }

        // 3. SYN scan ratio
        const syns = this.countRecent(d.synPackets,60000), acks = this.countRecent(d.completedHandshakes,60000);
        if (syns > (parseInt(process.env.SYN_SCAN_THRESHOLD)||80) && acks < syns*0.1)
            threats.push(portCount<=2 ? { type:'ddos_syn_flood', severity:'critical', detail:`${syns} SYNs/min to ${portCount} port(s), ${acks} completions` } : { type:'syn_scan', severity:'high', detail:`${syns} SYNs, ${acks} completions` });

        // 4. Brute force
        if (authFails > BFT)
            threats.push({ type:'brute_force', severity:'critical', detail:`${authFails} failed auths` });

        // 5. DDoS — EWMA Z-score + UDP flood + connection flood
        // BUG3 FIX: DDoS only for non-private IPs (already enforced by record() skipping private, but double-check)
        const z = d.lastZ||0, curRate = d.lastRate||0;
        if (z > 5 && curRate > (parseInt(process.env.DDOS_RATE_THRESHOLD)||500)) {
            threats.push({ type:'ddos', severity:'critical', detail:`rate ${curRate.toFixed(0)}/s z=${z.toFixed(2)}` });
        } else if (udpRate > (parseInt(process.env.DDOS_UDP_THRESHOLD)||1000) && portCount <= 2) {
            threats.push({ type:'ddos_udp_flood', severity:'critical', detail:`${udpRate} UDP/s` });
        } else if (connRate > (parseInt(process.env.DDOS_CONN_THRESHOLD)||500) && portCount <= 2 && authFails <= 5) {
            threats.push({ type:'ddos_conn_flood', severity:'critical', detail:`${connRate} conn/s` });
        }

        // 6a. Enumeration by distinct paths (wordlist scanners such as gobuster, dirb)
        const uniqPaths = d.reqPaths ? this.recentPorts(d.reqPaths,60000) : 0;
        if (uniqPaths > (parseInt(process.env.ENUM_UNIQ_PATHS)||30)) threats.push({ type:'enumeration', severity:'high', detail:`${uniqPaths} distinct paths/min` });
        // 6. Enumeration (HTTP)
        if (reqRate > (parseInt(process.env.ENUM_REQ_THRESHOLD)||100))
            threats.push({ type:'enumeration', severity:'high', detail:`${reqRate} req/10s` });

        // 7. C2 beaconing — low coefficient of variation in inter-arrival times
        for (const [destKey, timestamps] of d.beaconTs.entries()) {
            if (timestamps.length >= 6) {
                const intervals=[]; for (let i=1;i<timestamps.length;i++) intervals.push(timestamps[i]-timestamps[i-1]);
                const mean=intervals.reduce((a,b)=>a+b,0)/intervals.length;
                const variance=intervals.map(i=>Math.pow(i-mean,2)).reduce((a,b)=>a+b,0)/intervals.length;
                const cv=Math.sqrt(variance)/mean;
                if (cv<0.15 && mean>1000 && mean<3600000) {
                    threats.push({ type:'c2_beacon', severity:'critical', detail:`to ${destKey} every ${Math.round(mean/1000)}s CV=${cv.toFixed(2)}` });
                    break;
                }
            }
        }

        // 8. Lateral movement
        { const hosts=new Set(); for (const [edge,count] of d.lateralEdges.entries()) if (count>=2) hosts.add(edge.split(':')[0]);
          if (hosts.size>=(parseInt(process.env.LATERAL_HOSTS)||3)) threats.push({ type:'lateral_movement', severity:'high', detail:`sensitive ports on ${hosts.size} internal hosts` }); }

        return { connRate, authFails, portCount, reqRate, udpRate, threats };
    }

    cleanup() {
        const now = Date.now();
        for (const [ip, d] of this.data) {
            d.connections = d.connections.filter(t=>t>now-60000);
            d.failedAuths = d.failedAuths.filter(t=>t>now-300000);
            d.requests    = d.requests.filter(t=>t>now-10000);
            d.udpPackets  = d.udpPackets.filter(t=>t>now-60000);
            d.synPackets  = d.synPackets.filter(t=>t>now-60000);
            d.completedHandshakes = d.completedHandshakes.filter(t=>t>now-60000);
            for (const [p,ts] of d.ports.entries()) if (ts<now-600000) d.ports.delete(p);
            for (const [p,hm] of d.horizontal.entries()) {
                for (const [h,ts] of hm.entries()) if (ts<now-300000) hm.delete(h);
                if (hm.size===0) d.horizontal.delete(p);
            }
            for (const [k,ts] of d.beaconTs.entries()) {
                const f=ts.filter(t=>t>now-86400000);
                if (f.length===0) d.beaconTs.delete(k); else d.beaconTs.set(k,f);
            }
            if (d.connections.length===0&&d.failedAuths.length===0&&d.ports.size===0&&d.horizontal.size===0&&d.beaconTs.size===0) this.data.delete(ip);
        }
    }
    getAll() { return Array.from(this.data.keys()).map(ip=>({ip,...this.analyze(ip)})); }
}

// ── AI Threat Intelligence ────────────────────────────────────────────────────
class AIThreatIntelligence {
    constructor(groqAnalyzer) {
        this.threatDatabase = new Map(); this.ipReputation = new Map();
        this.groq = groqAnalyzer; this.abuseCache = new Map();
        this.maliciousJA3 = new Set((process.env.MALICIOUS_JA3||'').split(',').filter(Boolean));
        this.patterns = {
            port_scan:          {kw:['port scan','nmap','masscan','syn scan','portscan','xmas scan','fin scan','ack scan','stealth scan','zmap','nmaplowercheck','idle scan','window scan','connect scan','version detection','os detection'],sev:'high',conf:88,mitre:'T1046',kc:'reconnaissance'},
            network_scan:       {kw:['network scan','ping sweep','arp scan','netdiscover','fping','host is up','icmp echo','broadcast ping'],sev:'medium',conf:75,mitre:'T1046',kc:'reconnaissance'},
            vulnerability_scan: {kw:['nikto','nessus','openvas','wpscan','vulnerability scan','acunetix','nuclei','arachni','sslscan'],sev:'high',conf:82,mitre:'T1595',kc:'reconnaissance'},
            ssh_probe:          {kw:['unable to negotiate','no matching host key','kex_exchange','fssh_kex','protocol major versions differ','diffie-hellman-group','no matching cipher','bad protocol version'],sev:'medium',conf:80,mitre:'T1046',kc:'reconnaissance'},
            enumeration:        {kw:['gobuster','dirb','dirbuster','wfuzz','feroxbuster','enum4linux','snmpwalk','ldapsearch','dnsrecon','theharvester','sublist3r','amass'],sev:'medium',conf:75,mitre:'T1087',kc:'discovery'},
            brute_force:        {kw:['brute force','failed login','authentication failure','invalid password','failed password','invalid user','auth fail','hydra','medusa','thc-hydra','patator','ncrack','too many authentication failures','login attempt failed'],sev:'critical',conf:92,mitre:'T1110',kc:'credential_access'},
            password_spray:     {kw:['password spray','credential stuffing','multiple accounts'],sev:'critical',conf:88,mitre:'T1110.003',kc:'credential_access'},
            credential_dumping: {kw:['mimikatz','lsass','ntds.dit','kerberoasting','golden ticket','dcsync','procdump','hashdump'],sev:'critical',conf:96,mitre:'T1003',kc:'credential_access'},
            malware:            {kw:['malware','virus','trojan','ransomware','shellcode','backdoor','rootkit','dropper','exploit kit'],sev:'critical',conf:95,mitre:'T1204',kc:'execution'},
            ransomware:         {kw:['ransomware','encrypt files','.locked','.encrypted','lockbit','wannacry','ryuk','conti','revil','blackcat','clop'],sev:'critical',conf:98,mitre:'T1486',kc:'impact'},
            c2:                 {kw:['command and control','c2','beacon','cobalt strike','meterpreter','empire','covenant','reverse shell','callback','havoc','brute ratel','sliver','asyncrat'],sev:'critical',conf:94,mitre:'T1071',kc:'command_and_control'},
            powershell_attack:  {kw:['powershell -enc','encodedcommand','iex(','invoke-expression','downloadstring','invoke-mimikatz','amsi bypass','executionpolicy bypass','invoke-shellcode'],sev:'high',conf:90,mitre:'T1059.001',kc:'execution'},
            persistence:        {kw:['scheduled task','schtasks','startup folder','registry run key','runonce','service installed','autorun','launch agent','cron added','rc.local'],sev:'high',conf:85,mitre:'T1053',kc:'persistence'},
            privilege_escalation:{kw:['privilege escalation','uac bypass','token impersonation','getsystem','sudo exploit','setuid','kernel exploit','sudoers modified'],sev:'critical',conf:93,mitre:'T1068',kc:'privilege_escalation'},
            defense_evasion:    {kw:['disable antivirus','tamper protection','clear logs','wevtutil cl','log deletion','amsi bypass','etw bypass','obfuscation','process hollowing','dll injection','reflective loading','defender disabled'],sev:'critical',conf:92,mitre:'T1562',kc:'defense_evasion'},
            web_attack:         {kw:['sql injection','xss','union select','directory traversal','../','lfi_attempt','path_traversal','code_execution','cms_probe','eval(','base64_decode','cmd.exe','phpinfo','rfi attack','ssti','xxe','deserialization'],sev:'high',conf:92,mitre:'T1190',kc:'initial_access'},
            webshell:           {kw:['webshell','web shell','cmd.php','shell.asp','china chopper','weevely','c99 shell','r57 shell','upload shell'],sev:'critical',conf:95,mitre:'T1505.003',kc:'persistence'},
            ddos:               {kw:['udp flood','icmp flood','volumetric','pps limit','syn flood','ntp amplification','memcached amplification','ssdp amplification','slowloris','http flood','dos attack','connection exhaustion','layer 7 flood'],sev:'critical',conf:88,mitre:'T1498',kc:'impact'},
            dns_attack:         {kw:['dns spoofing','dns poisoning','dns tunnel','dns hijack','dns amplification','dns flood','dnscat','iodine tunnel'],sev:'critical',conf:92,mitre:'T1568',kc:'command_and_control'},
            dhcp_attack:        {kw:['dhcp starvation','dhcp rogue','dhcp flood','rogue dhcp'],sev:'critical',conf:90,mitre:'T1557',kc:'credential_access'},
            arp_attack:         {kw:['arp spoofing','arp poisoning','arp flood','gratuitous arp'],sev:'critical',conf:90,mitre:'T1557',kc:'credential_access'},
            lateral_movement:   {kw:['psexec','smbexec','pass the hash','pass the ticket','winrm','dcom','wmic','admin$ access','smb lateral'],sev:'high',conf:85,mitre:'T1021',kc:'lateral_movement'},
            exfiltration:       {kw:['exfil','data leak','data theft','bulk download','data staging','sensitive file transfer','large outbound'],sev:'critical',conf:88,mitre:'T1048',kc:'exfiltration'},
            crypto_miner:       {kw:['cryptominer','mining pool','xmrig','stratum+tcp','coin miner','unauthorized mining'],sev:'medium',conf:80,mitre:'T1496',kc:'impact'},
            cloud_attack:       {kw:['aws access key','iam privilege escalation','s3 bucket exposed','metadata service abuse','azure tenant','gcp service account','cloudtrail disabled'],sev:'critical',conf:91,mitre:'T1530',kc:'collection'},
        };
        this.excludedRanges = [ip=>/^fe80/i.test(ip), ip=>ip==='::1', ip=>ip.startsWith('127.'), ip=>{const o=parseInt(ip.split('.')[0]);return o>=224&&o<=239;}, ip=>/^ff/i.test(ip), ip=>ip.startsWith('0.')];
        const state = persistence.loadState();
        for (const [ip,rep] of (state.ipReputation||[])) this.ipReputation.set(ip,rep);
    }
    isExcluded(ip) { return !ip||this.excludedRanges.some(fn=>fn(ip)); }
    analyzePort(port) {
        const map={21:'FTP:medium',22:'SSH:high',23:'Telnet:critical',25:'SMTP:medium',53:'DNS:medium',67:'DHCP:medium',80:'HTTP:low',110:'POP3:medium',123:'NTP:medium',135:'MS-RPC:high',137:'NetBIOS:high',139:'NetBIOS-SSN:high',143:'IMAP:medium',161:'SNMP:medium',389:'LDAP:high',443:'HTTPS:low',445:'SMB:critical',636:'LDAPS:high',1433:'MSSQL:high',1521:'Oracle:high',3306:'MySQL:high',3389:'RDP:high',4444:'Metasploit:critical',5432:'PostgreSQL:high',5900:'VNC:high',6379:'Redis:high',8080:'HTTP-Alt:low',8443:'HTTPS-Alt:low',8888:'Jupyter:medium',9200:'Elasticsearch:high',27017:'MongoDB:high'};
        const e=map[port]; if (!e) return {service:'Unknown',risk:'low'};
        const [service,risk]=e.split(':'); return {service,risk};
    }
    calcRiskScore(a) {
        let s=({critical:45,high:30,medium:20,low:10,info:5}[a.severity]||5)+(a.confidence||50)*0.3;
        if (a.portRisk==='critical') s+=20; else if (a.portRisk==='high') s+=15; else if (a.portRisk==='medium') s+=8;
        if (a.type==='suspicious'&&(a.confidence||50)<70) s=Math.max(s-15,0);
        if (a.source_ip&&isPrivateIP(a.source_ip)) s=Math.max(0,s-5);
        return Math.min(100,Math.floor(s));
    }
    async checkIPReputation(ip) {
        if (this.isExcluded(ip)||isPrivateIP(ip)) return {malicious:false,confidence:100};
        if (this.ipReputation.has(ip)) { const r=this.ipReputation.get(ip); if (r.expires&&Date.now()>r.expires) this.ipReputation.delete(ip); else return r; }
        if (process.env.ABUSEIPDB_API_KEY&&!this.abuseCache.has(ip)) {
            try {
                const res=await axios.get('https://api.abuseipdb.com/api/v2/check',{headers:{Key:process.env.ABUSEIPDB_API_KEY,Accept:'application/json'},params:{ipAddress:ip,maxAgeInDays:90},timeout:5000});
                const d=res.data.data; this.abuseCache.set(ip,true);
                if (d.abuseConfidenceScore>50) { const rep={malicious:true,confidence:d.abuseConfidenceScore,reason:`AbuseIPDB: ${d.abuseConfidenceScore}% (${d.totalReports} reports, ${d.countryCode})`}; this.ipReputation.set(ip,rep); return rep; }
            } catch(e) { logger.warn(`AbuseIPDB ${ip}: ${e.message}`); }
        }
        return {malicious:false,confidence:60};
    }
    async analyzeThreat(threatData, forceGroq=false) {
        const source_ip=(threatData.source_ip||threatData.ip||threatData.src||'').trim();
        if (!source_ip) return {source_ip:'unknown',type:'unknown',severity:'info',risk_score:0,recommended_action:'monitor',reasoning:['No source IP'],groq:null};
        if (this.isExcluded(source_ip)) return {source_ip,type:'excluded',severity:'info',confidence:100,risk_score:0,recommended_action:'allow',reasoning:['Excluded'],groq:null};
        if (whitelist.has(source_ip)) return {source_ip,type:'whitelisted',severity:'info',confidence:100,risk_score:0,recommended_action:'allow',reasoning:['Whitelisted'],groq:null};
        const src_port=threatData.src_port||'unknown', dst_port=threatData.dst_port||threatData.port||'unknown';
        let a={timestamp:new Date().toISOString(),source_ip,ip_version:source_ip.includes(':')?'ipv6':'ipv4',type:'suspicious',severity:'low',confidence:50,portRisk:'low',risk_score:0,recommended_action:'monitor',reasoning:[],groq:null,mitre:null,kill_chain_stage:null,src_port,dst_port};
        const rawMsg=(threatData.message||'').toLowerCase(); let msg=rawMsg; try { msg=decodeURIComponent(rawMsg.replace(/\+/g,' ')); } catch {}
        const isHttp=/"(get|post|head|put|delete|options|patch)\s+\/\S*\s+http\/|request:\s*"(get|post|head|put|delete|options|patch)\s/i.test(rawMsg);
        const HTTP_TYPES=new Set(['enumeration','vulnerability_scan','web_attack']);
        const HTTP_PAYLOAD=['union select','<script','../','eval(','base64_decode','cmd.exe','phpinfo','sql injection',"' or ",'onerror=','javascript:','/etc/passwd','xp_cmdshell','sleep('];
        const kwHit=(m,kw)=>/^[a-z0-9]+$/.test(kw)&&kw.length<=6?new RegExp('(^|[^a-z0-9])'+kw+'([^a-z0-9]|$)').test(m):m.includes(kw);
        for (const [type,p] of Object.entries(this.patterns)) {
            if (isHttp&&!HTTP_TYPES.has(type)) continue;
            for (const kw of (isHttp&&type==='web_attack'?HTTP_PAYLOAD:p.kw)) {
                if (isHttp&&type!=='web_attack'?rawMsg.includes(kw):kwHit(msg,kw)) { a.type=type;a.severity=p.sev;a.confidence=p.conf;a.reasoning.push(`Pattern: "${kw}"`);a.mitre=p.mitre;a.kill_chain_stage=p.kc; break; }
            }
            if (a.type!=='suspicious') break;
        }
        const dp=parseInt(dst_port);
        if (dp&&!isNaN(dp)) { const pi=this.analyzePort(dp);a.portRisk=pi.risk;a.reasoning.push(`Port ${dp} (${pi.service}) — ${pi.risk}`);if(a.severity==='low'&&pi.risk!=='low')a.severity=pi.risk; }
        const rep=await this.checkIPReputation(source_ip);
        if (rep.malicious) { a.severity='critical';a.confidence=rep.confidence;a.reasoning.push(rep.reason); }
        if (threatData.action==='block'&&a.severity==='low') { a.severity='medium';a.reasoning.push('Blocked by pfSense'); }
        if (threatData.ja3&&this.maliciousJA3.has(threatData.ja3)) { a.severity='critical';a.confidence=95;a.reasoning.push(`Malicious JA3: ${threatData.ja3}`); }
        a.risk_score=this.calcRiskScore(a);
        a.recommended_action=this.determineAction(a);
        if (this.groq?.enabled&&(forceGroq||a.risk_score>=50)) {
            const gr=await this.groq.analyze({...threatData,source_ip,src_port,dst_port},a,forceGroq);
            if (gr) {
                a.groq=gr;
                const sevOrd={info:0,low:1,medium:2,high:3,critical:4};
                if (gr.groq_risk_score>a.risk_score) a.risk_score=Math.round((a.risk_score+gr.groq_risk_score)/2);
                if ((sevOrd[gr.groq_severity]||0)>(sevOrd[a.severity]||0)) { a.severity=gr.groq_severity;a.reasoning.push(`Groq: ${gr.reasoning}`); }
                if (gr.false_positive_likelihood==='high') { a.risk_score=Math.max(0,a.risk_score-20);a.reasoning.push('Groq: high FP, score reduced'); }
                if (gr.ttl_recommendation_minutes) a.groq_ttl=gr.ttl_recommendation_minutes;
                if (gr.mitre_tactic) { a.mitre=gr.mitre_technique||a.mitre; }
                if (gr.kill_chain_stage) a.kill_chain_stage=gr.kill_chain_stage;
                a.recommended_action=this.determineAction(a);
                metrics.inc('pfsense_groq_analyses_total');
            } else { a.groq_error=this.groq.lastError; }
        }
        this.updateThreatDB(source_ip,a);
        metrics.inc('pfsense_threats_total',{type:a.type,severity:a.severity});
        return a;
    }
    determineAction(a) { if(a.risk_score>=80)return'block_immediate';if(a.risk_score>=60)return'block_temporary';if(a.risk_score>=40)return'alert';return'monitor'; }
    updateThreatDB(ip,a) {
        const ex=this.threatDatabase.get(ip)||[];
        ex.push({timestamp:a.timestamp,severity:a.severity,type:a.type,risk_score:a.risk_score,mitre:a.mitre,kill_chain_stage:a.kill_chain_stage});
        if (ex.length>100) ex.shift(); this.threatDatabase.set(ip,ex);
        if (a.severity==='critical'&&a.risk_score>80) this.ipReputation.set(ip,{malicious:true,confidence:a.confidence,reason:'Multiple high-risk events',last_seen:a.timestamp,expires:Date.now()+(parseInt(process.env.REP_TTL_MIN)||1440)*60000});
    }
    getThreatStatistics() {
        const all=Array.from(this.threatDatabase.values()).flat(),byType={},bySev={};
        all.forEach(t=>{byType[t.type]=(byType[t.type]||0)+1;bySev[t.severity]=(bySev[t.severity]||0)+1;});
        let v4=0,v6=0; for (const ip of this.threatDatabase.keys()) ip.includes(':')?v6++:v4++;
        return {total_ips_tracked:this.threatDatabase.size,malicious_ips:this.ipReputation.size,threats_by_type:byType,threats_by_severity:bySev,total_events:all.length,ipv4_ips:v4,ipv6_ips:v6};
    }
    persistState() { const s=persistence.loadState();s.ipReputation=Array.from(this.ipReputation.entries());persistence.saveState(s); }
}

// ── Automated Response Engine ─────────────────────────────────────────────────
class AutomatedResponseEngine {
    constructor(pfClient) {
        this.pfSense=pfClient; this.blockedIPs=new Map();
        const state=persistence.loadState();
        for (const e of (state.blockedIPs||[])) if (e.expiresAt===0||new Date(e.expiresAt)>new Date()) { this.blockedIPs.set(e.ip,e); logger.info(`Restored block: ${e.ip}`); }
    }
    async executeBlock(ip,analysis) {
        if (whitelist.has(ip)) { logger.warn(`Refusing block on whitelisted: ${ip}`); return null; }
        if (this.blockedIPs.has(ip)) return this.blockedIPs.get(ip);
        const ttl=analysis.groq_ttl||(analysis.risk_score>=90?1440:analysis.risk_score>=80?480:60);
        try {
            const r=await this.pfSense.blockIP(ip,ttl,`AI:${analysis.type}|score:${analysis.risk_score}`);
            const entry={ip,ruleId:r.ruleId,ruleIds:r.ruleIds,expiresAt:r.expiresAt.getTime(),reason:`AI:${analysis.type}|score:${analysis.risk_score}`,analysis,ttlMinutes:ttl,simulated:r.simulated,interfaces:r.interfaces,blockedAt:Date.now()};
            this.blockedIPs.set(ip,entry); this.persistBlocks(); metrics.inc('pfsense_blocks_total',{type:analysis.type});
            logger.info(`[AutoResponse] ${r.simulated?'[SIM] ':''}Blocked ${ip} for ${ttl}min`);
            return entry;
        } catch(e) { logger.error(`Block ${ip}: ${e.message}`); return null; }
    }
    async manualBlock(ip,ttlMinutes,reason) {
        if (whitelist.has(ip)) return {error:`Cannot block whitelisted: ${ip}`};
        if (this.blockedIPs.has(ip)) return {alreadyBlocked:true,entry:this.blockedIPs.get(ip)};
        const r=await this.pfSense.blockIP(ip,ttlMinutes||60,reason||'Manual block');
        const entry={ip,ruleId:r.ruleId,ruleIds:r.ruleIds,expiresAt:r.expiresAt.getTime(),reason:reason||'Manual block',analysis:null,ttlMinutes,simulated:r.simulated,interfaces:r.interfaces,blockedAt:Date.now()};
        this.blockedIPs.set(ip,entry); this.persistBlocks(); metrics.inc('pfsense_manual_blocks_total'); return entry;
    }
    async unblockIP(ip) {
        const entry=this.blockedIPs.get(ip); if (!entry) return false;
        await this.pfSense.unblockIP(entry.ruleIds||(entry.ruleId?[entry.ruleId]:[]));
        this.blockedIPs.delete(ip); this.persistBlocks(); logger.info(`Unblocked: ${ip}`); return true;
    }
    cleanupLocal() { const now=Date.now(); for (const [ip,e] of this.blockedIPs) if (e.expiresAt!==0&&e.expiresAt<now) this.blockedIPs.delete(ip); this.persistBlocks(); }
    getActiveBlocks() {
        return Array.from(this.blockedIPs.entries()).map(([ip,e])=>({
            ip, ruleId:e.ruleId, ruleIds:e.ruleIds,
            ipVersion:ip.includes(':')?'ipv6':'ipv4',
            expiresAt:e.expiresAt===0?'permanent':new Date(e.expiresAt).toISOString(),
            reason:e.reason, riskScore:e.analysis?.risk_score||null, threatType:e.analysis?.type||'manual',
            ttlMinutes:e.ttlMinutes, simulated:e.simulated||false, interfaces:e.interfaces||[],
            blockedAt:new Date(e.blockedAt||0).toISOString(),
            timeRemaining:e.expiresAt===0?'permanent':`${Math.max(0,Math.round((e.expiresAt-Date.now())/60000))}m`
        }));
    }
    persistBlocks() { const s=persistence.loadState();s.blockedIPs=Array.from(this.blockedIPs.values());persistence.saveState(s); }
    isBlocked(ip) { if (!ip) return false; return this.blockedIPs.has(ip)||this.blockedIPs.has(ip.replace(/^::ffff:/i,'')); }
}

// ── Notifications ─────────────────────────────────────────────────────────────
class NotificationEngine {
    constructor() {
        this.alertHistory=[];this.alertCooldown=new Map();
        this.emailEnabled=this.slackEnabled=this.telegramEnabled=this.webhookEnabled=false;
        this.setupChannels();
        this.alertHistory=persistence.loadState().alertHistory||[];
    }
    setupChannels() {
        if (process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS) { this.emailTransporter=nodemailer.createTransport({host:process.env.SMTP_HOST,port:parseInt(process.env.SMTP_PORT)||587,secure:process.env.SMTP_SECURE==='true',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});this.emailRecipients=(process.env.ALERT_EMAIL||'').split(',').map(e=>e.trim()).filter(Boolean);this.emailEnabled=true;logger.info('✅ Email'); }
        if (process.env.SLACK_WEBHOOK_URL) { this.slackWebhookUrl=process.env.SLACK_WEBHOOK_URL;this.slackEnabled=true;logger.info('✅ Slack'); }
        if (process.env.TELEGRAM_BOT_TOKEN&&process.env.TELEGRAM_CHAT_ID) { this.telegramBotToken=process.env.TELEGRAM_BOT_TOKEN;this.telegramChatId=process.env.TELEGRAM_CHAT_ID;this.telegramEnabled=true;logger.info('✅ Telegram'); }
        if (process.env.WEBHOOK_URL) { this.webhookUrl=process.env.WEBHOOK_URL;this.webhookEnabled=true;logger.info('✅ Webhook'); }
    }
    shouldThrottle(a) { const key=`${a.source_ip||'?'}_${a.type||'?'}`;const last=this.alertCooldown.get(key),cd=(parseInt(process.env.ALERT_COOLDOWN_SECONDS)||300)*1000;if(last&&(Date.now()-last)<cd)return true;this.alertCooldown.set(key,Date.now());return false; }
    async sendAlert(alert) {
        if (this.shouldThrottle(alert)) return false;
        const e={...alert,id:Date.now(),timestamp:alert.timestamp||new Date().toISOString(),source_ip:alert.source_ip||'unknown',risk_score:Math.round((alert.risk_score||0)*100)/100,display_severity:(alert.severity||'info').toUpperCase()};
        this.alertHistory.unshift(e);if(this.alertHistory.length>500)this.alertHistory.pop();
        this.persistAlerts();metrics.inc('pfsense_alerts_total',{severity:e.severity||'unknown'});
        logger.info(`🔔 [${e.display_severity}] ${e.type} ${e.source_ip} ${e.src_port||'?'}→${e.dst_port||'?'} score:${e.risk_score}`);
        const sevOrd={info:0,low:1,medium:2,high:3,critical:4},min=process.env.MIN_ALERT_SEVERITY||'high';
        if ((sevOrd[alert.severity]||0)<(sevOrd[min]||3)) return true;
        await Promise.allSettled([this.emailEnabled?this.sendEmail(e):null,this.slackEnabled?this.sendSlack(e):null,this.telegramEnabled?this.sendTelegram(e):null,this.webhookEnabled?this.sendWebhook(e):null].filter(Boolean));
        return true;
    }
    async sendEmail(a) {
        const c={critical:'#ef4444',high:'#f97316',medium:'#eab308',low:'#22c55e'}[a.severity]||'#64748b';
        try { await this.emailTransporter.sendMail({from:process.env.SMTP_FROM||process.env.SMTP_USER,to:this.emailRecipients.join(', '),subject:`[${a.display_severity}] ${a.type} from ${a.source_ip}:${a.src_port||'?'} → ${a.dst_port||'?'} (Risk:${a.risk_score})`,html:`<html><body style="font-family:Arial;background:#0f172a;color:#e2e8f0;padding:20px"><div style="max-width:600px;margin:0 auto;background:#1e293b;border-radius:10px;border-left:4px solid ${c}"><div style="padding:14px;background:${c}20"><h2 style="margin:0;color:${c}">🚨 ${a.display_severity} — ${a.type}</h2></div><div style="padding:16px;font-family:monospace;font-size:12px"><table style="width:100%;border-collapse:collapse"><tr><td style="padding:4px 8px;color:#94a3b8">IP</td><td style="padding:4px 8px;color:#38bdf8">${a.source_ip}</td></tr><tr><td style="padding:4px 8px;color:#94a3b8">Ports</td><td style="padding:4px 8px">${a.src_port||'?'} → ${a.dst_port||'?'}</td></tr><tr><td style="padding:4px 8px;color:#94a3b8">Risk</td><td style="padding:4px 8px;color:${c};font-size:18px;font-weight:bold">${a.risk_score}/100</td></tr><tr><td style="padding:4px 8px;color:#94a3b8">MITRE</td><td style="padding:4px 8px">${a.analysis?.mitre||'N/A'}</td></tr><tr><td style="padding:4px 8px;color:#94a3b8">Kill Chain</td><td style="padding:4px 8px">${a.analysis?.kill_chain_stage||'N/A'}</td></tr><tr><td style="padding:4px 8px;color:#94a3b8">Action</td><td style="padding:4px 8px;color:#4ade80">${a.action_taken||'monitor'}</td></tr>${a.groq?`<tr><td style="padding:4px 8px;color:#94a3b8">Groq</td><td style="padding:4px 8px">${a.groq.attack_category} — ${a.groq.reasoning}</td></tr>`:''}</table></div></div></body></html>`}); }
        catch(e) { logger.error(`Email: ${e.message}`); }
    }
    async sendSlack(a) {
        try { await axios.post(this.slackWebhookUrl,{text:`*[${a.display_severity}]* ${a.type} | ${a.source_ip}:${a.src_port||'?'}→${a.dst_port||'?'} | Risk:${a.risk_score}`,attachments:[{color:{critical:'danger',high:'warning',medium:'#eab308',low:'good'}[a.severity]||'#808080',fields:[{title:'IP',value:a.source_ip,short:true},{title:'Ports',value:`${a.src_port||'?'}→${a.dst_port||'?'}`,short:true},{title:'MITRE',value:a.analysis?.mitre||'N/A',short:true},{title:'Kill Chain',value:a.analysis?.kill_chain_stage||'N/A',short:true}],footer:'pfSense AI v5.7'}]}); }
        catch(e) { logger.error(`Slack: ${e.message}`); }
    }
    async sendTelegram(a) {
        const em={critical:'🔴',high:'🟠',medium:'🟡',low:'🔵',info:'⚪'};
        try { await axios.post(`https://api.telegram.org/bot${this.telegramBotToken}/sendMessage`,{chat_id:this.telegramChatId,text:`${em[a.severity]||'⚪'} *${a.display_severity}*\n*Type:* ${a.type}\n*IP:* \`${a.source_ip}\`\n*Ports:* ${a.src_port||'?'}→${a.dst_port||'?'}\n*Score:* ${a.risk_score}/100\n*Action:* ${a.action_taken||'monitor'}`,parse_mode:'Markdown'}); }
        catch(e) { logger.error(`Telegram: ${e.message}`); }
    }
    async sendWebhook(a) { try { await axios.post(this.webhookUrl,{...a,source:'pfSense-AI-v5.7'},{headers:{'Content-Type':'application/json'},timeout:5000}); } catch(e) { logger.error(`Webhook: ${e.message}`); } }
    getAlertHistory(limit=100) { return this.alertHistory.slice(0,limit); }
    persistAlerts() { const s=persistence.loadState();s.alertHistory=this.alertHistory.slice(0,200);persistence.saveState(s); }
    async testNotification() { this.alertCooldown.clear();await this.sendAlert({severity:'high',type:'test_alert',source_ip:'192.168.99.99',ip_version:'ipv4',risk_score:85,action_taken:'none',src_port:'12345',dst_port:'22',category:'test'});return {success:true}; }
}

// ── Threat Detection Engine ───────────────────────────────────────────────────
class ThreatDetectionEngine {
    constructor(pfClient,aiIntel,notifier,autoResponse,rateTracker) {
        this.pfSense=pfClient;this.aiIntel=aiIntel;this.notifier=notifier;
        this.autoResponse=autoResponse;this.rateTracker=rateTracker;this.recentThreats=[];
        this.webServerIPs=new Set((process.env.WEBSERVER_IPS||'').split(',').filter(Boolean));
    }
    async analyzeLog(logEntry) {
        const {src,action,proto,port,src_port,dst_port,message,type:logType,category,iface,tcp_flags,rule_description,dst,ja3}=logEntry;
        if (!src||src==='unknown') return null;
        if (whitelist.has(src)) return {source_ip:src,type:'whitelisted',severity:'info',risk_score:0,recommended_action:'allow',reasoning:['Whitelisted'],src_port:src_port||'unknown',dst_port:dst_port||port||'unknown'};

        if (!isPrivateIP(src) || process.env.BEHAV_PRIVATE!=='false') {
            this.rateTracker.record(src,{type:'connection',dst_ip:dst,dst_port:dst_port||port});
            if (port&&port!=='unknown'&&!isNaN(parseInt(port))) this.rateTracker.record(src,{type:'port',port:parseInt(port)});
            if (dst_port&&dst_port!=='unknown'&&!isNaN(parseInt(dst_port))) this.rateTracker.record(src,{type:'port',port:parseInt(dst_port)});
            if (logType==='brute_force'||logType==='ssh_probe'||(message||'').match(/failed|invalid user|authentication failure/i)) this.rateTracker.record(src,{type:'failed_auth'});
            if (logType==='web'||(message||'').match(/"(get|post|head|put|delete|options|patch) |http\/1|http\/2/i)) { const pm=(message||'').match(/"?(?:get|post|head|put|delete|options|patch)\s+(\S+)/i); this.rateTracker.record(src,{type:'request',path:pm?pm[1].split('?')[0]:null}); }
            if (proto==='udp') this.rateTracker.record(src,{type:'udp_packet'});
            if (tcp_flags) {
                const fl=tcp_flags.toUpperCase();
                if ((fl==='S'||fl==='SYN'||fl.includes('S')&&!fl.includes('A'))&&!fl.includes('RST')) this.rateTracker.record(src,{type:'syn'});
                if (fl.includes('A')||fl.includes('R')) this.rateTracker.record(src,{type:'ack'});
            }
            if (ja3) this.rateTracker.record(src,{type:'ja3',hash:ja3});
        }

        const behav = (isPrivateIP(src) && process.env.BEHAV_PRIVATE==='false') ? {connRate:0,authFails:0,portCount:0,reqRate:0,udpRate:0,threats:[]} : this.rateTracker.analyze(src);
        let overrideType, overrideSev;

        if (behav.threats.length>0) {
            const bThreat=behav.threats[0];
            const blockingTypes=['port_scan','network_scan','brute_force','ssh_probe','enumeration','vulnerability_scan','web_attack','sequential_scan','horizontal_scan','syn_scan'];
            const alreadySpecific=blockingTypes.includes(logType);
            // BUG3 FIX: never let DDoS override scan types or other specific detections
            const isDDoSOverridingSpecific=bThreat.type.startsWith('ddos')&&(alreadySpecific||['port_scan','web_attack','enumeration'].includes(logType));
            if (!isDDoSOverridingSpecific&&(!alreadySpecific||(bThreat.type==='brute_force'&&logType==='ssh_probe'))) {
                overrideType=bThreat.type; overrideSev=bThreat.severity;
                logger.warn(`[Behavioral] ${src} → ${bThreat.type} (${bThreat.detail}) [was: ${logType}]`);
            } else {
                logger.debug(`[Behavioral] ${src} — keeping ${logType} over ${bThreat.type}`);
            }
        }

        const analysis=await this.aiIntel.analyzeThreat({
            source_ip:src, type:overrideType||logType||'unknown',
            message:message||`${action} ${proto} ${src}:${src_port||'?'} → ${dst||'?'}:${dst_port||port||'?'}`,
            protocol:proto, port:dst_port||port, src_port:src_port||'unknown', dst_port:dst_port||port||'unknown',
            action, category:category||'unknown', iface, tcp_flags, rule_description, ja3
        });

        if (analysis.type==='brute_force'&&overrideType!=='brute_force'&&analysis.risk_score>59) {
            analysis.risk_score=59; analysis.recommended_action='alert'; analysis.reasoning.push('Single auth-failure line: capped at alert tier until the rate tracker confirms brute force');
        }
        if (overrideSev==='high'&&!['whitelisted','excluded'].includes(analysis.type)) {
            const floor=parseInt(process.env.BEHAV_HIGH_FLOOR)||60;
            if (analysis.risk_score<floor) { analysis.risk_score=floor; analysis.recommended_action=floor>=80?'block_immediate':floor>=60?'block_temporary':'alert'; analysis.reasoning.push(`Behavioral finding: ${overrideType} (score floor ${floor})`); }
            if (analysis.type==='suspicious') { analysis.type=overrideType; analysis.severity='high'; analysis.reasoning.push(`Reclassified from suspicious: ${overrideType}`); }
        }
        if (overrideSev==='critical'&&analysis.severity!=='critical'&&!['whitelisted','excluded'].includes(analysis.type)) {
            analysis.severity='critical';analysis.type=overrideType;
            analysis.risk_score=Math.max(analysis.risk_score,80);
            analysis.recommended_action='block_immediate';
            analysis.reasoning.push(`Behavioral override: ${overrideType}`);
        }

        this.recentThreats.unshift(analysis); if (this.recentThreats.length>200) this.recentThreats.pop();

        let actionTaken='monitor';
        if (analysis.type!=='whitelisted'&&analysis.recommended_action.includes('block')&&action!=='pass') {
            const entry=await this.autoResponse.executeBlock(src,analysis);
            if (entry&&!entry.error) actionTaken=`blocked_${entry.ttlMinutes}min${entry.simulated?'_sim':''}`;
        }

        if (analysis.severity==='critical'||analysis.severity==='high') {
            await this.notifier.sendAlert({severity:analysis.severity,type:analysis.type,source_ip:src,ip_version:analysis.ip_version,risk_score:analysis.risk_score,description:analysis.reasoning.join(' | '),action_taken:actionTaken,analysis,groq:analysis.groq,src_port:src_port||analysis.src_port||'unknown',dst_port:dst_port||port||analysis.dst_port||'unknown',category:category||'unknown'});
        }

        metrics.set('pfsense_blocked_ips_gauge',{},this.autoResponse.getActiveBlocks().length);
        return {...analysis,action_taken:actionTaken,src_port:src_port||analysis.src_port||'unknown',dst_port:dst_port||port||analysis.dst_port||'unknown',category:category||'unknown'};
    }
    getStatistics() {
        const bySev={};this.recentThreats.forEach(t=>{bySev[t.severity]=(bySev[t.severity]||0)+1;});
        const byVer={ipv4:0,ipv6:0};this.recentThreats.forEach(t=>{if(t.ip_version)byVer[t.ip_version]++;});
        return {recent_threats:this.recentThreats.slice(0,50),threats_by_severity:bySev,threats_by_ip_version:byVer,top_attackers:this.rateTracker.getAll().filter(r=>r.threats?.length>0).sort((a,b)=>b.connRate-a.connRate).slice(0,10),ai_statistics:this.aiIntel.getThreatStatistics()};
    }
}

// ── NetFlow v5 parser ─────────────────────────────────────────────────────────
function parseNetFlowV5(msg) {
    if (msg.length<24) return null;
    const h={version:msg.readUInt16BE(0),count:msg.readUInt16BE(2),sys_uptime:msg.readUInt32BE(4),unix_secs:msg.readUInt32BE(8)};
    if (h.version!==5) return null;
    const records=[];let offset=24;
    const protoName=n=>({1:'icmp',6:'tcp',17:'udp',47:'gre',50:'esp',58:'icmpv6'}[n]||`proto${n}`);
    for (let i=0;i<h.count&&offset+48<=msg.length;i++) {
        const src=[msg.readUInt8(offset),msg.readUInt8(offset+1),msg.readUInt8(offset+2),msg.readUInt8(offset+3)].join('.');
        const dst=[msg.readUInt8(offset+4),msg.readUInt8(offset+5),msg.readUInt8(offset+6),msg.readUInt8(offset+7)].join('.');
        records.push({src,dst,src_port:msg.readUInt16BE(offset+32),dst_port:msg.readUInt16BE(offset+34),proto:protoName(msg.readUInt8(offset+38)),tcp_flags:msg.readUInt8(offset+40),packets:msg.readUInt32BE(offset+16),bytes:msg.readUInt32BE(offset+20),first:new Date((h.unix_secs-(h.sys_uptime-msg.readUInt32BE(offset+8))/1000)*1000),last:new Date((h.unix_secs-(h.sys_uptime-msg.readUInt32BE(offset+12))/1000)*1000)});
        offset+=48;
    }
    return {header:h,records};
}

// ── Circular buffer ───────────────────────────────────────────────────────────
class CircularBuffer {
    constructor(max) { this.max=max; this.buf=[]; }
    push(item) { this.buf.unshift(item); if (this.buf.length>this.max) this.buf.pop(); }
    get(limit) { return limit?this.buf.slice(0,limit):this.buf; }
    find(fn) { return this.buf.find(fn); }
    filter(fn) { return this.buf.filter(fn); }
    get length() { return this.buf.length; }
}
const systemLogs = new CircularBuffer(10000);
const flows      = new CircularBuffer(5000);

// ── Syslog parser ─────────────────────────────────────────────────────────────
function parseSyslogSimple(raw, senderIP) {
    let body=raw.replace(/^<\d+>/,'').trim();
    body=body.replace(/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\s+/,'');
    body=body.replace(/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+/,'');
    const hm=body.match(/^(\S+)\s+(\S+?)(?:\[\d+\])?\s*:\s*([\s\S]*)$/);
    let process_='unknown',logBody=body;
    if (hm) { process_=hm[2]; logBody=hm[3]; }
    const entry={id:Date.now(),src:'unknown',dst:'unknown',src_port:'unknown',dst_port:'unknown',port:'unknown',action:'unknown',proto:'unknown',iface:'unknown',severity:'info',type:'system',category:'system',ip_version:'ipv4',message:logBody.substring(0,300),source_log_host:senderIP,timestamp:new Date().toISOString(),raw:raw.substring(0,600),tcp_flags:null,process_};
    // Extract IPs
    const ipv4Re=/\b((?:\d{1,3}\.){3}\d{1,3})\b/g; let m;
    const ips=[]; while ((m=ipv4Re.exec(raw))!==null) { if (m[1].split('.').every(o=>parseInt(o)<=255)) ips.push(m[1]); }
    const fromM=raw.match(/from\s+([\d.a-fA-F:]+)(?:\s+port\s+(\d+))?/i);
    if (fromM) { entry.src=fromM[1]; if (fromM[2]) entry.src_port=fromM[2]; }
    else if (ips.length>0) entry.src=ips[0];
    // Ports from raw
    const rawPorts=extractPortsFromRaw(raw);
    if (entry.src_port==='unknown'&&rawPorts.src_port!=='unknown') entry.src_port=rawPorts.src_port;
    if (rawPorts.dst_port!=='unknown') entry.dst_port=rawPorts.dst_port;
    const isFL=/^filterlog/.test(rawPorts.method||'');
    if (isFL) { entry.src=rawPorts.src_ip||entry.src; entry.dst=rawPorts.dst_ip||entry.dst; entry.src_port=rawPorts.src_port; }
    if (entry.dst_port==='unknown'&&process_==='sshd') entry.dst_port='22';
    entry.port=entry.dst_port;
    // Protocol
    const lower=raw.toLowerCase();
    if (/\btcp\b/.test(lower)) entry.proto='tcp'; else if (/\budp\b/.test(lower)) entry.proto='udp'; else if (/\bicmp\b/.test(lower)) entry.proto='icmp';
    // Action
    if (/\b(block|blocked|denied|drop)\b/i.test(lower)) { entry.action='block'; entry.severity='high'; }
    else if (/\b(pass|allowed)\b/i.test(lower)) entry.action='pass';
    // TCP flags
    const flagsM=raw.match(/flags\s+\[([^\]]+)\]/i);
    if (flagsM) entry.tcp_flags=flagsM[1].toUpperCase(); else if (isFL&&rawPorts.flags) entry.tcp_flags=rawPorts.flags.toUpperCase();
    entry.ip_version=entry.src!=='unknown'&&entry.src.includes(':')?'ipv6':'ipv4';
    return entry;
}

// ── Bootstrap ─────────────────────────────────────────────────────────────────
const groq        = new GroqAnalyzer();
const pfClient    = new pfSenseClient(process.env.PFSENSE_URL||'https://192.168.1.1', process.env.PFSENSE_API_KEY||'');
const aiIntel     = new AIThreatIntelligence(groq);
const notifier    = new NotificationEngine();
const rateTracker = new RateTracker();
const autoResp    = new AutomatedResponseEngine(pfClient);
const threatEng   = new ThreatDetectionEngine(pfClient, aiIntel, notifier, autoResp, rateTracker);
const netDisc     = new NetworkDiscovery((process.env.SCAN_RANGE||'192.168.1.0/24').split(','), process.env.USE_NMAP!=='false');

const app = express(); ws(app);
app.use(express.json({limit:'2mb'}));
app.use(express.urlencoded({extended:true}));

// App-layer block middleware (private IPs always pass)
app.use((req,res,next)=>{
    const clientIP=(req.headers['x-forwarded-for']?.split(',')[0]?.trim()||req.headers['x-real-ip']||req.socket?.remoteAddress||'').replace(/^::ffff:/i,'');
    if (!clientIP) return next();
    if (whitelist.has(clientIP)||isPrivateIP(clientIP)) return next();
    if (req.path.startsWith('/api/')||req.path==='/'||req.path.match(/\.(js|css|ico|png|svg|html|woff2?)$/)) return next();
    if (autoResp.isBlocked(clientIP)) {
        logger.warn(`[APP-BLOCK] ${clientIP} → ${req.method} ${req.path}`);
        metrics.inc('pfsense_app_layer_blocks_total');
        return res.status(403).json({error:'Forbidden',blocked:true,ip:clientIP,timestamp:new Date().toISOString()});
    }
    next();
});

app.use(express.static(path.join(__dirname,'../public')));
app.use((req,res,next)=>{res.header('Access-Control-Allow-Origin','*');res.header('Access-Control-Allow-Headers','Content-Type,Authorization,X-API-Key');res.header('Access-Control-Allow-Methods','GET,POST,PUT,DELETE,OPTIONS');if(req.method==='OPTIONS')return res.sendStatus(200);next();});

const wsClients = new Set();
app.ws('/api/live',(conn)=>{wsClients.add(conn);conn.on('close',()=>wsClients.delete(conn));conn.send(JSON.stringify({type:'connected',timestamp:new Date(),version:'5.7.0'}));});
function broadcast(msg){const p=JSON.stringify(msg);wsClients.forEach(c=>{if(c.readyState===1)try{c.send(p);}catch{}});}

// ── Routes ────────────────────────────────────────────────────────────────────
app.get('/api/health',async(req,res)=>{
    const pfOk=await pfClient.testConnection(),blocks=autoResp.getActiveBlocks();
    res.json({status:'healthy',version:'5.7.0',timestamp:new Date(),pfsense:{...pfClient.getStatus(),connected:pfOk},services:{ai:true,groq:groq.enabled,groq_model:groq.model,groq_last_error:groq.lastError,notifications:{email:notifier.emailEnabled,slack:notifier.slackEnabled,telegram:notifier.telegramEnabled,webhook:notifier.webhookEnabled}},stats:{blocked_ips:blocks.length,tracked_ips:rateTracker.data.size,alert_count:notifier.alertHistory.length,log_count:systemLogs.length,flow_count:flows.length,whitelist_size:whitelist.entries.size,circuit_breaker_open:pfClient._circuitOpen}});
});

app.post('/api/logs/receive',async(req,res)=>{
    try {
        const d=req.body;
        const src=d.src||d.source||'unknown';
        const src_port=d.src_port||d.sport||d.source_port||'unknown';
        const dst_port=d.dst_port||d.dport||d.destination_port||d.port||'unknown';
        const logEntry={id:Date.now(),timestamp:d.timestamp||new Date().toISOString(),src,dst:d.dst||'unknown',action:d.action||'unknown',proto:d.proto||'unknown',port:dst_port,src_port,dst_port,iface:d.iface||'unknown',type:d.type||'unknown',category:d.category||'system',severity:d.severity||(d.action==='block'?'high':'info'),ip_version:d.ip_version||(src.includes(':')?'ipv6':'ipv4'),message:d.message||`${d.action||''} ${d.proto||''} ${src}:${src_port} → ${d.dst||'?'}:${dst_port}`,service:d.service||portSvc(dst_port)||null,rule_description:d.rule_description||null,rule:d.rule||null,direction:d.direction||null,tcp_flags:d.tcp_flags||null,ja3:d.ja3||null,source_log_host:d.source_log_host||src,process_:d.process_||null,raw:d.raw||JSON.stringify(d).substring(0,600)};
        systemLogs.push(logEntry);
        metrics.inc('pfsense_logs_received_total',{proto:logEntry.proto,action:logEntry.action,category:logEntry.category});
        const analysis=await threatEng.analyzeLog(logEntry);
        broadcast({type:'log_analyzed',log:logEntry,analysis,timestamp:new Date()});
        res.json({success:true,log_id:logEntry.id,analysis});
    } catch(e){logger.error(`Log: ${e.message}`);res.status(500).json({error:e.message});}
});

app.get('/api/logs',(req,res)=>{
    const limit=Math.min(parseInt(req.query.limit)||100,1000);
    let logs=systemLogs.get(10000);
    if (req.query.severity) logs=logs.filter(l=>l.severity===req.query.severity);
    if (req.query.proto) logs=logs.filter(l=>l.proto===req.query.proto);
    if (req.query.ip_version) logs=logs.filter(l=>l.ip_version===req.query.ip_version.toLowerCase());
    if (req.query.action) logs=logs.filter(l=>l.action===req.query.action);
    if (req.query.category) logs=logs.filter(l=>l.category===req.query.category);
    if (req.query.type) logs=logs.filter(l=>l.type===req.query.type);
    if (req.query.src) logs=logs.filter(l=>l.src?.includes(req.query.src));
    if (req.query.iface) logs=logs.filter(l=>l.iface===req.query.iface);
    res.json({logs:logs.slice(0,limit),total:systemLogs.length,ipv4_count:systemLogs.filter(l=>l.ip_version==='ipv4').length,ipv6_count:systemLogs.filter(l=>l.ip_version==='ipv6').length});
});
app.get('/api/logs/:id',(req,res)=>{const id=parseInt(req.params.id);const log=systemLogs.find(l=>l.id===id);if(!log)return res.status(404).json({error:'Not found'});res.json({...log,raw_ports:extractPortsFromRaw(log.raw||'')});});
app.get('/api/alerts',(req,res)=>res.json({alerts:notifier.getAlertHistory(parseInt(req.query.limit)||200),total:notifier.alertHistory.length}));
app.get('/api/threats/stats',(req,res)=>res.json(threatEng.getStatistics()));
app.post('/api/ai/analyze',async(req,res)=>{
    try { const body={...req.body,source_ip:req.body.source_ip||req.body.ip||req.body.src||'',src_port:req.body.src_port||req.body.sport||'unknown',dst_port:req.body.dst_port||req.body.port||'unknown',port:req.body.dst_port||req.body.port||'unknown'}; const result=await aiIntel.analyzeThreat(body,true); res.json(result); }
    catch(e){logger.error(`AI analyze: ${e.message}`);res.status(500).json({error:e.message});}
});
app.get('/api/ai/stats',(req,res)=>res.json(aiIntel.getThreatStatistics()));
app.get('/api/groq/stats',(req,res)=>res.json({enabled:groq.enabled,model:groq.model,cached:groq.cache.size,api_key_set:!!process.env.GROQ_API_KEY,last_error:groq.lastError}));
app.get('/api/blocks',(req,res)=>{const b=autoResp.getActiveBlocks();res.json({blocks:b,total:b.length});});
app.post('/api/blocks',async(req,res)=>{
    try{const{ip,ttl_minutes,reason}=req.body;if(!ip)return res.status(400).json({error:'ip required'});const entry=await autoResp.manualBlock(ip,ttl_minutes||60,reason);if(entry.error)return res.status(400).json(entry);broadcast({type:'ip_blocked',ip,reason,timestamp:new Date()});res.json({success:true,entry});}
    catch(e){res.status(500).json({error:e.message});}
});
app.delete('/api/blocks/:ip',async(req,res)=>{try{const ip=decodeURIComponent(req.params.ip);const ok=await autoResp.unblockIP(ip);if(ok)broadcast({type:'ip_unblocked',ip,timestamp:new Date()});res.json({success:ok});}catch(e){res.status(500).json({error:e.message});}});
app.get('/api/whitelist',(req,res)=>res.json({whitelist:whitelist.listRich(),count:whitelist.entries.size}));
app.post('/api/whitelist',async(req,res)=>{const{ip,note}=req.body;if(!ip)return res.status(400).json({error:'ip required'});whitelist.add(ip,note||'','ui');if(autoResp.isBlocked(ip))await autoResp.unblockIP(ip);broadcast({type:'whitelist_updated',action:'add',ip,timestamp:new Date()});res.json({success:true,whitelist:whitelist.listRich()});});
app.delete('/api/whitelist/:ip',(req,res)=>{const ip=decodeURIComponent(req.params.ip);whitelist.remove(ip);broadcast({type:'whitelist_updated',action:'remove',ip,timestamp:new Date()});res.json({success:true,whitelist:whitelist.listRich()});});
app.post('/api/network/discover',async(req,res)=>{if(netDisc.scanning)return res.status(409).json({error:'Scan in progress'});res.json({success:true,scanning:true});netDisc.discoverTopology().then(t=>broadcast({type:'scan_complete',devices:t.nodes?.length||0,timestamp:new Date()})).catch(e=>broadcast({type:'scan_error',error:e.message,timestamp:new Date()}));});
app.get('/api/network/topology',(req,res)=>res.json({...netDisc.topology,lastScan:netDisc.lastScan,scanning:netDisc.scanning}));
app.get('/api/network/devices',(req,res)=>res.json({devices:Array.from(netDisc.devices?.values()||[]),scanning:netDisc.scanning,lastScan:netDisc.lastScan}));
app.get('/api/network/device/:ip',(req,res)=>{const d=netDisc.devices?.get(decodeURIComponent(req.params.ip));if(!d)return res.status(404).json({error:'Not found'});res.json(d);});
app.get('/api/network/scan-status',(req,res)=>res.json({scanning:netDisc.scanning,lastScan:netDisc.lastScan,devices:netDisc.devices?.size||0}));
app.post('/api/netflow/receive',(req,res)=>{const flow={id:Date.now()+Math.random(),...req.body,timestamp:req.body.timestamp||new Date().toISOString()};flows.push(flow);metrics.inc('pfsense_netflow_flows_total');broadcast({type:'netflow',flow,timestamp:new Date()});res.json({success:true});});
app.get('/api/netflow/flows',(req,res)=>{const limit=Math.min(parseInt(req.query.limit)||100,1000);let result=flows.get(limit);if(req.query.src)result=result.filter(f=>f.src===req.query.src);if(req.query.dst)result=result.filter(f=>f.dst===req.query.dst);if(req.query.proto)result=result.filter(f=>f.proto===req.query.proto);res.json({flows:result.slice(0,limit),total:flows.length});});
app.get('/metrics',(req,res)=>{
    const blocks=autoResp.getActiveBlocks(),ai=aiIntel.getThreatStatistics();
    const extra={pfsense_blocked_ips_active:blocks.length,pfsense_tracked_ips_total:ai.total_ips_tracked,pfsense_malicious_ips_total:ai.malicious_ips,pfsense_log_entries_total:systemLogs.length,pfsense_flow_entries_total:flows.length,pfsense_alert_history_total:notifier.alertHistory.length,pfsense_whitelist_size:whitelist.entries.size,pfsense_ws_clients_active:wsClients.size,pfsense_groq_enabled:groq.enabled?1:0,pfsense_pfsense_connected:pfClient.available?1:0,pfsense_circuit_breaker_open:pfClient._circuitOpen?1:0,pfsense_ipv6_events_total:systemLogs.filter(l=>l.ip_version==='ipv6').length,pfsense_ipv4_events_total:systemLogs.filter(l=>l.ip_version==='ipv4').length};
    res.set('Content-Type','text/plain; version=0.0.4; charset=utf-8');res.send(metrics.render(extra));
});
app.get('/grafana',(req,res)=>res.redirect(process.env.GRAFANA_URL||'http://192.168.56.106:3001/d/a63ff5a3-7656-442a-9b74-933b30ddd327/pfsense-system-dashboard?orgId=1&from=now-6h&to=now&timezone=browser&refresh=30s'));
app.post('/grafana/search',(req,res)=>res.json(['blocked_ips','ipv4_vs_ipv6','threats_by_severity','alerts_over_time','risk_scores','pass_vs_block','flows_total']));
app.post('/grafana/query',(req,res)=>{
    const{targets,range}=req.body,from=new Date(range?.from||Date.now()-3600000),to=new Date(range?.to||Date.now());
    res.json(targets.map(t=>{const m=t.target;
        if(m==='blocked_ips')return{target:'Blocked IPs',datapoints:[[autoResp.getActiveBlocks().length,Date.now()]]};
        if(m==='ipv4_vs_ipv6')return{columns:[{text:'Version',type:'string'},{text:'Count',type:'number'}],rows:[['IPv4',systemLogs.filter(l=>l.ip_version==='ipv4').length],['IPv6',systemLogs.filter(l=>l.ip_version==='ipv6').length]],type:'table'};
        if(m==='threats_by_severity'){const a=aiIntel.getThreatStatistics();return{columns:[{text:'Severity',type:'string'},{text:'Count',type:'number'}],rows:Object.entries(a.threats_by_severity||{}).map(([k,v])=>[k,v]),type:'table'};}
        if(m==='alerts_over_time')return{target:'Alerts',datapoints:notifier.alertHistory.filter(a=>new Date(a.timestamp)>=from&&new Date(a.timestamp)<=to).map(a=>[1,new Date(a.timestamp).getTime()]).reverse()};
        if(m==='risk_scores')return{target:'Risk',datapoints:notifier.alertHistory.filter(a=>new Date(a.timestamp)>=from).map(a=>[a.risk_score||0,new Date(a.timestamp).getTime()]).reverse()};
        if(m==='pass_vs_block')return{columns:[{text:'Action',type:'string'},{text:'Count',type:'number'}],rows:[['pass',systemLogs.filter(l=>l.action==='pass').length],['block',systemLogs.filter(l=>l.action==='block').length]],type:'table'};
        if(m==='flows_total')return{target:'NetFlow Flows',datapoints:[[flows.length,Date.now()]]};
        return{target:m,datapoints:[]};
    }));
});
app.post('/grafana/annotations',(req,res)=>{const from=new Date(req.body.range?.from||0),to=new Date(req.body.range?.to||Date.now());res.json(notifier.alertHistory.filter(a=>new Date(a.timestamp)>=from&&new Date(a.timestamp)<=to).slice(0,100).map(a=>({annotation:req.body.annotation,time:new Date(a.timestamp).getTime(),title:`${a.display_severity}:${a.type}`,text:`${a.source_ip} score:${a.risk_score}`,tags:[a.severity,a.type]})));});
app.post('/api/notifications/test',async(req,res)=>res.json(await notifier.testNotification()));

app.post('/api/test/threat',async(req,res)=>{
    const S={
        ddos:      {src:'10.99.0.1',  dst:'192.168.1.1', action:'block',proto:'udp',src_port:'12345',dst_port:'0',  message:'UDP flood DDoS attack detected volumetric pps limit exceeded udp flood',severity:'critical',type:'ddos',      category:'firewall'},
        brute:     {src:'10.99.0.2',  dst:'192.168.1.1', action:'block',proto:'tcp',src_port:'54321',dst_port:'22', message:'SSH brute force failed login authentication failure invalid user hydra',severity:'critical',type:'brute_force',category:'auth'},
        web:       {src:'10.99.0.4',  dst:'192.168.1.1', action:'block',proto:'tcp',src_port:'43210',dst_port:'80', message:'SQL injection union select lfi_attempt directory traversal path_traversal',severity:'high',type:'web_attack', category:'nginx'},
        ipv6:      {src:'2001:db8::1',dst:'2001:db8::ff',action:'block',proto:'tcp',src_port:'40000',dst_port:'22', message:'IPv6 nmap port scan syn scan reconnaissance stealth scan masscan',severity:'high',type:'port_scan',  category:'firewall'},
        port_scan: {src:'10.99.0.3',  dst:'192.168.1.1', action:'block',proto:'tcp',src_port:'33333',dst_port:'443',message:'nmap port scan syn scan reconnaissance nmaplowercheck stealth scan masscan zmap',severity:'high',type:'port_scan', category:'firewall'},
        enum:      {src:'10.99.0.5',  dst:'192.168.1.1', action:'block',proto:'tcp',src_port:'55555',dst_port:'80', message:'nikto web scanner enumeration gobuster wfuzz feroxbuster dirbuster',severity:'medium',type:'enumeration',category:'nginx'},
        ssh_probe: {src:'10.99.0.6',  dst:'192.168.1.1', action:'block',proto:'tcp',src_port:'49122',dst_port:'22', message:'SSH unable to negotiate no matching host key kex_exchange fssh_kex',severity:'medium',type:'ssh_probe',  category:'auth'},
        c2:        {src:'10.99.0.7',  dst:'10.99.0.100', action:'block',proto:'tcp',src_port:'4444', dst_port:'443',message:'C2 beacon cobalt strike meterpreter reverse shell callback empire covenant',severity:'critical',type:'c2',         category:'firewall'},
    };
    const d=S[req.body.type]||S.port_scan;
    const logEntry={id:Date.now(),timestamp:new Date().toISOString(),...d,port:d.dst_port,ip_version:(d.src||'').includes(':')?'ipv6':'ipv4',source_log_host:d.src,service:portSvc(d.dst_port),raw:`TEST\tem1\t${d.type}\t${d.src}:${d.src_port}\t${d.dst}:${d.dst_port}\tTCP:S`};
    systemLogs.push(logEntry);
    try { const analysis=await threatEng.analyzeLog(logEntry);broadcast({type:'test_threat',log:logEntry,analysis});res.json({success:true,analysis}); }
    catch(e){res.status(500).json({error:e.message});}
});

app.get('/',(req,res)=>res.sendFile(path.join(__dirname,'../public/index.html')));

cron.schedule('*/5  * * * *',()=>{rateTracker.cleanup();autoResp.cleanupLocal();});
cron.schedule('*/10 * * * *',async()=>{const n=await pfClient.cleanupExpiredRules();if(n)logger.info(`Cleaned ${n} expired rules`);});
cron.schedule('*/30 * * * *',()=>{aiIntel.persistState();});
cron.schedule('0    * * * *',()=>{groq.cache.clear();logger.debug('Groq cache cleared');});
cron.schedule('5    * * * *',()=>{pfClient.testConnection(true);});

const PORT=parseInt(process.env.PORT)||3000;
const SYSLOG_PORT=parseInt(process.env.SYSLOG_PORT)||5140;
const NETFLOW_PORT=parseInt(process.env.NETFLOW_PORT)||2055;

pfClient.testConnection(true).then(()=>{
    app.listen(PORT,()=>{
        console.log(`
╔══════════════════════════════════════════════════════════════════════════╗
║  🧠  NetCodeShield: Predictive Cyber Defence Engine         ║
╠══════════════════════════════════════════════════════════════════════════╣
║  Dashboard  : http://localhost:${PORT}
║  Prometheus : http://localhost:${PORT}/metrics
║  WebSocket  : ws://localhost:${PORT}/api/live
║  Syslog UDP : port ${SYSLOG_PORT}
║  NetFlow UDP: port ${NETFLOW_PORT}
╠══════════════════════════════════════════════════════════════════════════╣
╠══════════════════════════════════════════════════════════════════════════╣
║  pfSense : ${pfClient.available?'✅ Connected':'⚠️  Simulation mode'}
║  Groq AI : ${groq.enabled?`✅ ${groq.model}`:'❌ Set GROQ_API_KEY in .env'}
╚══════════════════════════════════════════════════════════════════════════╝`);
    });

    // Built-in syslog UDP receiver
    const syslogServer = dgram.createSocket('udp4');
    syslogServer.on('message',async(msg,rinfo)=>{
        try {
            const raw=msg.toString().trim(); if (!raw) return;
            const parsed=parseSyslogSimple(raw,rinfo.address);
            if (!parsed) return;
            if (process.env.SKIP_PASS==='true'&&parsed.action==='pass') return;
            // Post to self
            await axios.post(`http://localhost:${PORT}/api/logs/receive`,parsed,{timeout:5000,headers:{'Content-Type':'application/json'}});
        } catch(e) { if (process.env.DEBUG==='true') logger.error(`Syslog fwd: ${e.message}`); }
    });
    syslogServer.on('error',err=>{logger.error(`Syslog UDP: ${err.message}`);});
    syslogServer.bind(SYSLOG_PORT,()=>logger.info(`✅ Syslog UDP listening on ${SYSLOG_PORT}`));

    // NetFlow v5 UDP collector
    const netflowServer = dgram.createSocket('udp4');
    netflowServer.on('message',(msg,rinfo)=>{
        try {
            const parsed=parseNetFlowV5(msg); if (!parsed) return;
            for (const rec of parsed.records) {
                const flow={timestamp:new Date().toISOString(),...rec,exporter:rinfo.address};
                flows.push(flow); metrics.inc('pfsense_netflow_flows_total');
                broadcast({type:'netflow',flow,timestamp:new Date()});
            }
        } catch(e) { if (process.env.DEBUG==='true') logger.error(`NetFlow parse: ${e.message}`); }
    });
    netflowServer.on('error',err=>{logger.error(`NetFlow UDP: ${err.message}`);});
    netflowServer.bind(NETFLOW_PORT,()=>logger.info(`✅ NetFlow UDP listening on ${NETFLOW_PORT}`));
});

process.on('unhandledRejection',(reason)=>logger.error(`Unhandled rejection: ${reason}`));
process.on('uncaughtException',(err)=>logger.error(`Uncaught exception: ${err.message}`));