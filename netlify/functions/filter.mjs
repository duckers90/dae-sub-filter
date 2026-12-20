import dns from "node:dns/promises";

// 1. 填入你要合并筛选的所有订阅链接
const SUB_URLS = [
  "https://234.qzz.io/fsllistyaml",
  "http://204240.top:8990/c/?token=e012a8b6edea632b565d09f94cc068c8",
];

// 2. 自定义访问口令（防他人盗刷你的 ipapi.is 额度）
const ACCESS_TOKEN = "6edea632b5";
// 每次最多送给 ipapi.is 评分的唯一 IP 数（控制每日 1000 额度消耗）
const MAX_CHECK_IPS = 100;
// 最终吐给 GCP dae 的最大节点数
const MAX_NODES = 50;
// 最低保留分数（0~100，越高越纯净；若全员低于该分则兜底保留最高 5 个非 CDN 节点）
const MIN_SCORE = 30;

// ===== 本地预筛规则（不消耗 ipapi.is 额度）=====
// 明显的 CDN 域名关键词
const CDN_DOMAIN_RE =
  /(cloudflare|workers\.dev|pages\.dev|fastly|akamai|akamaiedge|akamaitechnologies|edgekey\.net|edgesuite\.net)/i;
// ipapi.is 返回结果中的二次拦截关键词
const BLOCKED_ORGS = ["cloudflare", "fastly", "akamai"];

// Cloudflare + Fastly + 内网/保留段 IPv4 CIDR（本地直接剔除）
const BLOCKED_CIDRS = [
  // 内网与保留段
  "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
  "172.16.0.0/12", "192.168.0.0/16",
  // Cloudflare 官方 IPv4 段
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
  "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
  "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
  "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
  // Fastly 官方 IPv4 段
  "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
  "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
  "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
  "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
  "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
];

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;

function ipToInt(ip) {
  return ip.split(".").reduce((acc, oct) => ((acc << 8) + Number(oct)) >>> 0, 0);
}

const PARSED_CIDRS = BLOCKED_CIDRS.map((cidr) => {
  const [net, bitsStr] = cidr.split("/");
  const bits = Number(bitsStr);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return { netInt: ipToInt(net) & mask, mask };
});

function isBlockedIpv4(ip) {
  if (!IPV4_RE.test(ip)) return true; // 顺手过滤 GCP 免费机默认不通的纯 IPv6
  const val = ipToInt(ip);
  return PARSED_CIDRS.some((c) => (val & c.mask) === c.netInt);
}

function decodeMaybeBase64(text) {
  const trimmed = text.trim();
  if (/^(vless|vmess|ss|trojan|hy2|hysteria2):\/\//m.test(trimmed)) return trimmed;
  try {
    const norm = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    return Buffer.from(norm, "base64").toString("utf-8");
  } catch {
    return trimmed;
  }
}

function parseNode(line) {
  const s = line.trim();
  if (!s) return null;

  // VMess：仅保留 AEAD (aid == 0)
  if (s.startsWith("vmess://")) {
    try {
      const b64 = s.slice(8).replace(/-/g, "+").replace(/_/g, "/");
      const obj = JSON.parse(Buffer.from(b64, "base64").toString("utf-8"));
      if (Number(obj.aid || 0) !== 0) return null;
      const host = String(obj.add || "").trim();
      const port = String(obj.port || "").trim();
      if (!host || !port) return null;
      if (/流量|剩余|到期|官网|重置|Expire/i.test(String(obj.ps || ""))) return null;
      return { type: "vmess", raw: s, obj, host, port };
    } catch {
      return null;
    }
  }

  // 仅保留 dae 稳定支持的协议
  if (!/^(vless|ss|trojan|hy2|hysteria2):\/\//i.test(s)) return null;

  const decodedName = (() => {
    try { return decodeURIComponent(s.split("#")[1] || ""); } catch { return ""; }
  })();
  if (/流量|剩余|到期|官网|重置|Expire/i.test(decodedName)) return null;

  // 兼容旧版整段 Base64 的 ss:// 链接
  if (s.startsWith("ss://") && !s.split("#")[0].includes("@")) {
    try {
      const b64 = s.slice(5).split("#")[0].replace(/-/g, "+").replace(/_/g, "/");
      const dec = Buffer.from(b64, "base64").toString("utf-8");
      const m = dec.match(/@(\[[^\]]+\]|[^:]+):(\d+)$/);
      if (!m) return null;
      return { type: "uri", raw: s, host: m[1].replace(/^\[|\]$/g, ""), port: m[2] };
    } catch {
      return null;
    }
  }

  try {
    const u = new URL(s);
    if (!u.hostname || !u.port) return null;
    return { type: "uri", raw: s, host: u.hostname.replace(/^\[|\]$/g, ""), port: u.port };
  } catch {
    const m = s.split("#")[0].match(/@(\[[^\]]+\]|[^:/?#]+):(\d+)/);
    if (!m) return null;
    return { type: "uri", raw: s, host: m[1].replace(/^\[|\]$/g, ""), port: m[2] };
  }
}

async function resolveIpv4(host) {
  if (IPV4_RE.test(host)) return host;
  if (host.includes(":")) return null; // 跳过纯 IPv6
  try {
    const res = await Promise.race([
      dns.lookup(host, { family: 4 }),
      new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 1500)),
    ]);
    return res.address;
  } catch {
    return null;
  }
}

function parseAbuseRate(str) {
  if (!str) return 0;
  const n = parseFloat(String(str));
  return Number.isFinite(n) ? n : 0;
}

// 100 分制纯净度评分（越高越干净）
function calcPurity(info) {
  if (!info || info.is_bogon || info.is_tor) return null;

  // 二次剔除 CDN（兜底拦截 Akamai 及新增 CF/Fastly 段）
  const orgText = `${info.company?.name || ""} ${info.asn?.org || ""} ${info.datacenter?.datacenter || ""}`.toLowerCase();
  if (BLOCKED_ORGS.some((k) => orgText.includes(k))) return null;

  let score = 100;
  if (info.is_abuser) score -= 35;
  if (info.is_proxy) score -= 30;
  if (info.is_vpn) score -= 20;
  if (info.is_datacenter) score -= 15;
  if (info.is_anycast) score -= 15;
  if (info.is_crawler) score -= 10;

  // 结合 company 与 asn 的滥用率细粒度扣分（最多扣 20 分）
  const abuseRate = Math.max(
    parseAbuseRate(info.company?.abuser_score),
    parseAbuseRate(info.asn?.abuser_score)
  );
  score -= Math.min(20, Math.round(abuseRate * 400));
  score = Math.max(0, Math.min(100, score));

  const netType = info.is_mobile ? "MOB" : (!info.is_datacenter ? "ISP" : "DC");
  const cc = info.location?.country_code || "XX";
  return { score, tag: `_[${score}分|${netType}|${cc}]` };
}

function appendScoreTag(node, tag) {
  if (node.type === "vmess") {
    const nextObj = { ...node.obj, ps: `${node.obj.ps || node.host}${tag}` };
    const b64 = Buffer.from(JSON.stringify(nextObj), "utf-8").toString("base64");
    return `vmess://${b64}`;
  }
  const hashIdx = node.raw.indexOf("#");
  if (hashIdx === -1) {
    return `${node.raw}#${encodeURIComponent(`${node.host}${tag}`)}`;
  }
  return `${node.raw}${encodeURIComponent(tag)}`;
}

export default async (req) => {
  const url = new URL(req.url);
  if (url.searchParams.get("key") !== ACCESS_TOKEN) {
    return new Response("Forbidden", {
      status: 403,
      headers: {
        "Cache-Control": "no-store",
        "Netlify-Vary": "query=key",
      },
    });
  }

  const apiKey = process.env.IPAPI_KEY;
  if (!apiKey) {
    return new Response("Missing IPAPI_KEY env var", { status: 500 });
  }

  // 第一步：并发拉取所有订阅
  const texts = await Promise.all(
    SUB_URLS.map((u) =>
      fetch(u, {
        headers: { "User-Agent": "v2rayN/6.33" },
        signal: AbortSignal.timeout(4000),
      })
        .then((r) => (r.ok ? r.text() : ""))
        .catch(() => "")
    )
  );

  // 第二步：协议筛选 + 域名关键词预筛 CDN + 去重
  const seen = new Set();
  const parsed = [];
  for (const t of texts) {
    if (!t) continue;
    for (const line of decodeMaybeBase64(t).split(/\r?\n/)) {
      const node = parseNode(line);
      if (!node) continue;
      if (CDN_DOMAIN_RE.test(node.host)) continue; // 预筛明显 CDN 域名
      const id = `${node.host}:${node.port}`;
      if (seen.has(id)) continue;
      seen.add(id);
      parsed.push(node);
    }
  }

  // 第三步：按唯一域名并发解析 IPv4，并在本地剔除 Cloudflare/Fastly/内网 CIDR
  const uniqueHosts = [...new Set(parsed.map((n) => n.host))];
  const hostToIp = new Map();
  await Promise.all(
    uniqueHosts.map(async (h) => {
      const ip = await resolveIpv4(h);
      if (ip && !isBlockedIpv4(ip)) hostToIp.set(h, ip);
    })
  );

  const preFiltered = [];
  const uniqueIPs = [];
  const ipSeen = new Set();
  for (const node of parsed) {
    const ip = hostToIp.get(node.host);
    if (!ip) continue;
    if (!ipSeen.has(ip)) {
      if (uniqueIPs.length >= MAX_CHECK_IPS) continue;
      ipSeen.add(ip);
      uniqueIPs.push(ip);
    }
    preFiltered.push({ node, ip });
  }

  // 第四步：批量调用 ipapi.is 评分（POST JSON + Bearer 鉴权）
  let ipResults = {};
  if (uniqueIPs.length > 0) {
    try {
      const res = await fetch("https://api.ipapi.is", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${apiKey}`,
        },
        body: JSON.stringify({ ips: uniqueIPs, v: 1 }),
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok) {
        ipResults = await res.json();
      }
    } catch {
      // 网络异常时下方走兜底逻辑
    }
  }

  // 第五步：计算纯净度分数、按分排序、节点末尾追加评分标签
  const allNonCdn = [];
  for (const item of preFiltered) {
    const info = ipResults[item.ip];
    if (!info) continue;
    const purity = calcPurity(info);
    if (!purity) continue; // 被二次 CDN / Tor / Bogon 剔除
    allNonCdn.push({
      score: purity.score,
      line: appendScoreTag(item.node, purity.tag),
    });
  }

  allNonCdn.sort((a, b) => b.score - a.score);
  const qualified = allNonCdn.filter((x) => x.score >= MIN_SCORE);
  const finalList = (qualified.length > 0 ? qualified : allNonCdn.slice(0, 5))
    .slice(0, MAX_NODES)
    .map((x) => x.line);

  return new Response(finalList.join("\n"), {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Netlify-Vary": "query=key",
      ...(finalList.length > 0
        ? { "Netlify-CDN-Cache-Control": "public, durable, max-age=21600, stale-while-revalidate=3600" }
        : { "Cache-Control": "no-store" }),
    },
  });

export const config = {
  path: "/clean",
};
