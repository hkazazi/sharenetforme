const TOKEN="__TOKEN__";
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

let state = null;
let firstLoad = true;
let tab = "socks5";
let fmt = "v2ray";
let subScheme = "https";
let saveTimer = null;
let lastIPList = "";

const FA_DIGITS = ["۰", "۱", "۲", "۳", "۴", "۵", "۶", "۷", "۸", "۹"];
const toFa = (n) => String(n).replace(/\d/g, (d) => FA_DIGITS[+d]);

const COUNTRY_FA = {
  IR: "ایران", US: "آمریکا", CA: "کانادا", GB: "انگلستان", DE: "آلمان", NL: "هلند",
  FR: "فرانسه", IT: "ایتالیا", ES: "اسپانیا", PT: "پرتغال", CH: "سوئیس", AT: "اتریش",
  BE: "بلژیک", SE: "سوئد", NO: "نروژ", DK: "دانمارک", FI: "فنلاند", IE: "ایرلند",
  PL: "لهستان", CZ: "چک", SK: "اسلواکی", HU: "مجارستان", RO: "رومانی", BG: "بلغارستان",
  GR: "یونان", TR: "ترکیه", RU: "روسیه", UA: "اوکراین", BY: "بلاروس", KZ: "قزاقستان",
  AE: "امارات", SA: "عربستان", QA: "قطر", KW: "کویت", OM: "عمان", BH: "بحرین",
  IL: "اسرائیل", IQ: "عراق", AF: "افغانستان", PK: "پاکستان", IN: "هند", CN: "چین",
  JP: "ژاپن", KR: "کره جنوبی", SG: "سنگاپور", HK: "هنگ‌کنگ", TW: "تایوان", MY: "مالزی",
  TH: "تایلند", VN: "ویتنام", ID: "اندونزی", PH: "فیلیپین", AU: "استرالیا", NZ: "زلاندنو",
  BR: "برزیل", AR: "آرژانتین", CL: "شیلی", MX: "مکزیک", CO: "کلمبیا", PE: "پرو",
  ZA: "آفریقای جنوبی", EG: "مصر", MA: "مراکش", AM: "ارمنستان", AZ: "آذربایجان",
  GE: "گرجستان", MD: "مولداوی", LT: "لیتوانی", LV: "لتونی", EE: "استونی", RS: "صربستان",
  HR: "کرواسی", SI: "اسلوونی", CY: "قبرس", MT: "مالت", LU: "لوکزامبورگ", IS: "ایسلند",
  MO: "ماکائو", BN: "برونئی", KH: "کامبوج", NP: "نپال", BD: "بنگلادش",
  LK: "سریلانکا", UZ: "ازبکستان", KG: "قرقیزستان", TJ: "تاجیکستان", TM: "ترکمنستان",
  SY: "سوریه", JO: "اردن", LB: "لبنان", YE: "یمن", SD: "سودان", DZ: "الجزایر", TN: "تونس",
  LY: "لیبی", NG: "نیجریه", KE: "کنیا", ET: "اتیوپی", GH: "غنا", TZ: "تانزانیا",
};

function countryName(cc, fallback) {
  if (!cc) return fallback || "نامشخص";
  return COUNTRY_FA[cc] || fallback || cc;
}

/* ---------------- api ---------------- */

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Token": TOKEN },
    body: body ? JSON.stringify(body) : "",
  });
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res.json();
}

async function poll() {
  try {
    const res = await fetch("/api/state", { cache: "no-store" });
    const st = await res.json();
    applyState(st, { form: firstLoad });
    firstLoad = false;
  } catch (e) {
    setPill("off", "ارتباط با هسته قطع شد");
  }
}

/* ---------------- render ---------------- */

function setPill(kind, text) {
  const p = $("#pill");
  p.className = "pill " + (kind || "");
  p.querySelector("span").textContent = text;
}

function srvState(el, up, enabled) {
  el.textContent = up ? "در حال گوش دادن" : (enabled ? "خطا" : "خاموش");
  el.className = "state " + (up ? "ok" : (enabled ? "bad" : ""));
}

function applyState(st, opts = {}) {
  state = st;
  $("#ver").textContent = "v" + st.version;
  $("#path").textContent = st.ui_url || "";
  $("#path").title = st.config_path || "";

  const parts = [];
  if (st.socks_up) parts.push("SOCKS5");
  if (st.http_up) parts.push("HTTP");
  if (st.vless_up) parts.push("VLESS");
  if (st.ss_up) parts.push("Shadowsocks");
  if (st.trojan_up) parts.push("Trojan");
  if (parts.length) setPill("on", "فعال — " + parts.join(" + "));
  else setPill("off", "غیرفعال");

  srvState($("#socks_state"), st.socks_up, st.config.socks_enabled);
  srvState($("#http_state"), st.http_up, st.config.http_enabled);
  srvState($("#vless_state"), st.vless_up, st.config.vless_enabled);
  srvState($("#ss_state"), st.ss_up, st.config.ss_enabled);
  srvState($("#trojan_state"), st.trojan_up, st.config.trojan_enabled);
  srvState($("#sub_state"), st.sub_up, st.config.sub_enabled);
  srvState($("#sub_tls_state"), st.sub_tls_up, st.config.sub_enabled);

  const errs = [st.socks_error, st.http_error, st.vless_error, st.ss_error,
    st.trojan_error, st.sub_error, st.sub_tls_error]
    .filter(Boolean).join(" • ");
  $("#srv_err").textContent = errs;

  $("#stats").innerHTML =
    '<span class="st">کل <b>' + st.conns_total + '</b></span><span class="sep">·</span>' +
    '<span class="st">فعال <b>' + st.conns_active + '</b></span><span class="sep">·</span>' +
    '<span class="st">روشن <b>' + Math.floor(st.uptime_sec / 60) + '</b> دقیقه</span>';

  if (opts.form) fillForm(st.config);
  renderGeo(st);
  renderIPOptions(st);
  renderChips(st);
  renderLogs(st.logs);
  renderPrevExit(st.prev_exit);
  renderClients(st);
  updateLinks();
}

function fmtBytes(n) {
  if (!n) return "0";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(v >= 100 ? 0 : 1)) + " " + u[i];
}

function renderClients(st) {
  const list = st.clients || [];
  const box = $("#clients");
  const active = list.filter((c) => c.active > 0).length;
  $("#clientstats").innerHTML =
    '<span class="st">دستگاه‌ها <b>' + list.length + '</b></span><span class="sep">·</span>' +
    '<span class="st">فعال <b>' + active + '</b></span>';
  if (!list.length) {
    box.innerHTML = '<div class="empty">هنوز دستگاهی به برنامه وصل نشده است.</div>';
    return;
  }
  box.innerHTML = list.map((c) => {
    const live = c.active > 0;
    return '<div class="dev' + (live ? " live" : "") + '">' +
      '<span class="dot"></span>' +
      '<div><div class="ip">' + escapeHtml(c.ip) + '</div>' +
      '<div class="sub">↑ ' + fmtBytes(c.up) + ' • ↓ ' + fmtBytes(c.down) + ' • آخرین: ' + escapeHtml(c.last_seen) + (live ? ' • ' + c.active + ' اتصال فعال' : '') + '</div></div>' +
      '<span class="proto">' + escapeHtml(c.proto) + '</span>' +
      '</div>';
  }).join("");
}

function renderPrevExit(txt) {
  const box = $("#prevex");
  if (!txt) { box.className = "prevex"; box.innerHTML = ""; return; }
  const started = (txt.match(/started=([^ ]+ [^ ]+)/) || [])[1] || "";
  const alive = (txt.match(/last_alive=([^ ]+ [^ ]+)/) || [])[1] || "";
  const pid = (txt.match(/pid=(\d+)/) || [])[1] || "";
  const parts = [];
  if (pid) parts.push('PID <span dir="ltr">' + escapeHtml(pid) + "</span>");
  if (started) parts.push('شروع <span dir="ltr">' + escapeHtml(started) + "</span>");
  if (alive) parts.push('آخرین نشانهٔ حیات <span dir="ltr">' + escapeHtml(alive) + "</span>");
  box.className = "prevex show";
  box.innerHTML = "<b>اجرای قبلی بدون خروج تمیز تمام شد.</b> " +
    (parts.length ? parts.join(" · ") + " — " : "") +
    "دلیل دقیق در فایل لاگ است (دکمهٔ «فایل لاگ»).";
}

function fillForm(cfg) {
  $("#socks_on").checked = cfg.socks_enabled;
  $("#http_on").checked = cfg.http_enabled;
  $("#socks_port").value = cfg.socks_port;
  $("#http_port").value = cfg.http_port;
  $("#auth_on").checked = cfg.auth_enabled;
  $("#user").value = cfg.username || "";
  $("#pass").value = cfg.password || "";
  $("#bind_mode").value = cfg.bind_mode;
  $("#up_kind").value = cfg.upstream_kind;
  $("#up_addr").value = cfg.upstream_addr || "";
  $("#up_user").value = cfg.upstream_user || "";
  $("#up_pass").value = cfg.upstream_pass || "";

  $("#vless_on").checked = cfg.vless_enabled;
  $("#vless_port").value = cfg.vless_port;
  $("#vless_uuid").value = cfg.vless_uuid || "";
  $("#ss_on").checked = cfg.ss_enabled;
  $("#ss_port").value = cfg.ss_port;
  $("#ss_method").value = cfg.ss_method || "aes-256-gcm";
  $("#ss_password").value = cfg.ss_password || "";
  $("#trojan_on").checked = cfg.trojan_enabled;
  $("#trojan_port").value = cfg.trojan_port;
  $("#trojan_password").value = cfg.trojan_password || "";
  $("#sub_on").checked = cfg.sub_enabled;
  $("#sub_port").value = cfg.sub_port;
  $("#sub_https_port").value = cfg.sub_https_port;
  if (!$("#hs_ssid").value && cfg.hotspot_ssid) $("#hs_ssid").value = cfg.hotspot_ssid;
  if (!$("#hs_pass").value && cfg.hotspot_pass) $("#hs_pass").value = cfg.hotspot_pass;
  if (!$("#hs_ssid").value) $("#hs_ssid").value = "ShareNet";
  if (!$("#hs_pass").value) $("#hs_pass").value = randPass(12);

  syncVisibility();
}

function syncVisibility() {
  const auth = $("#auth_on").checked;
  $("#creds").classList.toggle("hidden", !auth);
  $("#auth_state").textContent = auth ? "روشن" : "خاموش";
  $("#auth_state").className = "state " + (auth ? "ok" : "");
  const kind = $("#up_kind").value;
  $("#upwrap").classList.toggle("hidden", kind === "direct");
}

function renderGeo(st) {
  const g = st.geo || {};
  $("#ip").textContent = g.ok ? g.ip : "—";
  $("#cc").textContent = g.ok ? (g.country_code || "??") : "–";
  $("#ccname").textContent = g.ok ? countryName(g.country_code, g.country) : "کشور";

  if (g.ok) {
    const items = [];
    if (g.country) items.push({ t: g.country });
    if (g.city) items.push({ t: g.city });
    if (g.isp) items.push({ t: g.isp, dim: true });
    if (g.latency_ms) items.push({ t: g.latency_ms + " ms", ltr: true });
    if (g.provider) items.push({ t: "via " + g.provider, ltr: true, dim: true });
    $("#meta").innerHTML = items.map((b) =>
      '<span class="mi' + (b.dim ? " dim" : "") + '"' + (b.ltr ? ' dir="ltr"' : "") + ">" +
      escapeHtml(b.t) + "</span>"
    ).join("");
  } else if (st.checking) {
    $("#meta").textContent = "در حال بررسی مسیر خروج…";
  } else {
    $("#meta").textContent = g.error ? "خطا: " + g.error : "هنوز بررسی نشده";
  }

  $("#spin").classList.toggle("on", !!st.checking);
  const age = st.geo_age_sec;
  if (g.checked_at) {
    if (age < 60) $("#age").textContent = "به‌روزرسانی: " + age + " ثانیه پیش";
    else $("#age").textContent = "به‌روزرسانی: " + Math.floor(age / 60) + " دقیقه پیش";
  } else {
    $("#age").textContent = "";
  }

  if (g.direct_ip) {
    const same = g.ok && g.direct_ip === g.ip;
    $("#direct").innerHTML = "IP خود سیستم: <b>" + g.direct_ip + "</b>" +
      (g.direct_cc ? " (" + g.direct_cc + ")" : "") +
      (same ? " — یکسان با مسیر پروکسی" : " — متفاوت با پروکسی");
  } else {
    $("#direct").textContent = "";
  }
}

function renderIPOptions(st) {
  const sel = $("#pick_ip");
  const list = (st.interfaces || []).map((i) => i.ip + "|" + i.name + "|" + i.kind);
  const key = list.join(",");
  if (key !== lastIPList) {
    lastIPList = key;
    sel.innerHTML = "";
    (st.interfaces || []).forEach((i) => {
      const o = document.createElement("option");
      o.value = i.ip;
      const tag = i.kind === "vpn" ? "VPN" : i.kind === "lan" ? "شبکه" : i.kind === "virtual" ? "مجازی (نامناسب)" : "سایر";
      o.textContent = i.ip + "  —  " + tag + " (" + i.name + ")";
      sel.appendChild(o);
    });
  }
  if (st.selected_ip) sel.value = st.selected_ip;
}

function renderChips(st) {
  const box = $("#chips");
  const items = [];
  (st.detected || []).forEach((d) => items.push({ addr: d.addr, kind: d.kind, label: d.addr + " " + (d.kind === "socks5" ? "SOCKS" : "HTTP") }));
  if (st.system_proxy && !items.some((i) => i.addr === st.system_proxy)) {
    items.push({ addr: st.system_proxy, kind: "http", label: st.system_proxy + " پروکسی سیستم" });
  }
  const sig = items.map((i) => i.addr + i.kind).join(",");
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  box.innerHTML = "";
  if (!items.length) {
    const s = document.createElement("span");
    s.className = "hint";
    s.style.margin = "0";
    s.textContent = "پروکسی محلی روی این سیستم پیدا نشد؛ حالت «مستقیم» مناسب است.";
    box.appendChild(s);
    return;
  }
  items.slice(0, 8).forEach((it) => {
    const b = document.createElement("button");
    b.className = "chip" + (it.kind === "http" ? " http" : "");
    b.textContent = it.label;
    b.onclick = () => {
      $("#up_kind").value = it.kind;
      $("#up_addr").value = it.addr;
      syncVisibility();
      saveConfig();
      toast("زنجیره به " + it.addr + " تنظیم شد");
    };
    box.appendChild(b);
  });
}

function renderLogs(logs) {
  const box = $("#log");
  if (!logs || !logs.length) {
    box.innerHTML = '<div class="logline"><span class="m">…</span></div>';
    return;
  }
  box.innerHTML = logs.slice().reverse().map((l) => {
    const cls = l.level === "ok" ? "ok" : l.level === "warn" ? "warn" : l.level === "error" ? "error" : "";
    return '<div class="logline ' + cls + '"><span class="t">' + l.time + '</span><span class="m">' +
      escapeHtml(l.msg) + "</span></div>";
  }).join("");
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* ---------------- links & qr ---------------- */

function currentHost() {
  if (!state) return "127.0.0.1";
  if (state.config.bind_mode === "loopback") return "127.0.0.1";
  return state.selected_ip || "127.0.0.1";
}

function credsPart() {
  const c = state.config;
  if (!c.auth_enabled || !c.username) return "";
  const u = encodeURIComponent(c.username);
  const p = encodeURIComponent(c.password || "");
  return u + (c.password ? ":" + p : "") + "@";
}

// Standard base64 of a UTF-8 string, used by the v2rayN-style socks:// link.
function b64utf8(s) {
  return btoa(unescape(encodeURIComponent(s)));
}

function linkFor(kind) {
  const c = state.config;
  const host = currentHost();
  if (kind === "sub") {
    if (subScheme === "http") return state.sub_url || "";
    return state.sub_https_url || state.sub_url || "";
  }
  if (kind === "vless" || kind === "ss" || kind === "trojan") return (state.links || {})[kind] || "";
  if (kind === "http") {
    if (!c.http_enabled) return "";
    return "http://" + credsPart() + host + ":" + c.http_port;
  }
  if (!c.socks_enabled) return "";
  if (fmt === "v2ray") {
    const auth = c.auth_enabled && c.username
      ? b64utf8(c.username + ":" + (c.password || "")) + "@"
      : "";
    return "socks://" + auth + host + ":" + c.socks_port;
  }
  return "socks5://" + credsPart() + host + ":" + c.socks_port;
}

const TAB_ON = { socks5: "socks_enabled", http: "http_enabled", vless: "vless_enabled", ss: "ss_enabled", trojan: "trojan_enabled", sub: "sub_enabled" };

function updateLinks() {
  if (!state) return;
  const c = state.config;
  $$(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === tab));

  const link = linkFor(tab);
  $("#link").value = link;
  drawQR(link || "sharenet");
  $("#link").placeholder = link ? "" : "این سرور خاموش است";
  $("#fmtrow").classList.toggle("hidden", tab !== "socks5");
  $("#subfmtrow").classList.toggle("hidden", tab !== "sub");
  $$(".segbtn").forEach((b) => {
    if (b.dataset.fmt) b.classList.toggle("active", b.dataset.fmt === fmt);
    if (b.dataset.subscheme) b.classList.toggle("active", b.dataset.subscheme === subScheme);
  });

  const hints = {
    http: "آدرس HTTP را در تنظیمات پروکسی دستگاه (یا برنامهٔ کلاینت) وارد کنید.",
    vless: "لینک VLESS بدون TLS برای v2rayNG، V2Box، NekoBox و Clash؛ روی همان پورت و فقط TCP.",
    ss: "لینک Shadowsocks با رمزنگاری AEAD؛ سازگار با v2rayNG، sing-box و Clash.",
    trojan: "لینک Trojan روی TLS با گواهی خودامضا؛ در کلاینت گزینهٔ allow insecure / skip certificate را روشن کنید.",
    sub: subScheme === "https"
      ? "این آدرس HTTPS را در کلاینت به‌عنوان Subscription وارد کنید. اگر کلاینت گواهی خودامضا را نپذیرفت، «HTTP» را بزنید یا گواهی را نصب کنید."
      : "نسخهٔ HTTP سادهٔ همان سابسکریپشن؛ اگر کلاینت HTTPS را رد کرد از این استفاده کنید.",
  };
  if (tab === "http") {
    $("#fmthint").textContent = hints.http;
  } else if (tab === "vless" || tab === "ss" || tab === "trojan" || tab === "sub") {
    $("#fmthint").textContent = hints[tab];
  } else if (fmt === "v2ray") {
    $("#fmthint").textContent =
      "فرمت v2ray: socks://BASE64(user:pass)@IP:PORT — قابل خواندن با v2rayNG / v2rayN / V2Box. اگر کلاینت قبول نکرد، «استاندارد» را انتخاب کنید یا آدرس/پورت/رمز را دستی وارد کنید.";
  } else {
    $("#fmthint").textContent =
      "فرمت استاندارد: socks5://user:pass@IP:PORT — مناسب curl، مرورگر، Clash و اکثر برنامه‌ها.";
  }

  const host = currentHost();
  const clash = [];
  const v2 = [];
  const q = (s) => JSON.stringify(s);

  if (c.socks_enabled) {
    clash.push("  - name: ShareNet-SOCKS5", "    type: socks5", "    server: " + host, "    port: " + c.socks_port);
    if (c.auth_enabled && c.username) {
      clash.push("    username: " + c.username);
      if (c.password) clash.push("    password: " + c.password);
    }
  }
  if (c.http_enabled) {
    clash.push("  - name: ShareNet-HTTP", "    type: http", "    server: " + host, "    port: " + c.http_port);
    if (c.auth_enabled && c.username) {
      clash.push("    username: " + c.username);
      if (c.password) clash.push("    password: " + c.password);
    }
  }
  if (c.vless_enabled) {
    clash.push("  - name: ShareNet-VLESS", "    type: vless", "    server: " + host,
      "    port: " + c.vless_port, "    uuid: " + (c.vless_uuid || ""), "    network: tcp", "    tls: false", "    udp: false");
  }
  if (c.ss_enabled) {
    clash.push("  - name: ShareNet-SS", "    type: ss", "    server: " + host,
      "    port: " + c.ss_port, "    cipher: " + (c.ss_method || "aes-256-gcm"), "    password: " + (c.ss_password || ""), "    udp: false");
  }
  if (c.trojan_enabled) {
    clash.push("  - name: ShareNet-Trojan", "    type: trojan", "    server: " + host,
      "    port: " + c.trojan_port, "    password: " + (c.trojan_password || ""),
      "    sni: " + host, "    skip-cert-verify: true", "    udp: false");
  }
  $("#cfg_clash").textContent = clash.length ? "proxies:\n" + clash.join("\n") : "همهٔ سرورها خاموش‌اند.";

  if (tab === "trojan" && c.trojan_enabled) {
    v2.push("{", '  "protocol": "trojan",', '  "settings": {', '    "servers": [{',
      '      "address": "' + host + '",', '      "port": ' + c.trojan_port + ",",
      '      "password": ' + JSON.stringify(c.trojan_password || ""), "    }]", "  },",
      '  "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "' + host + '", "allowInsecure": true } }', "}");
  } else if (tab === "vless" && c.vless_enabled) {
    v2.push("{", '  "protocol": "vless",', '  "settings": {', '    "vnext": [{',
      '      "address": "' + host + '",', '      "port": ' + c.vless_port + ",", '      "users": [{',
      '        "id": "' + (c.vless_uuid || "") + '",', '        "encryption": "none"', "      }]",
      "    }]", "  },", '  "streamSettings": { "network": "tcp", "security": "none" }', "}");
  } else if (tab === "ss" && c.ss_enabled) {
    v2.push("{", '  "protocol": "shadowsocks",', '  "settings": {', '    "servers": [{',
      '      "address": "' + host + '",', '      "port": ' + c.ss_port + ",",
      '      "method": "' + (c.ss_method || "aes-256-gcm") + '",',
      '      "password": ' + JSON.stringify(c.ss_password || ""), "    }]", "  }", "}");
  } else if (tab === "sub") {
    v2.push("Subscription URL (HTTPS):", state.sub_https_url || "-", "", "Subscription URL (HTTP):", state.sub_url || "-", "", "v2rayNG: منوی + ← Add subscription", "Clash: بخش proxy-providers ← url");
  } else {
    const users = c.auth_enabled && c.username
      ? ',\n        "users": [{ "user": ' + JSON.stringify(c.username) + ', "pass": ' + JSON.stringify(c.password || "") + " }]"
      : "";
    v2.push("{", '  "protocol": "' + (tab === "http" ? "http" : "socks") + '",', '  "settings": {',
      '    "servers": [', "      {", '        "address": "' + host + '",',
      '        "port": ' + (tab === "http" ? c.http_port : c.socks_port) + users,
      "      }", "    ]", "  }", "}");
  }
  $("#cfg_v2ray").textContent = v2.join("\n");
}

function drawQR(text) {
  const canvas = $("#qr");
  try {
    const qr = qrcode(0, "M");
    qr.addData(text, "Byte");
    qr.make();
    const n = qr.getModuleCount();
    const quiet = 4;
    const total = n + quiet * 2;
    const scale = Math.max(2, Math.floor(260 / total));
    const size = total * scale;
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = "#07100e";
    for (let r = 0; r < n; r++) {
      for (let col = 0; col < n; col++) {
        if (qr.isDark(r, col)) ctx.fillRect((col + quiet) * scale, (r + quiet) * scale, scale, scale);
      }
    }
  } catch (e) {
    const ctx = canvas.getContext("2d");
    canvas.width = 260;
    canvas.height = 260;
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, 260, 260);
    ctx.fillStyle = "#900";
    ctx.font = "12px sans-serif";
    ctx.fillText("QR error", 12, 24);
  }
}

/* ---------------- config saving ---------------- */

function collect() {
  return {
    socks_enabled: $("#socks_on").checked,
    socks_port: parseInt($("#socks_port").value || "0", 10) || 1080,
    http_enabled: $("#http_on").checked,
    http_port: parseInt($("#http_port").value || "0", 10) || 8080,
    auth_enabled: $("#auth_on").checked,
    username: $("#user").value.trim(),
    password: $("#pass").value,
    bind_mode: $("#bind_mode").value,
    upstream_kind: $("#up_kind").value,
    upstream_addr: $("#up_addr").value.trim(),
    upstream_user: $("#up_user").value.trim(),
    upstream_pass: $("#up_pass").value,
    vless_enabled: $("#vless_on").checked,
    vless_port: parseInt($("#vless_port").value || "0", 10) || 8443,
    vless_uuid: $("#vless_uuid").value.trim(),
    ss_enabled: $("#ss_on").checked,
    ss_port: parseInt($("#ss_port").value || "0", 10) || 8388,
    ss_method: $("#ss_method").value,
    ss_password: $("#ss_password").value,
    trojan_enabled: $("#trojan_on").checked,
    trojan_port: parseInt($("#trojan_port").value || "0", 10) || 2053,
    trojan_password: $("#trojan_password").value,
    sub_enabled: $("#sub_on").checked,
    sub_port: parseInt($("#sub_port").value || "0", 10) || 8081,
    sub_https_port: parseInt($("#sub_https_port").value || "0", 10) || 8444,
    auto_check_sec: state ? state.config.auto_check_sec : 60,
    preferred_ip: $("#pick_ip").value || "",
  };
}

function saveConfig() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(async () => {
    try {
      const st = await api("/api/config", collect());
      applyState(st, { form: true });
      const err = st.socks_error || st.http_error || st.vless_error || st.ss_error || st.sub_error;
      if (err) toast(err, true);
    } catch (e) {
      toast("ذخیره تنظیمات ناموفق بود", true);
    }
  }, 350);
}

/* ---------------- ui events ---------------- */

function toast(msg, bad) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast show" + (bad ? " bad" : "");
  clearTimeout(t._h);
  t._h = setTimeout(() => (t.className = "toast"), 2600);
}

async function copyText(text) {
  if (!text) { toast("چیزی برای کپی نیست", true); return; }
  try {
    await navigator.clipboard.writeText(text);
    toast("کپی شد");
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    toast("کپی شد");
  }
}

function uuid4() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20);
}

function randPass(n) {
  const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => chars[x % chars.length]).join("");
}

function bindEvents() {
  ["socks_on", "http_on", "auth_on", "bind_mode", "up_kind", "vless_on", "ss_on", "trojan_on", "sub_on"].forEach((id) => {
    $("#" + id).addEventListener("change", () => {
      if (!$("#socks_on").checked && !$("#http_on").checked && !$("#vless_on").checked &&
          !$("#ss_on").checked && !$("#trojan_on").checked && !$("#sub_on").checked) {
        $("#socks_on").checked = true;
        toast("حداقل یک سرور باید روشن باشد", true);
      }
      syncVisibility();
      saveConfig();
    });
  });
  ["socks_port", "http_port", "user", "pass", "up_addr", "up_user", "up_pass",
   "vless_port", "vless_uuid", "ss_port", "ss_password", "trojan_port", "trojan_password",
   "sub_port", "sub_https_port"].forEach((id) => {
    $("#" + id).addEventListener("input", saveConfig);
  });
  $("#ss_method").addEventListener("change", saveConfig);
  $("#pick_ip").addEventListener("change", saveConfig);

  $("#recheck").addEventListener("click", async () => {
    $("#spin").classList.add("on");
    try { await api("/api/check"); } catch (e) {}
    setTimeout(poll, 400);
  });

  $$(".tab").forEach((t) => {
    t.addEventListener("click", () => {
      tab = t.dataset.tab;
      updateLinks();
    });
  });

  $$(".segbtn").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.fmt) fmt = b.dataset.fmt;
      if (b.dataset.subscheme) subScheme = b.dataset.subscheme;
      updateLinks();
    });
  });

  $("#copy").addEventListener("click", () => copyText($("#link").value));
  $$("[data-copy]").forEach((b) => {
    b.addEventListener("click", () => copyText($("#" + b.dataset.copy).textContent));
  });

  $("#saveqr").addEventListener("click", () => {
    const a = document.createElement("a");
    a.download = "sharenet-" + tab + ".png";
    a.href = $("#qr").toDataURL("image/png");
    a.click();
  });

  $("#genpass").addEventListener("click", () => {
    $("#pass").value = randPass(12);
    if (!$("#auth_on").checked) { $("#auth_on").checked = true; syncVisibility(); }
    saveConfig();
  });

  $("#regen_uuid").addEventListener("click", () => {
    $("#vless_uuid").value = uuid4();
    saveConfig();
    toast("UUID تازه ساخته شد");
  });

  $("#regen_ss").addEventListener("click", () => {
    $("#ss_password").value = randPass(16);
    saveConfig();
    toast("رمز Shadowsocks تازه شد");
  });

  $("#regen_trojan").addEventListener("click", () => {
    $("#trojan_password").value = randPass(20);
    saveConfig();
    toast("رمز Trojan تازه شد");
  });

  $("#trustcert").addEventListener("click", async () => {
    toast("درخواست نصب گواهی (UAC)…");
    try {
      const r = await api("/api/trustcert");
      toast(r.ok ? "پنجرهٔ تأیید ویندوز را بپذیرید" : (r.error || "ناموفق"), !r.ok);
    } catch (e) { toast("ناموفق", true); }
  });

  $("#opencert").addEventListener("click", async () => {
    try {
      const r = await api("/api/opencert");
      toast(r.ok ? "پوشهٔ گواهی باز شد" : (r.error || "ناموفق"), !r.ok);
    } catch (e) { toast("ناموفق", true); }
  });

  $("#defender").addEventListener("click", async () => {
    toast("درخواست استثنا در Defender (UAC)…");
    try {
      const r = await api("/api/defender");
      toast(r.ok ? "پنجرهٔ تأیید ویندوز را بپذیرید" : (r.error || "ناموفق"), !r.ok);
    } catch (e) { toast("ناموفق", true); }
  });

  $("#openlog").addEventListener("click", async () => {
    try {
      const r = await api("/api/openlog");
      toast(r.ok ? "فایل لاگ باز شد" : (r.error || "باز نشد"), !r.ok);
    } catch (e) { toast("ناموفق", true); }
  });

  $("#firewall").addEventListener("click", async () => {
    toast("درخواست دسترسی مدیر…");
    try {
      const r = await api("/api/firewall");
      toast(r.ok ? "قانون فایروال اضافه شد" : (r.error || "ناموفق"), !r.ok);
    } catch (e) {
      toast("ناموفق", true);
    }
  });

  $("#restart").addEventListener("click", async () => {
    try {
      const st = await api("/api/config", collect());
      applyState(st, { form: false });
      toast("تنظیمات اعمال شد");
    } catch (e) { toast("ناموفق", true); }
  });

  $("#quit").addEventListener("click", async () => {
    try { await api("/api/quit"); } catch (e) {}
    $("#overlay").classList.add("show");
  });

  /* ---- hotspot ---- */
  $("#hs_start").addEventListener("click", async () => {
    const ssid = $("#hs_ssid").value.trim() || "ShareNet";
    const pass = $("#hs_pass").value;
    if (pass.length < 8) { toast("رمز هات‌اسپات باید حداقل ۸ کاراکتر باشد", true); return; }
    $("#hs_start").disabled = true;
    $("#hsinfo").innerHTML = '<span class="okc">در حال ساخت و روشن‌کردن هات‌اسپات… (چند ثانیه)</span>';
    try {
      const r = await api("/api/hotspot/start", { ssid, pass });
      if (r.ok) { toast("هات‌اسپات «" + ssid + "» روشن شد"); $("#hs_pass").value = r.pass || pass; }
      else { toast(r.error || "ناموفق", true); $("#hsinfo").innerHTML = '<span class="err">' + escapeHtml(r.error || "") + '</span>'; }
    } catch (e) { toast("ناموفق", true); }
    $("#hs_start").disabled = false;
    hsRefresh();
  });
  $("#hs_stop").addEventListener("click", async () => {
    try {
      const r = await api("/api/hotspot/stop");
      toast(r.ok ? "هات‌اسپات خاموش شد" : (r.error || "ناموفق"), !r.ok);
    } catch (e) { toast("ناموفق", true); }
    hsRefresh();
  });
  $("#hs_refresh").addEventListener("click", () => hsRefresh(true));
}

/* ---- hotspot status ---- */
let hsBusy = false;
function renderHotspot(h) {
  const stateTxt = h.state === "On" ? "روشن" : (h.state === "Off" ? "خاموش" : (h.state === "Transitioning" ? "در حال تغییر…" : h.state));
  $("#hsstate").innerHTML = '<span class="st">وضعیت <b>' + escapeHtml(stateTxt) + '</b></span>' +
    (h.client_count != null ? '<span class="sep">·</span><span class="st">دستگاه <b>' + h.client_count + '</b>/' + (h.max_clients || 8) + '</span>' : "");
  let info = "";
  if (h.state === "On" && h.ssid) {
    info += 'شبکهٔ فعال: <b>' + escapeHtml(h.ssid) + '</b>';
    if (h.pass) info += ' — رمز: <b>' + escapeHtml(h.pass) + '</b>';
    info += '<br>آی‌پد/گوشی را به این شبکه وصل کنید، بعد QR یا لینک ساب را اسکن کنید.';
  } else if (h.capability && h.capability !== "Enabled") {
    info += '<span class="err">این کامپیوتر هات‌اسپات Wi‑Fi را پشتیبانی نمی‌کند: ' + escapeHtml(h.capability) + '</span>';
  } else {
    info += 'هات‌اسپات خاموش است. نام شبکه و رمز را بنویسید و دکمهٔ روشن‌کردن را بزنید.';
  }
  $("#hsinfo").innerHTML = info;
  const cl = h.clients || [];
  if (!cl.length) {
    $("#hsclients").innerHTML = '<div class="empty">هنوز دستگاهی به هات‌اسپات وصل نشده.</div>';
  } else {
    $("#hsclients").innerHTML = cl.map((c) => '<div class="dev live"><span class="dot"></span><div><div class="ip">' +
      escapeHtml(c.mac) + '</div><div class="sub">' + escapeHtml((c.names || []).join(", ") || "Wi‑Fi") + '</div></div></div>').join("");
  }
  if ($("#hs_ssid").value === "" && h.ssid) $("#hs_ssid").value = h.ssid;
  renderHotspotNext(h);
}

// renderHotspotNext shows the one thing the user must do on the tablet after the
// hotspot is on: open the setup page. A hotspot alone gives a Wi-Fi link, not
// internet with the VPN - the proxy has to be configured on the device.
function renderHotspotNext(h) {
  const box = $("#hsnext");
  if (!box) return;
  if (h.state !== "On") { box.hidden = true; box.innerHTML = ""; return; }
  box.hidden = false;
  const url = h.setup_url || (h.path && h.path.hotspot_ip ? "http://" + h.path.hotspot_ip + "/" : "");
  const p = h.path || null;
  let html = '<span class="step"><b>۱)</b> آی‌پد/گوشی را به شبکهٔ «' + escapeHtml(h.ssid || "") + '» وصل کنید.</span>';
  if (url) {
    html += '<span class="step"><b>۲)</b> در Safari این آدرس را باز کنید:</span>' +
      '<a class="url" href="' + escapeHtml(url) + '" target="_blank" dir="ltr">' + escapeHtml(url) + '</a>' +
      '<span class="step">همان صفحه خودش می‌گوید دستگاه می‌رسد یا نه، و پروفایل پروکسی/QR را می‌دهد.</span>';
  }
  if (h.uplink) {
    html += '<span class="step">اینترنت شریک‌شده: <span class="hscode">' + escapeHtml(h.uplink) + '</span></span>';
  }
  if (p) {
    if (p.tcp && p.dns) {
      html += '<span class="step okc">مسیر اینترنت هات‌اسپات سالم است (TCP ' + (p.latency_ms || 0) + 'ms، DNS اوکی).</span>';
    } else {
      const why = p.tcp_error || p.dns_error || "نامشخص";
      html += '<span class="step err">مسیر اینترنت هات‌اسپات کامل نیست: ' + escapeHtml(why) + '</span>' +
        '<span class="step">در این حالت هم برنامه کار می‌کند؛ فقط باید روی دستگاه پروکسی را تنظیم کنید (پروفایل/QR بالا).</span>';
    }
  }
  html += '<div class="warn">مهم: شبکهٔ هات‌اسپات به‌تنهایی فقط لینک Wi‑Fi می‌دهد. تا وقتی روی دستگاه پروکسی تنظیم نشود، هیچ سایتی باز نمی‌شود. یا پروفایل را نصب کنید، یا در تنظیمات Wi‑Fi دستگاه پروکسی HTTP را دستی بگذارید.</div>';
  box.innerHTML = html;
}

async function hsRefresh(force) {
  if (hsBusy) return;
  hsBusy = true;
  try {
    const h = await api("/api/hotspot/status" + (force ? "?force=1" : ""));
    if (h && h.ok) renderHotspot(h);
    else if (h && h.error) {
      $("#hsstate").innerHTML = "";
      $("#hsinfo").innerHTML = '<span class="err">' + escapeHtml(h.error) + '</span>';
    }
  } catch (e) {}
  hsBusy = false;
}

bindEvents();

(function initFromURL() {
  try {
    const q = new URLSearchParams(location.search);
    const t = q.get("tab");
    if (t && TAB_ON[t]) tab = t;
    const f = q.get("fmt");
    if (f === "v2ray" || f === "standard") fmt = f;
    if (q.get("protos") === "0") $("#protos").open = false;
  } catch (e) {}
})();

poll();
setInterval(poll, 1600);
hsRefresh(true);
setInterval(hsRefresh, 8000);
