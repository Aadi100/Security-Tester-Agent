// secagent web app. Plain JavaScript, no build step, no third-party code.
// Everything that comes from the server is inserted as text (textContent), never as HTML.
"use strict";
{
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const SEV = ["critical", "high", "medium", "low", "info"];
  let poll = null;

  // ------------------------------------------------------------------ DOM helpers
  // h("div.panel", {onclick}, child, "text"). A second argument that isn't a plain object is a child.
  function h(tag, attrs, ...kids) {
    const [name, ...classes] = tag.split(".");
    const el = document.createElement(name);
    if (classes.length) el.className = classes.join(" ");
    if (attrs !== null && attrs !== undefined && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) { kids.unshift(attrs); attrs = null; }
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "class") el.className += " " + v;
      else if (k === "style") el.style.cssText = v;          // CSSOM, so the strict Content-Security-Policy allows it
      else if (k in el && typeof v !== "string") el[k] = v;
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat(Infinity)) {
      if (k === null || k === undefined || k === false) continue;
      el.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
    return el;
  }

  // Line icons, drawn for this app (24px grid, 1.75 stroke). Static strings only.
  const ICONS = {
    home: "<path d='M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z'/>",
    plus: "<path d='M12 5v14M5 12h14'/>",
    clock: "<circle cx='12' cy='12' r='9'/><path d='M12 7v5l3 2'/>",
    pr: "<circle cx='6' cy='6' r='2.5'/><circle cx='6' cy='18' r='2.5'/><circle cx='18' cy='18' r='2.5'/><path d='M6 8.5v7M18 15.5V9a3 3 0 0 0-3-3h-4'/><path d='m13 3-3 3 3 3'/>",
    shield: "<path d='M12 3l7.5 3v5.5c0 4.6-3.2 8.4-7.5 9.5-4.3-1.1-7.5-4.9-7.5-9.5V6z'/>",
    shieldcheck: "<path d='M12 3l7.5 3v5.5c0 4.6-3.2 8.4-7.5 9.5-4.3-1.1-7.5-4.9-7.5-9.5V6z'/><path d='m9 12 2 2 4-4'/>",
    key: "<circle cx='8' cy='15' r='4'/><path d='m10.8 12.2 8.2-8.2M16 7l3 3M14 9l2 2'/>",
    cpu: "<rect x='5' y='5' width='14' height='14' rx='2'/><rect x='9' y='9' width='6' height='6' rx='1'/><path d='M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3'/>",
    sliders: "<path d='M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1'/><circle cx='15' cy='6' r='2'/><circle cx='9' cy='12' r='2'/><circle cx='17' cy='18' r='2'/>",
    globe: "<circle cx='12' cy='12' r='9'/><path d='M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z'/>",
    git: "<circle cx='6' cy='5' r='2'/><circle cx='6' cy='19' r='2'/><circle cx='18' cy='7' r='2'/><path d='M6 7v10M18 9c0 5-6 4-12 8'/>",
    upload: "<path d='M12 15V4M7 9l5-5 5 5'/><path d='M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4'/>",
    box: "<path d='M21 8 12 3 3 8v8l9 5 9-5z'/><path d='m3 8 9 5 9-5M12 13v8'/>",
    folder: "<path d='M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'/>",
    phone: "<rect x='7' y='2.5' width='10' height='19' rx='2'/><path d='M11 18h2'/>",
    monitor: "<rect x='3' y='4' width='18' height='12' rx='2'/><path d='M8 20h8M12 16v4'/>",
    code: "<path d='m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14'/>",
    search: "<circle cx='11' cy='11' r='7'/><path d='m20 20-3.5-3.5'/>",
    chev: "<path d='m9 6 6 6-6 6'/>",
    back: "<path d='m15 6-6 6 6 6'/>",
    ext: "<path d='M14 4h6v6M20 4l-9 9'/><path d='M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5'/>",
    check: "<path d='m5 12 5 5 9-10'/>",
    x: "<path d='M6 6l12 12M18 6 6 18'/>",
    alert: "<path d='M10.3 4.2 2.6 17.5A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z'/><path d='M12 9.5v4M12 17h.01'/>",
    info: "<circle cx='12' cy='12' r='9'/><path d='M12 11v5M12 8h.01'/>",
    play: "<path d='M7 5v14l11-7z'/>",
    pause: "<path d='M9 5v14M15 5v14'/>",
    trash: "<path d='M4 7h16M10 11v6M14 11v6M6 7l1 12a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-12M9 7V4h6v3'/>",
    refresh: "<path d='M20 12a8 8 0 1 1-2.3-5.7L20 8M20 3v5h-5'/>",
    download: "<path d='M12 4v11M7 10l5 5 5-5M4 20h16'/>",
    bell: "<path d='M6 16v-5a6 6 0 1 1 12 0v5l1.5 2h-15z'/><path d='M10 20a2 2 0 0 0 4 0'/>",
    edit: "<path d='M4 20h4L19 9l-4-4L4 16z'/><path d='m13 7 4 4'/>",
    file: "<path d='M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z'/><path d='M14 3v5h5'/>",
    log: "<path d='M4 6h16M4 12h10M4 18h13'/>",
    spinner: "<path d='M12 3a9 9 0 1 0 9 9'/>",
    lock: "<rect x='5' y='11' width='14' height='9' rx='2'/><path d='M8 11V8a4 4 0 0 1 8 0v3'/>",
    logout: "<path d='M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 17l5-5-5-5M15 12H4'/>",
    send: "<path d='m4 12 16-8-6 16-2.5-6.5z'/>",
    layers: "<path d='m12 3 9 5-9 5-9-5z'/><path d='m3 13 9 5 9-5'/>",
    users: "<circle cx='9' cy='8' r='3.5'/><path d='M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5'/><path d='M16 4.6a3.5 3.5 0 0 1 0 6.8M18.5 14.8c1.8.8 2.8 2.5 3 5.2'/>",
    target: "<circle cx='12' cy='12' r='9'/><circle cx='12' cy='12' r='5'/><circle cx='12' cy='12' r='1'/>",
  };
  function icon(name, cls = "") {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", `i ${cls}`.trim());
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = ICONS[name] || "";
    return s;
  }

  // ------------------------------------------------------------------ server calls
  async function api(path, opts = {}) {
    const o = { credentials: "same-origin", headers: { "X-Requested-With": "secagent" }, ...opts };
    if (opts.json !== undefined) { o.body = JSON.stringify(opts.json); o.headers["Content-Type"] = "application/json"; o.method = o.method || "POST"; }
    let r;
    try { r = await fetch(path, o); } catch { throw new Error("Can't reach the secagent server. Check that it's running."); }
    if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Please sign in again."); }
    const data = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
    if (!r.ok) throw new Error((data && data.error) || `Something went wrong (${r.status}).`);
    return data;
  }

  // ------------------------------------------------------------------ small components
  function toast(msg, kind = "") {
    const t = h(`div.toast${kind ? "." + kind : ""}`, icon(kind === "err" ? "alert" : "check", "sm"), h("span", msg));
    $("#toasts").append(t);
    setTimeout(() => t.remove(), 4500);
  }

  function confirmDialog({ title, body, confirm = "Confirm", danger = false }) {
    const d = $("#dialog");
    return new Promise(resolve => {
      const done = v => { d.close(); resolve(v); };
      d.replaceChildren(
        h("div.dbody", h("h2", title), body ? h("p", body) : null),
        h("div.dfoot", h("button.btn", { type: "button", onclick: () => done(false) }, "Cancel"),
          h(`button.btn${danger ? ".danger.solid" : ".primary"}`, { type: "button", onclick: () => done(true) }, confirm)));
      d.onclose = () => resolve(false);
      d.showModal();
    });
  }

  // Runs an async action with the button showing it's busy. The button works again when the action ends.
  async function busy(btn, fn, label) {
    const old = [...btn.childNodes];
    btn.disabled = true;
    btn.replaceChildren(icon("spinner", "sm spin"), label || btn.textContent);
    try { return await fn(); } finally { btn.disabled = false; btn.replaceChildren(...old); }
  }

  const fmtTime = s => s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
  function ago(s) {
    if (!s) return "";
    const sec = (Date.now() - new Date(s).getTime()) / 1000;
    if (sec < 0) return future(s);
    if (sec < 45) return "just now";
    if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
    if (sec < 86400) return `${Math.round(sec / 3600)} h ago`;
    if (sec < 172800) return "yesterday";
    return new Date(s).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }
  function future(s) {
    const sec = (new Date(s).getTime() - Date.now()) / 1000;
    if (sec < 60) return "in under a minute";
    if (sec < 3600) return `in ${Math.round(sec / 60)} min`;
    if (sec < 86400) return `in ${Math.round(sec / 3600)} h`;
    return new Date(s).toLocaleString(undefined, { weekday: "short", hour: "numeric", minute: "2-digit" });
  }
  const timeEl = (s, fn = ago) => h("time", { datetime: s || "", title: fmtTime(s) }, fn(s));
  function duration(a, b) {
    if (!a || !b) return "";
    const s = Math.max(0, (new Date(b) - new Date(a)) / 1000);
    return s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  }

  const sevBadge = s => h(`span.badge.sev.${s}`, s);
  const STATUS = { done: "Done", running: "Running", queued: "Queued", failed: "Failed", unauthorized: "Not allowed" };
  const statusBadge = s => h(`span.badge.status.${s}`, h("span.dot"), STATUS[s] || s);
  const gradeBadge = (g, lg) => h(`span.grade${g ? "." + g : ""}${lg ? ".lg" : ""}`, { title: g ? `Grade ${g}` : "" }, g || "–");
  const KIND = { url: ["Website", "globe"], codebase: ["Code", "code"], mobile: ["Mobile app", "phone"], desktop: ["Desktop app", "monitor"],
                 container: ["Container", "box"], "github-pr": ["Pull request", "pr"], git: ["Git repository", "git"], upload: ["Upload", "upload"],
                 image: ["Container", "box"], path: ["Server folder", "folder"], cloud: ["Cloud account", "layers"], host: ["Server", "cpu"], domain: ["Domain", "target"] };
  const kindOf = s => KIND[s.target_type === "github-pr" ? "github-pr" : (s.kind || s.target_type)] || [s.kind || s.target_type, "target"];
  const LEVEL = { passive: "Passive", safe: "Safe", active: "Active" };
  function targetName(t) {
    if (/^host:\/\/(local)?\/?$/.test(t || "")) return "This server";
    const dm = /^domain:\/\/(.+)$/.exec(t || "");
    if (dm) return `${dm[1]} and its subdomains`;
    const sm = /^ssh:\/\/(.+)$/.exec(t || "");
    if (sm) return `Server ${sm[1]}`;
    const m = /^(aws|gcp|azure|k8s):\/\/(.*)$/.exec(t || "");
    if (!m) return t;
    if (m[1] === "aws") return m[2] ? `AWS account (profile ${m[2]})` : "AWS account";
    if (m[1] === "k8s") return m[2] ? `Kubernetes cluster (${m[2]})` : "Kubernetes cluster";
    return m[1] === "gcp" ? `Google Cloud project ${m[2]}` : `Azure subscription ${m[2]}`;
  }

  function sevBar(c) {
    const total = SEV.reduce((a, k) => a + (c?.[k] || 0), 0);
    return h("div.sevbar", { title: SEV.filter(k => c?.[k]).map(k => `${c[k]} ${k}`).join(", ") || "No findings" },
      total ? SEV.filter(k => c[k]).map(k => h(`span.${k}`, { style: `width:${(c[k] / total) * 100}%` })) : null);
  }
  const sevCounts = c => h("div.sevcounts", SEV.map(k => h(`span.${k}`, h("i"), h("b", c?.[k] || 0), k)));

  function pageHead({ back, title, sub, actions }) {
    return h("header.page-head",
      h("div", back ? h("a.crumb", { href: back.href }, icon("back", "sm"), back.label) : null, h("h1", title), sub ? h("p.sub", sub) : null),
      actions?.length ? h("div.row", actions) : null);
  }
  function empty(ic, title, text, action) {
    return h("div.empty", h("div.ic", icon(ic, "lg")), h("h3", title), text ? h("p", text) : null, action || null);
  }
  function errorView(err, retry) {
    return h("div.panel", empty("alert", "This page didn't load", err.message,
      h("button.btn", { onclick: retry }, icon("refresh", "sm"), "Try again")));
  }
  function loading() {
    const bar = (w, hgt = 14) => h("span.skel", { style: `width:${w};height:${hgt}px` });
    return h("div.stack", { "aria-busy": "true", "aria-label": "Loading" },
      h("div.stack-sm", bar("220px", 28), bar("380px")),
      h("div.kpis", [1, 2, 3, 4].map(() => h("div.panel.kpi", bar("60%"), bar("40%", 28)))),
      h("div.panel.panel-body.stack", [1, 2, 3, 4].map(() => bar("100%", 18))));
  }
  const field = (label, control, hint) => h("label.field", h("span", label), control, hint ? h("span.hint", hint) : null);
  const check = (input, label) => h("label.check", input, h("span", label));
  function options(items, value, onPick) {
    const els = items.map(o => h("button.option", { type: "button", role: "radio", "aria-checked": String(o.value === value), disabled: o.disabled || null,
      onclick: () => { els.forEach((b, i) => b.setAttribute("aria-checked", String(items[i].value === o.value))); onPick(o.value); } },
      h("span.t", o.icon ? icon(o.icon, "sm") : null, o.label), o.desc ? h("span.d", o.desc) : null));
    return h("div.options", { role: "radiogroup" }, els);
  }
  const panel = (title, aside, ...body) => h("section.panel", title ? h("div.panel-head", h("h2", title), aside || null) : null, ...body);
  const td = (label, ...kids) => h("td", { "data-l": label }, ...kids);

  // ------------------------------------------------------------------ shell, login, routing
  const NAV = [
    [null, [["", "Overview", "home"], ["new", "New scan", "plus"], ["schedules", "Schedules", "clock"], ["github", "Pull requests", "pr"]]],
    ["Setup", [["scope", "Scope & ownership", "shield"], ["logins", "Test logins", "key"], ["engines", "Engines", "cpu"],
      ["team", "Team", "users", "admin"], ["activity", "Activity log", "log", "admin"], ["settings", "Settings", "sliders"]]],
  ];
  let ME = { role: "admin", username: "owner", name: "Owner" };
  const can = what => ({ admin: true, analyst: what !== "admin", viewer: what === "read" })[ME.role] ?? false;
  function buildNav() {
    $("#nav").replaceChildren(...NAV.flatMap(([label, items]) => [label ? h("div.nav-label", label) : null,
      ...items.filter(([r, , , need]) => (need ? can(need) : true) && !(r === "new" && !can("scan")))
        .map(([r, text, ic]) => h("a", { href: `#/${r}`, "data-r": r }, icon(ic), text))]).filter(Boolean));
  }
  const ALIASES = { scan: "", schedule: "schedules" };
  function markNav(name) {
    const r = name in ALIASES ? ALIASES[name] : name;
    for (const a of $$("#nav a")) {
      const on = a.dataset.r === r;
      a.classList.toggle("on", on);
      on ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
    }
  }

  function showLogin() {
    clearInterval(poll);
    $("#app-view").classList.add("hidden");
    $("#login-view").classList.remove("hidden");
    $("#login-pw").focus();
  }
  $("#login-form").addEventListener("submit", async e => {
    e.preventDefault();
    const err = $("#login-err"); err.textContent = "";
    if (!$("#login-pw").value) { err.textContent = "Enter your password."; return; }
    await busy($("#login-go"), async () => {
      try {
        await api("/api/login", { json: { username: $("#login-user").value.trim(), password: $("#login-pw").value } });
        $("#login-pw").value = "";
        boot();
      } catch (ex) { err.textContent = ex.message; $("#login-pw").select(); }
    }, "Signing in");
  });
  $("#menu-btn").addEventListener("click", () => document.body.classList.add("menu-open"));
  $("#scrim").addEventListener("click", () => document.body.classList.remove("menu-open"));

  const routes = {
    "": overview, new: newScan, scan: scanPage, schedules: schedulesPage, schedule: schedulePage, github: githubPage,
    scope: scopePage, logins: loginsPage, engines: enginesPage, settings: settingsPage, team: teamPage, activity: activityPage,
  };
  let lastRoute = "";
  async function route() {
    clearInterval(poll);
    document.body.classList.remove("menu-open");
    const [name, arg] = location.hash.replace(/^#\/?/, "").split("/");
    markNav(name);
    const main = $("#main");
    const key = location.hash;
    if (key !== lastRoute) { main.replaceChildren(loading()); window.scrollTo(0, 0); }
    lastRoute = key;
    const page = routes[name] || overview;
    try { await page(main, arg ? decodeURIComponent(arg) : arg); }
    catch (err) { if (location.hash === key) main.replaceChildren(errorView(err, route)); }
  }
  window.addEventListener("hashchange", route);
  const go = hash => { if (location.hash === hash) route(); else location.hash = hash; };

  async function boot() {
    try {
      const me = await api("/api/me");
      ME = { ...me.user, must_change: me.must_change };
      $("#version").textContent = `secagent ${me.version}`;
      $("#whoami").textContent = `${ME.name || ME.username} · ${ROLE[ME.role]?.[0] || ME.role}`;
      if (ME.must_change) location.hash = "#/settings";
    } catch { return; }
    buildNav();
    $("#login-view").classList.add("hidden");
    $("#app-view").classList.remove("hidden");
    lastRoute = "";
    route();
  }

  // ------------------------------------------------------------------ overview
  async function overview(main) {
    const [scans, schedules] = await Promise.all([api("/api/scans"), api("/api/schedules")]);
    const latest = {};
    const tkey = t => String(t).replace(/\/+$/, "").toLowerCase();
    for (const s of scans) if (s.status === "done" && !latest[tkey(s.target)]) latest[tkey(s.target)] = s;
    const targets = Object.values(latest).filter(s => s.target_type !== "github-pr");
    const sum = k => targets.reduce((a, s) => a + (s.counts?.[k] || 0), 0);
    const running = scans.filter(s => s.status === "running" || s.status === "queued");

    const qErr = h("p.form-error", { role: "alert" });
    const qInput = h("input", { type: "text", id: "q-url", placeholder: "myshop.com", autocomplete: "off", spellcheck: "false",
      "aria-label": "Website address", inputmode: "url" });
    const qBtn = h("button.btn.primary", { type: "submit", id: "q-go" }, icon("search", "sm"), "Scan");
    const hero = h("section.panel.hero",
      h("div.stack-sm", h("h2", "Scan a website"),
        h("p.muted", "Paste any address. The first check reads only what a visitor can see (HTTPS, certificate, security headers, cookies, outdated scripts), so nothing else is needed. You can go deeper on sites you own afterwards.")),
      h("form", { onsubmit: async e => {
          e.preventDefault(); qErr.textContent = "";
          if (!qInput.value.trim()) { qErr.textContent = "Paste a website address first, like myshop.com."; qInput.focus(); return; }
          await busy(qBtn, async () => {
            try { const r = await api("/api/quick-scan", { json: { url: qInput.value } }); go(`#/scan/${r.id}`); }
            catch (ex) { qErr.textContent = ex.message; qInput.focus(); }
          }, "Starting");
        } },
        h("div.input-icon", icon("globe"), qInput), qBtn),
      qErr);

    const kpi = (label, ic, value, cls, foot, href) => h(href ? "a.panel.kpi" : "div.panel.kpi", href ? { href } : null,
      h("span.label", icon(ic, "sm"), label), h(`span.value${cls ? "." + cls : ""}`, value), h("span.foot", foot));
    const kpis = h("div.kpis",
      kpi("Critical issues", "alert", sum("critical"), sum("critical") ? "crit" : "", "open in the latest scans"),
      kpi("High issues", "alert", sum("high"), sum("high") ? "high" : "", "open in the latest scans"),
      kpi("Targets", "target", targets.length, "", targets.length === 1 ? "site, repo or app scanned" : "sites, repos and apps scanned"),
      kpi("Scheduled rescans", "clock", schedules.filter(s => s.enabled).length, "",
        schedules.length ? `${schedules.filter(s => !s.enabled).length} paused` : "none set up yet", "#/schedules"));

    const LIMIT = 10;
    const listBox = h("div");
    const drawList = all => listBox.replaceChildren(...(all ? scans : scans.slice(0, LIMIT)).map(scanRow),
      ...(scans.length > LIMIT && !all ? [h("div.panel-foot", h("button.btn.ghost.sm", { onclick: () => drawList(true) }, `Show all ${scans.length} scans`))] : []));
    drawList(false);
    const recent = panel("Recent scans", h("a", { href: "#/new" }, "New scan"),
      scans.length ? listBox : empty("search", "No scans yet", "Paste a website address above, or start a code, app or container scan.",
        h("a.btn", { href: "#/new" }, icon("plus", "sm"), "New scan")));

    const risky = [...targets].sort((a, b) => ((b.counts?.critical || 0) * 100 + (b.counts?.high || 0)) - ((a.counts?.critical || 0) * 100 + (a.counts?.high || 0))).slice(0, 6);
    const targetsPanel = panel("Targets by risk", null,
      risky.length ? h("div", risky.map(s => h("a.list-row", { href: `#/scan/${s.id}` }, gradeBadge(s.grade),
        h("div", h("div.title", targetName(s.target)), h("div.meta", `${(s.counts?.critical || 0) + (s.counts?.high || 0)} critical or high`, h("span.dotsep"), timeEl(s.finished || s.created))),
        h("div.end", sevBar(s.counts))))) : h("div.panel-body.muted.small", "Finished scans appear here, riskiest first."));
    const upcoming = schedules.filter(s => s.enabled && s.next_run).sort((a, b) => a.next_run.localeCompare(b.next_run)).slice(0, 4);
    const schedPanel = panel("Next rescans", h("a", { href: "#/schedules" }, "All schedules"),
      upcoming.length ? h("div", upcoming.map(s => h("a.list-row", { href: `#/schedule/${s.id}` }, icon("clock"),
        h("div", h("div.title", s.name), h("div.meta", s.describe)), h("div.end", timeEl(s.next_run, future))))) :
        h("div.panel-body.stack-sm", h("p.muted.small", "Rescan a site every night or week and get told only about new issues."),
          h("div", h("a.btn.sm", { href: "#/schedules" }, icon("plus", "sm"), "Set up a schedule"))));

    main.replaceChildren(
      pageHead({ title: "Overview", sub: running.length ? `${running.length} scan${running.length > 1 ? "s" : ""} running now.` : "Where your sites, code and apps stand.",
        actions: [h("a.btn", { href: "#/new" }, icon("plus", "sm"), "New scan")] }),
      hero, kpis,
      h("div.split.section", recent, h("div.stack", targetsPanel, schedPanel)));
    if (running.length) poll = setInterval(route, 4000);
  }

  function scanRow(s) {
    const [kind, ic] = kindOf(s);
    const busyNow = s.status === "running" || s.status === "queued";
    return h("a.list-row", { href: `#/scan/${s.id}` },
      s.grade && s.status === "done" ? gradeBadge(s.grade) : h("span.grade", busyNow ? icon("spinner", "sm spin") : icon(s.status === "done" ? "check" : "alert", "sm")),
      h("div", h("div.title", targetName(s.target)),
        h("div.meta", h("span.row", { style: "gap:5px" }, icon(ic, "sm"), kind), h("span.dotsep"), LEVEL[s.level] || s.level, h("span.dotsep"), timeEl(s.created),
          s.schedule_id ? [h("span.dotsep"), "scheduled"] : null)),
      h("div.end", s.status === "done" ? [deltaEl(s), sevBar(s.counts)] : statusBadge(s.status)));
  }
  function deltaEl(s) {
    if (s.new === null || s.new === undefined) return null;
    const pr = s.target_type === "github-pr";
    if (!s.new && !s.fixed) return h("span.delta.muted", pr ? "nothing added" : "no change");
    return h("span.delta", s.new ? h("span.up", pr ? `+${s.new} added` : `+${s.new} new`) : null, s.fixed ? h("span.down", `${s.fixed} fixed`) : null);
  }

  // ------------------------------------------------------------------ new scan
  async function newScan(main) {
    const [profiles, scope, droid, ios, win] = await Promise.all([api("/api/auth-profiles"), api("/api/scope"),
      api("/api/android").catch(() => ({ adb: false, devices: [], emulators: [], mobsf: false })),
      api("/api/ios").catch(() => ({ xcrun: false, booted: [] })),
      api("/api/windows").catch(() => ({ windows: false, sandbox: false, host_allowed: false }))]);
    const state = { type: "url", level: "passive", android: "", ios: "", win: "" };
    const TYPES = [
      { value: "url", label: "Website", icon: "globe", desc: "A site or web app, by its address" },
      { value: "git", label: "Git repository", icon: "git", desc: "Cloned read-only; no code is run" },
      { value: "upload", label: "Upload a file", icon: "upload", desc: "Zipped code, APK, IPA or desktop app" },
      { value: "image", label: "Container image", icon: "box", desc: "Like nginx:1.27; needs Trivy or Grype" },
      { value: "cloud", label: "Cloud account", icon: "layers", desc: "AWS, Google Cloud, Azure or Kubernetes settings, read-only" },
      { value: "host", label: "Server", icon: "cpu", desc: "This server or another over SSH: ports, SSH, updates, read-only" },
      { value: "domain", label: "Domain", icon: "target", desc: "Every subdomain: certificates, takeover risks, open ports" },
      { value: "path", label: "Server folder", icon: "folder", desc: "Only if the admin turned this on" },
    ];
    const PH = { domain: "myshop.com", url: "myshop.com", git: "https://github.com/me/my-app", image: "myapp:1.4", path: "/srv/code/my-app" };
    const LABEL = { domain: "Domain", url: "Website address", git: "Repository URL", image: "Image name", path: "Folder on the server" };
    const CLOUDS = { aws: ["Amazon Web Services", "AWS profile", "Optional; leave empty for the server's default credentials", "audit"],
      gcp: ["Google Cloud", "Project ID", "Like my-shop-prod", "my-shop-prod"],
      azure: ["Microsoft Azure", "Subscription ID", "From the Azure portal's Subscriptions page", "00000000-0000-0000-0000-000000000000"],
      k8s: ["Kubernetes", "kubectl context", "Optional; leave empty for the server's current context", "prod-cluster"] };
    const CLOUD_NOTE = {
      cloud: "secagent uses the credentials already signed in on this server (aws, gcloud or az). It only lists and reads settings, and never changes anything. Use a read-only identity: AWS SecurityAudit, Google Security Reviewer, or Azure Reader.",
      k8s: "secagent uses the server's kubeconfig. It only lists and reads objects (workloads, roles, network policies, services) and never changes anything. Secret values are never read. Use a read-only identity, like a service account bound to the built-in view role plus permission to list roles." };
    const cloudNote = h("p.muted.small", CLOUD_NOTE.cloud);
    let cloudProvider = "aws";
    const cloudAcct = h("input", { type: "text", id: "t-cloud-acct", autocomplete: "off", spellcheck: "false", placeholder: CLOUDS.aws[3] });
    const cloudAcctLabel = h("span", CLOUDS.aws[1]);
    const cloudAcctHint = h("span.hint", CLOUDS.aws[2]);
    const cloudSec = h("div.stack.hidden",
      h("div.seg.fill", { role: "radiogroup", "aria-label": "Cloud provider" }, Object.entries(CLOUDS).map(([k, v]) =>
        h("button", { type: "button", role: "radio", "aria-checked": String(k === "aws"), "data-k": k, onclick: e => {
          cloudProvider = k;
          $$("button", e.currentTarget.parentElement).forEach(b => b.setAttribute("aria-checked", String(b.dataset.k === k)));
          cloudAcctLabel.textContent = v[1]; cloudAcctHint.textContent = v[2]; cloudAcct.placeholder = v[3];
          cloudNote.textContent = CLOUD_NOTE[k === "k8s" ? "k8s" : "cloud"];
        } }, v[0]))),
      h("label.field", cloudAcctLabel, cloudAcct, cloudAcctHint),
      h("div.callout", icon("info"), h("div.grow", cloudNote)));
    // ---- server self-check (this machine, or another one over SSH with the server's own key)
    let hostMode = "local";
    const sshInput = h("input", { type: "text", id: "t-ssh", autocomplete: "off", spellcheck: "false", placeholder: "deploy@vps.example.com" });
    const sshField = h("label.field.hidden", h("span", "SSH address"), sshInput,
      h("span.hint", "user@server, or user@server:port. Uses the SSH key already set up on this server; no password is asked or stored."));
    const hostSec = h("div.stack.hidden",
      h("div.seg.fill", { role: "radiogroup", "aria-label": "Which server" }, [["local", "This server"], ["ssh", "Another server (SSH)"]].map(([k, label]) =>
        h("button", { type: "button", role: "radio", "aria-checked": String(k === "local"), "data-k": k, onclick: e => {
          hostMode = k;
          $$("button", e.currentTarget.parentElement).forEach(b => b.setAttribute("aria-checked", String(b.dataset.k === k)));
          sshField.classList.toggle("hidden", k !== "ssh");
        } }, label))),
      sshField,
      h("div.callout", icon("info"), h("div.grow", h("p.muted.small", "Checks open databases and ports, Docker ports that skip the firewall, SSH login settings, the firewall, brute-force protection, waiting security updates, extra root accounts and risky files. It also reads the last 7 days of SSH and web logs for attacks: password guessing, break-ins, attack scanners, injection attempts and downloaded secret files. And it looks for malware: web shells, crypto miners, back doors in cron and rootkit tricks. It only reads; nothing on the server is changed. Run secagent as root for the full check."))));
    const domainSec = h("div.callout.hidden", icon("info"), h("div.grow", h("p.muted.small",
      "Finds the names under your domain from public certificate logs and common names, then checks each one: expired or expiring certificates, subdomains someone could take over, and databases or admin ports open to the internet. Put it on a schedule to hear about new subdomains and newly open ports.")));
    const targetInput = h("input", { type: "text", id: "t-target", placeholder: PH.url, autocomplete: "off", spellcheck: "false" });
    const fileInput = h("input", { type: "file", id: "t-file", accept: ".zip,.apk,.aab,.xapk,.apks,.ipa,.exe,.dll,.msi,.dmg,.pkg,.appimage,.deb,.rpm,.jar,.asar,.so,.dylib" });
    const targetLabel = h("span", LABEL.url);
    const targetField = h("label.field", targetLabel, targetInput);
    const fileField = h("label.field.hidden", h("span", "File"), fileInput, h("span.hint", "Up to the server's upload limit. The file is deleted when the scan ends."));

    const LEVELS = [
      { value: "passive", label: "Passive", icon: "globe", desc: "Reads what any visitor sees. No setup needed." },
      { value: "safe", label: "Safe", icon: "shield", desc: "Adds exposed-file checks, a crawl and logged-in checks. Host must be in your scope." },
      { value: "active", label: "Active", icon: "target", desc: "Real attack tests, logged in if you pick a login (ZAP active scan, Nmap). Needs ownership proof. Use staging." },
    ];
    const authorized = h("input", { type: "checkbox", id: "t-auth" });
    const profileBoxes = profiles.map(p => check(h("input", { type: "checkbox", value: p.id, class: "t-prof" }),
      h("span", `${p.name} `, h("span.muted", `(${p.config.host})`), p.secret_present ? null : h("span.form-error", " password variable not set on the server"))));
    const attackMinutes = h("select", { id: "t-attack-min" }, [15, 30, 60, 120].map(m =>
      h("option", { value: m, selected: m === 30 }, m < 60 ? `${m} minutes` : `${m / 60} hour${m > 60 ? "s" : ""}`)));
    const attack = h("div.callout.warn.hidden", icon("target"),
      h("div.grow",
        h("div", h("b", "Attack scan"), h("p.muted", "ZAP tries real attacks (SQL injection, cross-site scripting, path traversal and more) on every page it finds, logged in when you pick a test login. It never opens links that log out, delete, pay or reset, leaves crash tests off, and sends about four requests a second. Point it at staging: it can fill forms with junk data.")),
        h("div.grid2", field("Stop the attack scan after", attackMinutes), h("span"))));
    const web = h("div.form-section",
      h("div.title", h("b", "How deep"), h("span", "Deeper levels send more requests, so they need your permission.")),
      options(LEVELS, "passive", v => { state.level = v; attack.classList.toggle("hidden", v !== "active"); }),
      attack,
      scope.length ? null : h("div.callout.warn", icon("info"), h("div.grow", h("p", "Your scope is empty, so only Passive will run. Add hosts you own under ", h("a", { href: "#/scope" }, "Scope & ownership"), "."))),
      h("div.grid2",
        h("div.field", h("span", "Log in as"), profileBoxes.length ? h("div.stack-sm", profileBoxes) : h("span.hint", h("a", { href: "#/logins" }, "Add a test login"), " to scan pages behind a sign-in.")),
        h("div.stack-sm",
          field("OpenAPI or Swagger spec URL", h("input", { type: "text", id: "t-spec", placeholder: "https://staging.myshop.com/openapi.json" }), "Optional. Tests each endpoint for missing login and, with two test logins, for one user reading another's data."),
          field("GraphQL endpoint", h("input", { type: "text", id: "t-graphql", placeholder: "https://staging.myshop.com/graphql" }), "Optional. Common paths like /graphql are found on their own."))));

    // ---- running an Android app on an emulator (uploaded .apk only)
    const RUNNERS = [
      { value: "", label: "Don't run it", icon: "x", desc: "Check the package only (static analysis)." },
      { value: "adb", label: "Emulator on this server", icon: "phone",
        desc: droid.adb ? (droid.emulators.length ? `Uses ${droid.emulators[0]}${droid.emulators.length > 1 ? ` (+${droid.emulators.length - 1} more)` : ""}.` : "No emulator is running right now; start one first.")
          : "Needs adb on the server (Android platform-tools).", disabled: !droid.adb },
      { value: "mobsf", label: "MobSF with an emulator", icon: "layers",
        desc: droid.mobsf ? "Adds Frida hooks and TLS tests (pinning, bad certificates)." : "Needs MOBSF_URL and MOBSF_API_KEY on the server.", disabled: !droid.mobsf },
    ];
    const deviceInput = h("input", { type: "text", id: "t-device", placeholder: droid.emulators[0] || "emulator-5554", autocomplete: "off", spellcheck: "false" });
    const waitSel = h("select", { id: "t-wait" }, [30, 60, 120, 300].map(n => h("option", { value: n }, n < 60 ? `${n} seconds` : `${n / 60} minute${n > 60 ? "s" : ""}`)));
    const deviceField = field("Device", deviceInput, "Leave empty to use the first emulator. Real phones are refused.");
    const androidSec = h("div.form-section.hidden",
      h("div.title", h("b", "Run the app"), h("span", "Install it on an emulator and watch what it really does.")),
      options(RUNNERS, "", v => { state.android = v; androidOpts.classList.toggle("hidden", !v); deviceField.classList.toggle("hidden", v !== "adb"); }),
      h("div.stack-sm.hidden", { id: "t-android-opts" },
        h("div.grid2", deviceField, field("Keep it running for", waitSel, "Longer runs catch more network calls and log lines.")),
        h("p.muted.small", "secagent installs the app, opens each screen other apps can open (except ones named like delete, pay or logout), reads data providers, watches the system log and network connections, then checks the app's saved files for passwords and tokens. The app is uninstalled afterwards.")));
    const androidOpts = androidSec.querySelector("#t-android-opts");
    // ---- running an iOS simulator build (uploaded .zip of the .app, or .ipa)
    const IOS_RUNNERS = [
      { value: "", label: "Don't run it", icon: "x", desc: "Check the package only (static analysis)." },
      { value: "sim", label: "iOS Simulator on this Mac", icon: "phone", disabled: !ios.xcrun || !ios.booted.length,
        desc: !ios.xcrun ? "Needs the server to be a Mac with Xcode." : ios.booted.length ? `Uses ${ios.booted[0].name}.` : "No simulator is running; open Simulator.app first." },
    ];
    const iosWait = h("select", { id: "t-ios-wait" }, [30, 60, 120, 300].map(n => h("option", { value: n }, n < 60 ? `${n} seconds` : `${n / 60} minute${n > 60 ? "s" : ""}`)));
    const iosOpts = h("div.stack-sm.hidden",
      h("div.grid2", field("Keep it running for", iosWait, "Longer runs catch more log lines and connections."), h("span")),
      h("p.muted.small", "The simulator only runs simulator builds (from Xcode with a simulator selected), not App Store or device .ipa files. secagent installs the app, opens its custom links with an odd value, watches its log and connections, then checks its saved files and keychain items. It's uninstalled afterwards."));
    const iosSec = h("div.form-section.hidden",
      h("div.title", h("b", "Run the app"), h("span", "Install it in the iOS Simulator and watch what it really does.")),
      options(IOS_RUNNERS, "", v => { state.ios = v; iosOpts.classList.toggle("hidden", !v); }), iosOpts);
    // ---- running a Windows app (uploaded .exe or .msi)
    const WIN_RUNNERS = [
      { value: "", label: "Don't run it", icon: "x", desc: "Check the file only (static analysis)." },
      { value: "sandbox", label: "Windows Sandbox", icon: "box", disabled: !win.sandbox,
        desc: win.sandbox ? "A throwaway Windows that's wiped afterwards. Recommended." : win.windows ? "Turn on the Windows Sandbox feature on the server first." : "Needs the server to run Windows 10/11 Pro with Windows Sandbox." },
      { value: "host", label: "The server itself", icon: "monitor", disabled: !win.host_allowed,
        desc: win.host_allowed ? "Runs under the server's account. Only for your own trusted builds." : "Off unless the admin sets SECAGENT_WINDOWS_ALLOW_HOST=1." },
    ];
    const winWait = h("select", { id: "t-win-wait" }, [30, 60, 120, 300].map(n => h("option", { value: n }, n < 60 ? `${n} seconds` : `${n / 60} minute${n > 60 ? "s" : ""}`)));
    const winNet = h("input", { type: "checkbox", id: "t-win-net" });
    const winInstall = h("input", { type: "checkbox", id: "t-win-install" });
    const winOpts = h("div.stack-sm.hidden",
      h("div.grid2", field("Keep it running for", winWait, "Longer runs catch more connections and files."),
        h("div.stack-sm", { style: "align-content:end" },
          check(winInstall, "It's an installer (Windows Sandbox only; .msi always is)"),
          check(winNet, "Turn networking off in the sandbox"))),
      h("p.muted.small", "secagent starts the app and records its network connections, open ports, the programs and DLLs it loads, the files it writes and any autostart entries or services it adds. Then it checks for plain-text connections, ports open to the network, saved passwords, DLL hijacking and files ordinary users can change. Windows Sandbox is closed and wiped afterwards."));
    const winSec = h("div.form-section.hidden",
      h("div.title", h("b", "Run the app"), h("span", "Start it on Windows and watch what it really does.")),
      options(WIN_RUNNERS, "", v => { state.win = v; winOpts.classList.toggle("hidden", !v); }), winOpts);
    const fileKind = () => {
      const n = state.type !== "upload" ? "" : fileInput.files[0]?.name || "";
      return /\.apk$/i.test(n) ? "apk" : /\.(ipa|zip)$/i.test(n) ? "ios" : /\.(exe|msi)$/i.test(n) ? "win" : "";
    };
    const showRunners = () => {
      androidSec.classList.toggle("hidden", fileKind() !== "apk");
      iosSec.classList.toggle("hidden", fileKind() !== "ios");
      winSec.classList.toggle("hidden", fileKind() !== "win");
    };
    fileInput.addEventListener("change", showRunners);

    function setType(v) {
      state.type = v;
      showRunners();
      targetLabel.textContent = LABEL[v] || "";
      targetInput.placeholder = PH[v] || "";
      targetField.classList.toggle("hidden", v === "upload" || v === "cloud" || v === "host");
      cloudSec.classList.toggle("hidden", v !== "cloud");
      hostSec.classList.toggle("hidden", v !== "host");
      domainSec.classList.toggle("hidden", v !== "domain");
      fileField.classList.toggle("hidden", v !== "upload");
      web.classList.toggle("hidden", v !== "url");
    }
    const err = h("p.form-error", { role: "alert" });
    const goBtn = h("button.btn.primary.lg", { type: "submit", id: "t-go" }, icon("play", "sm"), "Start scan");
    const form = h("form.panel", { novalidate: true, onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        const fd = new FormData();
        fd.append("target_type", state.type);
        fd.append("level", state.type === "url" ? state.level : "passive");
        fd.append("confirmed", authorized.checked);
        fd.append("profile", $("#t-profile").value);
        fd.append("ai", $("#t-ai").checked);
        fd.append("offline", $("#t-offline").checked);
        fd.append("sbom", $("#t-sbom").checked);
        if (state.type === "upload") { if (!fileInput.files[0]) { err.textContent = "Choose a file to scan."; return; } fd.append("file", fileInput.files[0]); }
        else if (state.type === "cloud") {
          const acct = cloudAcct.value.trim();
          if (!["aws", "k8s"].includes(cloudProvider) && !acct) { err.textContent = `Enter the ${CLOUDS[cloudProvider][1].toLowerCase()}.`; cloudAcct.focus(); return; }
          if (!authorized.checked) { err.textContent = "Tick the box to confirm this is your account or you may audit it."; return; }
          fd.append("target", `${cloudProvider}://${acct}`);
        }
        else if (state.type === "host") {
          const addr = sshInput.value.trim().replace(/^ssh:\/\//, "");
          if (hostMode === "ssh" && !addr) { err.textContent = "Enter the SSH address, like deploy@vps.example.com."; sshInput.focus(); return; }
          if (!authorized.checked) { err.textContent = "Tick the box to confirm this is your server or you may audit it."; return; }
          fd.append("target", hostMode === "ssh" ? `ssh://${addr}` : "host://local");
        }
        else { if (!targetInput.value.trim()) { err.textContent = `Enter the ${(LABEL[state.type] || "target").toLowerCase()}.`; targetInput.focus(); return; } fd.append("target", targetInput.value.trim()); }
        if (state.type === "domain" && !authorized.checked) { err.textContent = "Tick the box to confirm this domain is yours or you may test it."; return; }
        if (state.type === "url") {
          fd.append("auth_profiles", $$(".t-prof:checked").map(x => x.value).join(","));
          fd.append("api_spec", ($("#t-spec").value || "").trim());
          fd.append("graphql", ($("#t-graphql").value || "").trim());
          if (state.level !== "passive" && !authorized.checked) { err.textContent = "Tick the box to confirm you own this target or may test it."; return; }
          if (state.level === "active") fd.append("zap_active_minutes", attackMinutes.value);
        }
        if (state.type === "upload" && state.android && !androidSec.classList.contains("hidden")) {
          if (!authorized.checked) { err.textContent = "Tick the box to confirm you own this app or may test it."; return; }
          fd.append("android", state.android);
          fd.append("android_device", deviceInput.value.trim());
          fd.append("android_wait", waitSel.value);
        }
        if (state.type === "upload" && state.ios && !iosSec.classList.contains("hidden")) {
          if (!authorized.checked) { err.textContent = "Tick the box to confirm you own this app or may test it."; return; }
          fd.append("ios", state.ios);
          fd.append("android_wait", iosWait.value);
        }
        if (state.type === "upload" && state.win && !winSec.classList.contains("hidden")) {
          if (!authorized.checked) { err.textContent = "Tick the box to confirm you own this app or may test it."; return; }
          fd.append("windows", state.win);
          fd.append("android_wait", winWait.value);
          fd.append("windows_install", winInstall.checked);
          fd.append("windows_no_network", winNet.checked);
        }
        await busy(goBtn, async () => {
          try { const r = await api("/api/scans", { method: "POST", body: fd }); go(`#/scan/${r.id}`); }
          catch (ex) { err.textContent = ex.message; }
        }, "Starting");
      } },
      h("div.form-section", h("div.title", h("b", "What to scan")), options(TYPES, "url", setType), targetField, fileField, cloudSec, hostSec, domainSec),
      web, androidSec, iosSec, winSec,
      h("div.form-section", h("div.title", h("b", "Options")),
        h("div.grid2",
          field("Depth", h("select", { id: "t-profile" }, h("option", { value: "quick" }, "Quick: fast engines only"),
            h("option", { value: "standard", selected: true }, "Standard"), h("option", { value: "deep" }, "Deep: every engine, slowest"))),
          h("div.stack-sm", { style: "align-content:end" },
            check(h("input", { type: "checkbox", id: "t-sbom" }), "Also produce an SBOM (software bill of materials)"),
            check(h("input", { type: "checkbox", id: "t-offline" }), "Offline: skip vulnerability-database lookups"))),
        check(h("input", { type: "checkbox", id: "t-ai" }), h("span", "AI triage with DeepSeek ", h("span.muted", "(sends redacted findings and short code excerpts to the DeepSeek API)")))),
      h("div.form-section",
        check(authorized, "I own this target or have written permission to test it."),
        err, h("div.form-actions", goBtn, h("span.muted.small", "You can leave this page; the scan keeps running."))));
    main.replaceChildren(pageHead({ title: "New scan", sub: "Scan a website, a code repository, a mobile or desktop app, a container image or a cloud account. Only scan what you own or are authorized to test." }), form);
    setType("url");
  }

  // ------------------------------------------------------------------ scan detail
  async function scanPage(main, id) {
    const s = await api(`/api/scans/${id}`);
    const running = s.status === "queued" || s.status === "running";
    const [kind, kic] = kindOf(s);
    const pr = s.options?.pr;
    const back = s.schedule_id ? { href: `#/schedule/${s.schedule_id}`, label: "Schedule" } : pr ? { href: "#/github", label: "Pull requests" } : { href: "#/", label: "Overview" };
    markNav(s.schedule_id ? "schedules" : pr ? "github" : "");

    const actions = [];
    if (s.schedule_id) actions.push(h("a.btn", { href: `#/schedule/${s.schedule_id}` }, icon("clock", "sm"), "Open schedule"));
    else if (!["upload", "github-pr"].includes(s.target_type) && !running) actions.push(h("a.btn", { href: `#/schedules/from-${id}` }, icon("clock", "sm"), "Rescan on a schedule"));
    if (pr && /^https:\/\//.test(pr.html_url || "")) actions.push(h("a.btn", { href: pr.html_url, target: "_blank", rel: "noopener noreferrer" }, icon("ext", "sm"), "Open on GitHub"));
    actions.push(h("button.btn.ghost.icon", { title: "Delete scan", "aria-label": "Delete scan", disabled: running, onclick: async () => {
      if (!await confirmDialog({ title: "Delete this scan?", body: "Its reports are deleted too. This can't be undone.", confirm: "Delete", danger: true })) return;
      try { await api(`/api/scans/${id}`, { method: "DELETE" }); toast("Scan deleted."); go(back.href); } catch (e) { toast(e.message, "err"); }
    } }, icon("trash")));

    const head = h("section.panel",
      h("div.scan-head",
        s.status === "done" && s.grade ? gradeBadge(s.grade, true) : h("span.grade.lg", running ? icon("spinner", "lg spin") : icon("alert", "lg")),
        h("div",
          h("div.target", pr ? `${pr.repo} #${pr.number}` : targetName(s.target)),
          h("div.facts", h("span", icon(kic, "sm"), kind), s.target_type === "url" ? h("span", icon("shield", "sm"), `${LEVEL[s.level] || s.level} level`) : null,
            s.level === "active" && s.target_type === "url" ? h("span", icon("target", "sm"), `Attack scan, up to ${s.options?.zap_active_minutes || 30} min`) : null,
            s.options?.ios_simulator ? h("span", icon("phone", "sm"), "Ran in the iOS Simulator") : null,
            s.options?.windows_run ? h("span", icon("monitor", "sm"), s.options.windows_run === "sandbox" ? "Ran in Windows Sandbox" : "Ran on the server") : null,
            s.options?.android ? h("span", icon("phone", "sm"), s.options.android === "mobsf" ? "Ran on MobSF's emulator" : `Ran on ${s.options.android_device === "auto" ? "an emulator" : s.options.android_device}`) : null,
            h("span", icon("clock", "sm"), "Started ", timeEl(s.created)), s.finished && s.started ? h("span", `Took ${duration(s.started, s.finished)}`) : null,
            statusBadge(s.status))),
        h("div.end", actions)),
      pr ? h("div.summary", h("p", h("b", pr.title || "Pull request"), ` by ${pr.author || "unknown"}, comparing ${pr.base_sha.slice(0, 7)} with ${pr.head_sha.slice(0, 7)}.`)) : null,
      running ? h("div.summary", h("div.progress", h("span")), h("p.muted", s.status === "queued" ? "Waiting for a free slot. This page updates by itself." : "Scanning. This page updates by itself, and you can leave it.")) : null,
      s.status === "done" ? h("div.summary", s.summary ? h("p", s.summary) : null, sevCounts(s.counts), sevBar(s.counts)) : null);

    const parts = [pageHead({ back, title: "Scan results" }), head];
    if (s.error) parts.push(h("div.callout.err.section", icon("alert"), h("div.grow", h("b", s.status === "unauthorized" ? "This scan wasn't allowed" : "This scan didn't finish"), h("p", s.error),
      s.status === "unauthorized" ? h("div", h("a.btn.sm", { href: "#/scope" }, icon("shield", "sm"), "Open Scope & ownership")) : null)));
    if (s.diff) parts.push(diffCallout(s));
    if (s.target_type === "url" && s.level === "passive" && s.status === "done" && !s.schedule_id) parts.push(await deeperCallout(s));

    const pathsBox = h("div");
    const tabsBox = h("section.panel.section");
    parts.push(pathsBox, tabsBox);
    main.replaceChildren(...parts);

    const data = s.status === "done" ? await api(`/api/scans/${id}/findings`).catch(() => null) : null;
    if (data) {
      [data.ticketCfg, data.tickets] = await Promise.all([api("/api/tickets/config").catch(() => ({})), api(`/api/scans/${id}/tickets`).catch(() => ({}))]);
      data.scanId = id;
    }
    const fresh = s.diff && !s.diff.baseline ? new Set(s.diff.new.map(x => x.fingerprint)) : new Set();
    if (data?.chains?.length) pathsBox.replaceChildren(attackPaths(data.chains, q => { findingsQuery = q; pick("findings"); }));
    const tabs = [];
    let findingsQuery = "";
    if (data) tabs.push(["findings", "Findings", data.findings.length, () => { const q = findingsQuery; findingsQuery = ""; return findingsView(data, fresh, q); }]);
    if (data && (s.kind || s.target_type) === "domain") tabs.push(["surface", "Subdomains", data.findings.filter(f => f.rule_id === "surface.subdomain").length, () => surfaceView(data, fresh)]);
    if (data?.owasp?.length) tabs.push(["owasp", "OWASP", null, () => owaspView(data.owasp, q => { findingsQuery = q; pick("findings"); })]);
    if (data?.compliance?.length) tabs.push(["compliance", "Compliance", null, () => h("div",
      h("div.callout.section", { style: "margin:16px 20px 0" }, icon("info"), h("div.grow", h("p.small", "Evidence for PCI DSS, ISO 27001 and CIS Controls from this scan, to bring to an audit and to see what to fix first. It isn't a certification: each framework also covers policies, processes and people. Printable versions are under Reports."))),
      owaspView(data.compliance, (q, c) => { findingsQuery = "ids:" + (c.finding_ids || []).join(","); pick("findings"); }, "controls"))]);
    tabs.push(["log", "Activity", null, () => h("pre.log", s.log || "Waiting to start…")]);
    if (data) tabs.push(["engines", "Engines", data.engines.length, () => enginesView(data)]);
    if (s.reports?.length) tabs.push(["reports", "Reports", s.reports.length, () => reportsView(id, s.reports)]);
    if (s.target_type === "git" && s.status === "done") tabs.push(["fixes", "Fixes", null, () => fixesView(s)]);
    const body = h("div");
    const tabBtns = tabs.map(([key, label, n, render]) => h("button", { type: "button", role: "tab", "aria-selected": "false", onclick: () => pick(key) }, label, n !== null ? h("span.n", n) : null));
    function pick(key) {
      tabs.forEach(([k], i) => tabBtns[i].setAttribute("aria-selected", String(k === key)));
      body.replaceChildren(tabs.find(t => t[0] === key)[3]());
      const pre = $("pre.log", body); if (pre && running) pre.scrollTop = pre.scrollHeight;
    }
    tabsBox.replaceChildren(h("div.tabs", { role: "tablist" }, tabBtns), body);
    pick(data ? "findings" : "log");

    if (running) poll = setInterval(async () => {
      const n = await api(`/api/scans/${id}`).catch(() => null);
      if (!n) return;
      const pre = $("pre.log", main);
      if (pre) { const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30; pre.textContent = n.log || "Waiting to start…"; if (atEnd) pre.scrollTop = pre.scrollHeight; }
      if (n.status !== s.status && !(n.status === "running" && s.status === "queued")) route();
    }, 2000);
  }

  function attackPaths(chains, show) {
    return h("section.panel.section.paths",
      h("div.panel-head", h("div", h("h2", `Attack paths (${chains.length})`),
        h("p.muted.small", "Findings that together let an attacker go further than any one of them. Fix the step named under each to break it."))),
      h("div.pathlist", chains.map(ch => h(`article.path.${ch.severity}`,
        h("div.path-head", sevBadge(ch.severity), h("h3", ch.title)),
        h("p.muted", ch.why),
        h("ol.steps", ch.steps.map((st, i) => h("li",
          h("button.linkish", { type: "button", title: "Show this finding", onclick: () => show(st.title) }, st.title),
          ch.steps.every(x => x.label === st.label) ? null : h("span.step-label", st.label), h("span.floc", st.location)))),
        h("div.path-fix", icon("shieldcheck", "sm"), h("span", h("b", "Break it: "), ch.fix))))));
  }

  function surfaceView(data, fresh) {
    const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    const hosts = data.findings.filter(f => f.rule_id === "surface.subdomain").map(f => {
      const probs = data.findings.filter(x => x.rule_id !== "surface.subdomain" && (x.location === f.location || x.location.startsWith(f.location + ":")));
      const worst = probs.reduce((w, x) => RANK[x.severity] > RANK[w] ? x.severity : w, "info");
      return { name: f.location, where: f.evidence || "", probs, worst, isNew: fresh.has(f.fingerprint) };
    }).sort((a, b) => RANK[b.worst] - RANK[a.worst] || b.probs.length - a.probs.length || a.name.localeCompare(b.name));
    function short(p) {
      const port = /^(.+?) is reachable .*\(port (\d+)\)/.exec(p.title);
      if (port) return `${port[1]} open to the internet (port ${port[2]})`;
      const svc = /\(([^)]+)\)$/.exec(p.title);
      return { "surface.takeover": `Can be taken over${svc ? " via " + svc[1] : ""}`, "surface.dangling-cname": "Points to a name that no longer exists",
        "surface.cert-expired": "Certificate expired", "surface.cert-expiring": "Certificate expires soon", "surface.cert-untrusted": "Certificate not trusted by browsers",
        "surface.internal-name-exposed": "Sounds internal" }[p.rule_id] || p.title;
    }
    if (!hosts.length) return empty("target", "No live names found", "Nothing under this domain answered.");
    return h("div.table-wrap", h("table.rtable",
      h("thead", h("tr", ["Name", "Points to", "Problems"].map(x => h("th", x)))),
      h("tbody", hosts.map(x => h("tr",
        td("Name", h("b", x.name), x.isNew ? h("span.badge.newtag", { style: "margin-left:8px" }, "New") : null),
        td("Points to", h("span.muted.mono.small", x.where || "–")),
        td("Problems", x.probs.length ? h("span.row", { style: "gap:8px;flex-wrap:wrap" }, sevBadge(x.worst),
          h("span.small", x.probs.sort((a, b) => RANK[b.severity] - RANK[a.severity]).map(short).slice(0, 3).join(" · ") + (x.probs.length > 3 ? ` and ${x.probs.length - 3} more` : "")))
          : h("span.muted", "None found")))))));
  }

  function diffCallout(s) {
    const d = s.diff;
    if (s.target_type === "github-pr") return h("div.callout.section", icon("pr"), h("div.grow",
      h("div.sevcounts", h("span", h("b", d.new.length), " added by this pull request"), h("span", h("b", d.fixed.length), " fixed by it"), h("span", h("b", d.still_open), " older, not caused by it")),
      fixedList(d)));
    if (d.baseline) return h("div.callout.section", icon("info"), h("div.grow", h("b", "First run of this schedule"), h("p.muted", "These findings are the starting point. Later runs flag only what changes.")));
    return h(`div.callout.section${d.new.length ? ".warn" : ".ok"}`, icon(d.new.length ? "alert" : "check"), h("div.grow",
      h("b", d.new.length ? `${d.new.length} new since the last run` : "Nothing new since the last run"),
      h("div.sevcounts", h("span", h("b", d.fixed.length), " fixed"), h("span", h("b", d.still_open), " still open"),
        d.previous_scan ? h("a", { href: `#/scan/${d.previous_scan}` }, "Open the previous run") : null),
      fixedList(d)));
  }
  const fixedList = d => d.fixed.length ? h("details", h("summary.muted.small", { style: "cursor:pointer" }, `What was fixed (${d.fixed.length})`),
    h("ul.small", { style: "margin:8px 0 0;padding-left:18px" }, d.fixed.map(x => h("li", `${x.title} `, h("span.muted", `(${x.severity}, ${x.location})`))))) : null;

  async function deeperCallout(s) {
    const host = new URL(s.target).hostname;
    const profiles = await api("/api/auth-profiles").catch(() => []);
    const mine = profiles.filter(p => p.config.host === host || ((p.config.host || "").startsWith("*.") && host.endsWith(p.config.host.slice(1))));
    const ok = h("input", { type: "checkbox", id: "deep-ok" });
    const err = h("p.form-error", { role: "alert" });
    const btn = h("button.btn.primary", { type: "button", id: "deep-go" }, icon("shield", "sm"), "Run a Safe scan");
    btn.addEventListener("click", async () => {
      err.textContent = "";
      if (!ok.checked) { err.textContent = "Tick the box first. Only scan deeper on sites you own or may test."; return; }
      await busy(btn, async () => {
        try {
          const r = await api(`/api/scans/${s.id}/deeper`, { json: { confirmed: true, auth_profiles: $$(".dp-prof:checked").map(x => Number(x.value)) } });
          if (r.scope_added) toast(`${host} was added to your scope.`);
          go(`#/scan/${r.id}`);
        } catch (ex) { err.textContent = ex.message; }
      }, "Starting");
    });
    return h("div.callout.section.deeper", icon("shield"), h("div.grow",
      h("div", h("b", "Go deeper on a site you own"),
        h("p.muted", "That was a passive check. A Safe scan also looks for exposed files like .git and .env, crawls the site with OWASP ZAP's passive rules and runs Nuclei's non-intrusive checks. It sends more requests, so it needs your permission.")),
      mine.length ? h("div.stack-sm", mine.map(p => check(h("input", { type: "checkbox", value: p.id, class: "dp-prof" }), `Log in as ${p.name}`))) : null,
      check(ok, `I own ${host}, or have written permission to test it.`), err,
      h("div.form-actions", btn, h("span.muted.small", "Attack-style Active tests also need ownership proof, under Scope & ownership."))));
  }

  function findingsView(data, fresh, startQuery = "") {
    if (!data.findings.length) return empty("shieldcheck", "No findings", "The engines that ran found nothing. That's good news, though not a guarantee: see the Engines tab for what ran.");
    const counts = Object.fromEntries(SEV.map(k => [k, data.findings.filter(f => f.severity === k).length]));
    const state = { sev: new Set(SEV.filter(k => counts[k])), q: startQuery.toLowerCase(), onlyNew: false, by: "severity" };
    const hasRisk = data.findings.some(f => f.risk != null);
    const sortSeg = hasRisk ? h("div.seg.sm", { role: "radiogroup", "aria-label": "Sort findings" }, [["severity", "Severity"], ["risk", "Risk here"]].map(([k, label]) =>
      h("button", { type: "button", role: "radio", "aria-checked": String(k === "severity"), "data-k": k, title: k === "risk" ? "Known exploited, reachable, part of an attack path..." : "",
        onclick: e => { state.by = k; $$("button", e.currentTarget.parentElement).forEach(b => b.setAttribute("aria-checked", String(b.dataset.k === k))); draw(); } }, label))) : null;
    const list = h("div");
    const chips = SEV.filter(k => counts[k]).map(k => h(`button.chip.${k}`, { type: "button", "aria-pressed": "true",
      onclick: e => { state.sev.has(k) ? state.sev.delete(k) : state.sev.add(k); e.currentTarget.setAttribute("aria-pressed", String(state.sev.has(k))); draw(); } },
      h("i"), `${counts[k]} ${k}`));
    const newChip = fresh.size ? h("button.chip.toggle", { type: "button", "aria-pressed": "false",
      onclick: e => { state.onlyNew = !state.onlyNew; e.currentTarget.setAttribute("aria-pressed", String(state.onlyNew)); draw(); } }, `Only new (${fresh.size})`) : null;
    const search = h("div.search.input-icon", icon("search", "sm"), h("input", { type: "text", placeholder: "Filter by title, file, CWE, OWASP or engine", "aria-label": "Filter findings", value: startQuery.startsWith("ids:") ? "" : startQuery,
      oninput: e => { state.q = e.target.value.toLowerCase(); draw(); } }));
    function draw() {
      const ids = state.q.startsWith("ids:") ? new Set(state.q.slice(4).split(",")) : null;
      const rows = data.findings.filter(f => state.sev.has(f.severity) && (!state.onlyNew || fresh.has(f.fingerprint)) && (!ids || ids.has(f.fingerprint)) &&
        (!state.q || ids || [f.title, f.location, f.rule_id, ...(f.cwe || []), ...(f.owasp || []), ...(f.engines || [])].join(" ").toLowerCase().includes(state.q)));
      if (state.by === "risk") rows.sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0));
      list.replaceChildren(...(rows.length ? rows.map(f => findingRow(f, fresh.has(f.fingerprint), data, draw)) : [empty("search", "Nothing matches", "Change the filters to see more findings.")]));
    }
    draw();
    const kinds = Object.keys(data.ticketCfg || {});
    const ticketBtn = kinds.length && can("scan") ? h("button.btn.sm", { type: "button", onclick: () => ticketDialog(data, null, draw) }, icon("send", "sm"), "Create tickets") : null;
    return h("div", h("div.filters", chips, newChip, sortSeg, search, ticketBtn), list);
  }

  // ------------------------------------------------------------------ OWASP coverage
  const OSTATUS = { issues: ["Issues", "alert"], checked: ["Checked", "check"], manual: ["Review by hand", "eye"], "not-checked": ["Not checked", "minus"] };
  function owaspView(lists, showFindings, noun = "categories") {
    return h("div.owasp", lists.map(l => {
      const pct = Math.round((l.checked / l.total) * 100);
      return h("section.olist",
        h("div.olist-head",
          h("div", h("h3", l.title), h("p.muted.small", `${l.checked} of ${l.total} ${noun} checked`, l.with_issues ? `, ${l.with_issues} with issues` : ", none with issues")),
          h("div.ometer", { role: "img", "aria-label": `${l.checked} of ${l.total} checked` }, l.categories.map(c => h(`span.${c.status}${c.worst ? "." + c.worst : ""}`, { title: `${c.id}: ${OSTATUS[c.status][0]}` })))),
        h("ul.ocats", l.categories.map(c => {
          const [stLabel] = OSTATUS[c.status];
          const pill = c.status === "issues" ? h(`span.badge.sev.${c.worst}`, `${c.findings} ${c.findings === 1 ? "issue" : "issues"}`)
            : h(`span.badge.ost.${c.status}`, stLabel);
          return h(`li.ocat.${c.status}`,
            h("span.oid", c.id),
            h("div.ogrow",
              h("div.oname", c.name),
              h("div.owhat", c.what),
              c.advice ? h("div.oadvice", icon("info", "sm"), c.advice) : null,
              c.engines.length ? h("div.oengines", c.status === "issues" ? "Found by " : "Checked by ", c.engines.join(", ")) : null),
            h("div.oend", pill, c.status === "issues" ? h("button.btn.sm.ghost", { type: "button", onclick: () => showFindings(c.label, c) }, "Show") : null));
        })));
    }));
  }

  const KIND_NAME = { github: "GitHub issue", jira: "Jira ticket" };
  function ticketDialog(data, f, redraw) {
    const kinds = Object.keys(data.ticketCfg || {});
    const box = h("div.modal-back");
    const kindSel = h("select", kinds.map(k => h("option", { value: k }, `${KIND_NAME[k]}${k === "github" ? ` in ${data.ticketCfg[k].repo}` : ` in ${data.ticketCfg[k].project}`}`)));
    const minSel = h("select", SEV.slice(0, 4).map(x => h("option", { value: x, selected: x === (data.ticketCfg[kinds[0]]?.min_severity || "high") }, `${x[0].toUpperCase()}${x.slice(1)} and worse`)));
    const count = () => f ? 1 : data.findings.filter(x => SEV.indexOf(x.severity) <= SEV.indexOf(minSel.value) && x.verdict !== "likely_false_positive").length;
    const note = h("p.muted.small");
    const upd = () => { note.textContent = f ? `One ticket for "${f.title}".` : `${count()} finding(s) become tickets. Ones that already have a ticket are linked, not repeated.`; };
    minSel.addEventListener("change", upd); upd();
    const err = h("p.form-error", { role: "alert" });
    const go = h("button.btn.primary", { type: "submit" }, icon("send", "sm"), "Create");
    const close = () => box.remove();
    box.append(h("form.panel.modal", { novalidate: true, role: "dialog", "aria-modal": "true", "aria-label": "Create tickets", onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        if (!f && count() > 50) { err.textContent = "That's more than 50; pick a higher minimum."; return; }
        await busy(go, async () => {
          try {
            const r = await api(`/api/scans/${data.scanId}/tickets`, { json: { kind: kindSel.value, ...(f ? { fingerprints: [f.fingerprint] } : { min_severity: minSel.value }) } });
            for (const x of r.results) if (x.url) (data.tickets[x.fingerprint] ||= []).some(t => t.url === x.url) || data.tickets[x.fingerprint].push({ kind: kindSel.value, url: x.url });
            const failed = r.results.filter(x => x.error).length;
            toast(`${r.created} ticket(s) created${r.existing ? `, ${r.existing} already existed` : ""}${failed ? `, ${failed} failed` : ""}.`, failed ? "err" : undefined);
            close(); redraw();
          } catch (ex) { err.textContent = ex.message; }
        }, "Creating");
      } },
      h("div.panel-head", h("h2", f ? "Create a ticket" : "Create tickets"), h("button.btn.ghost.icon", { type: "button", "aria-label": "Close", onclick: close }, icon("x"))),
      h("div.form-section", field("Where", kindSel), f ? null : field("Which findings", minSel), note, err,
        h("div.form-actions", h("button.btn", { type: "button", onclick: close }, "Cancel"), go))));
    box.addEventListener("click", e => { if (e.target === box) close(); });
    document.body.append(box);
    $("select", box).focus();
  }

  function findingRow(f, isNew, data, redraw) {
    const meta = [["Rule", f.rule_id], ["CWE", (f.cwe || []).join(", ")], ["OWASP", (f.owasp || []).join(", ")], ["CVE", f.cve],
      ["Found by", (f.engines || []).join(", ")], ["Risk here", f.risk != null ? `${f.risk}/100` : null], ["Confidence", f.confidence], ["AI verdict", f.verdict ? f.verdict.replaceAll("_", " ") : null]].filter(([, v]) => v);
    const refs = (f.references || []).filter(u => /^https?:\/\//.test(u)).slice(0, 4);
    return h(`details.finding${f.verdict === "likely_false_positive" ? ".fp" : ""}`,
      h("summary", sevBadge(f.severity),
        h("div", h("div.ftitle", f.title, isNew ? h("span.badge.newtag", "New") : null, data?.tickets?.[f.fingerprint]?.length ? h("span.badge", { title: "Has a ticket" }, "Ticket") : null, f.verdict === "likely_false_positive" ? h("span.badge", "Likely false positive") : null),
          h("div.floc", { title: f.location }, f.location)),
        icon("chev", "chev")),
      h("div.fbody",
        f.description ? h("div", h("div.k", "What it means"), h("p", f.description)) : null,
        f.risk_why?.length ? h("div", h("div.k", "Why it ranks here"), h("ul.whylist", f.risk_why.map(w => h("li", w)))) : null,
        f.fix ? h("div.fix", h("div.k", "How to fix"), h("p", f.fix)) : null,
        f.evidence ? h("div", h("div.k", "Evidence"), h("pre", f.evidence)) : null,
        f.patch ? h("details", h("summary.small", { style: "cursor:pointer;font-weight:500" }, "Suggested patch"), h("pre", { style: "margin-top:8px" }, f.patch)) : null,
        f.ai_notes ? h("p.muted", f.ai_notes) : null,
        h("dl.kv", meta.flatMap(([k, v]) => [h("dt", k), h("dd", v)])),
        data && (data.tickets?.[f.fingerprint]?.length || (Object.keys(data.ticketCfg || {}).length && can("scan"))) ? h("div.row.ticketrow", { style: "gap:8px;flex-wrap:wrap" },
          ...(data.tickets?.[f.fingerprint] || []).map(t => h("a.badge.ticket", { href: t.url, target: "_blank", rel: "noopener noreferrer" }, icon("ext", "sm"), KIND_NAME[t.kind] || t.kind)),
          Object.keys(data.ticketCfg || {}).length && can("scan") ? h("button.btn.sm", { type: "button", onclick: () => ticketDialog(data, f, redraw) }, icon("send", "sm"), "Create ticket") : null) : null,
        refs.length ? h("div", h("div.k", "References"), h("div.stack-sm", refs.map(u => h("a.small", { href: u, target: "_blank", rel: "noopener noreferrer" }, u)))) : null));
  }

  // ------------------------------------------------------------------ fixes
  const FIX_KIND = { rule: "Rule", dependency: "Upgrade", ai: "DeepSeek" };
  function diffBlock(text) {
    return h("pre.diff", text.split("\n").filter((l, i, a) => i < a.length - 1 || l).map(l => {
      const cls = l.startsWith("+++") || l.startsWith("---") ? "meta" : l.startsWith("@@") ? "hunk" : l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : "ctx";
      return h(`span.${cls}`, l + "\n");
    }));
  }
  function fixesView(s) {
    const box = h("div.fixes", h("div.panel-body", h("div.skeleton", { style: "height:120px" })));
    let timer = null;
    async function load() {
      clearTimeout(timer);
      if (!box.isConnected && timer !== null) return;
      let st;
      try { st = await api(`/api/scans/${s.id}/fixes`); } catch (e) { box.replaceChildren(empty("alert", "Fixes didn't load", e.message)); return; }
      box.replaceChildren(render(st));
      if (st.status === "running") timer = setTimeout(load, 2000);
    }
    function startForm(st, again) {
      const ai = h("input", { type: "checkbox", disabled: !st.ai_available || null });
      const btn = h("button.btn.primary", { type: "button" }, icon("edit", "sm"), again ? "Write fixes again" : "Write fixes");
      btn.onclick = () => busy(btn, async () => {
        try { await api(`/api/scans/${s.id}/fixes`, { json: { ai: ai.checked } }); timer = 0; load(); }
        catch (e) { toast(e.message, "err"); }
      }, "Starting");
      return h("div.stack", { style: "justify-items:center" },
        check(ai, h("span", "Also ask DeepSeek for the ones rules can't fix ", h("span.muted", st.ai_available ? "(sends the code around each finding to the DeepSeek API)" : "(needs DEEPSEEK_API_KEY on the server)"))),
        btn);
    }
    function render(st) {
      if (st.can_fix) return empty("info", "Fixes aren't available for this scan", st.can_fix[0].toUpperCase() + st.can_fix.slice(1) + ".");
      if (st.status === "none") return empty("edit", "Let secagent write the fixes",
        "It changes the code on a new branch in its own copy of the repository, one commit per fix, and checks each change by scanning the file again. Nothing reaches GitHub until you open a pull request.",
        startForm(st));
      if (st.status === "running") return h("div.panel-body.stack",
        h("div.row", icon("spinner", "sm spin"), h("b", "Writing and checking fixes…")),
        h("pre.log", { style: "border-radius:var(--r);max-height:220px" }, (st.log || []).join("\n") || "Starting…"));
      if (st.status === "failed") return h("div.panel-body.stack", h("div.callout.err", icon("alert"), h("div.grow", h("b", "Couldn't write the fixes"), h("p", st.error || ""))), startForm(st, true));
      if (!st.fixes.length) return empty("check", "No automatic fixes for this scan",
        "None of these findings has a fix secagent can write and check safely. The advice under each finding still applies.", st.ai_available ? startForm(st, true) : null);
      const canPr = st.github_repo && st.token_ready;
      const prBtn = h("button.btn.primary", { type: "button", disabled: (!canPr || st.pr_url) || null }, icon("pr", "sm"), "Open draft pull request");
      prBtn.onclick = async () => {
        const ok = await confirmDialog({ title: `Open a draft pull request on ${st.github_repo}?`,
          body: `This pushes the branch ${st.branch} to GitHub and opens a draft pull request with ${st.fixes.length} fix(es). Nothing is merged; someone still has to review it.`,
          confirm: "Push and open" });
        if (!ok) return;
        busy(prBtn, async () => {
          try { const r = await api(`/api/scans/${s.id}/fixes/pr`, { json: { confirmed: true } }); toast("Draft pull request opened"); load(); if (r.url) window.open(r.url, "_blank", "noopener"); }
          catch (e) { toast(e.message, "err"); }
        }, "Pushing");
      };
      const counts = st.fixes.reduce((a, f) => (a[f.kind] = (a[f.kind] || 0) + 1, a), {});
      return h("div",
        h("div.panel-body.fix-head",
          h("div", h("b", `${st.fixes.length} checked fix${st.fixes.length > 1 ? "es" : ""}`),
            h("p.muted.small", `On branch ${st.branch}. `, Object.entries(counts).map(([k, n]) => ({ rule: `${n} made by fix rules`, dependency: `${n} version upgrade${n > 1 ? "s" : ""}`, ai: `${n} written by DeepSeek` })[k] || `${n} ${k}`).join(", "), ". Each file still parses and was scanned again after the change.")),
          h("div.row", h("a.btn", { href: `/api/scans/${s.id}/fixes.patch`, download: "" }, icon("download", "sm"), "Download patch"), prBtn)),
        st.pr_url ? h("div.panel-body", { style: "padding-top:0" }, h("div.callout.ok", icon("check"), h("div.grow", h("b", "Draft pull request opened"),
          h("a", { href: st.pr_url, target: "_blank", rel: "noopener noreferrer" }, st.pr_url)))) : null,
        !canPr && !st.pr_url ? h("div.panel-body", { style: "padding-top:0" }, h("p.muted.small", st.github_repo
          ? `The server has no value for this repository's token, so it can't push. Set it, or apply the patch yourself with git apply.`
          : "To open a pull request from here, add this repository on the Pull requests page with a token that can push branches. Or download the patch and apply it with git apply.")) : null,
        h("div", st.fixes.map(f => h("details.finding",
          h("summary", sevBadge(f.severity), h("div", h("div.ftitle", f.title, h("span.badge", FIX_KIND[f.kind] || f.kind)), h("div.floc", f.file)), icon("chev", "chev")),
          h("div.fbody", h("div.fix", h("div.k", "What changes"), h("p", f.why)), diffBlock(f.diff))))));
    }
    load();
    return box;
  }

  function enginesView(data) {
    const ST = { ok: "done", error: "failed", timeout: "failed", skipped: "queued" };
    return h("div",
      data.notes?.length ? h("div.panel-body", h("div.stack-sm", data.notes.map(n => h("div.row.small", { style: "align-items:flex-start;flex-wrap:nowrap" }, icon("info", "sm"), h("span", n))))) : null,
      h("div.table-wrap", h("table.rtable", h("thead", h("tr", ["Engine", "Result", "Findings", "Time", "Note"].map(x => h("th", x)))),
        h("tbody", data.engines.map(e => h("tr", td("Engine", h("b", e.engine)), td("Result", h(`span.badge.status.${ST[e.status] || ""}`, h("span.dot"), e.status)),
          td("Findings", h("span.num", e.findings)), td("Time", h("span.num", `${Math.round(e.seconds)} s`)), td("Note", h("span.muted.small", e.message || ""))))))));
  }

  function reportsView(id, reports) {
    const INFO = { "report.html": ["Report", "A readable report to share or print"], "report.json": ["JSON", "Every finding, for your own tools"],
      "report.sarif": ["SARIF", "For GitHub code scanning, VS Code and other SARIF viewers"], "report.md": ["Markdown", "For a ticket or a pull request comment"],
      "sbom.cdx.json": ["SBOM", "CycloneDX software bill of materials"],
      "compliance-pci.html": ["PCI DSS v4.0 evidence", "Each requirement with what this scan found, to print for an audit"],
      "compliance-iso27001.html": ["ISO 27001 evidence", "Annex A controls with what this scan found, to print for an audit"],
      "compliance-cis.html": ["CIS Controls evidence", "CIS Controls v8 safeguards with what this scan found"] };
    return h("div", reports.map(r => h("a.list-row", { href: `/api/scans/${id}/${r}`, target: r.endsWith(".html") ? "_blank" : null, rel: "noopener" },
      icon("file"), h("div", h("div.title", INFO[r]?.[0] || r), h("div.meta", INFO[r]?.[1] || "")), h("div.end", icon(r.endsWith(".html") ? "ext" : "download", "sm")))));
  }

  // ------------------------------------------------------------------ schedules
  const myTz = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; } };

  async function schedulesPage(main, arg) {
    const [rows, meta] = await Promise.all([api("/api/schedules"), api("/api/schedules/meta")]);
    let prefill = null;
    if (arg && arg.startsWith("from-")) {
      const s = await api(`/api/scans/${arg.slice(5)}`);
      prefill = { name: "", target_type: s.target_type, target: s.target.replace(/^docker:\/\//, ""), level: s.level, options: s.options || {} };
    }
    const formBox = h("div");
    const openForm = () => scheduleForm(formBox, meta, prefill, null);
    const table = h("section.panel", h("div.table-wrap", h("table.rtable",
      h("thead", h("tr", ["Schedule", "When", "Next run", "Last run", "Alerts", ""].map(x => h("th", x)))),
      h("tbody", rows.map(r => h(`tr.click${r.enabled ? "" : ".muted"}`, { onclick: () => go(`#/schedule/${r.id}`) },
        td("Schedule", h("b", r.name), h("span.sub", r.target)),
        td("When", r.describe),
        td("Next run", r.enabled ? timeEl(r.next_run, future) : h("span.badge", icon("pause", "sm"), "Paused")),
        td("Last run", r.last_status ? h("span.row", { style: "gap:8px" }, r.last_grade ? gradeBadge(r.last_grade) : statusBadge(r.last_status),
          deltaEl({ new: r.last_new, fixed: r.last_fixed })) : h("span.muted", "Not yet")),
        td("Alerts", h("span.muted", [r.alert.webhook_env ? "Chat" : null, r.alert.email_to ? "Email" : null].filter(Boolean).join(" + ") || "In app")),
        h("td.actions", h("button.btn.sm", { onclick: async e => {
          e.stopPropagation();
          await busy(e.currentTarget, async () => { try { const x = await api(`/api/schedules/${r.id}/run`, { method: "POST" }); go(`#/scan/${x.id}`); } catch (ex) { toast(ex.message, "err"); } });
        } }, icon("play", "sm"), "Run now"))))))));
    main.replaceChildren(
      pageHead({ title: "Schedules", sub: "Rescan sites and code on a timetable. Each run is compared with the one before, and you're alerted only when something new turns up.",
        actions: [h("button.btn.primary", { onclick: openForm }, icon("plus", "sm"), "New schedule")] }),
      rows.length ? table : h("section.panel", empty("clock", "No schedules yet", "Pick a target and a time. secagent rescans it and tells you only about new issues.",
        h("button.btn.primary", { onclick: openForm }, icon("plus", "sm"), "New schedule"))),
      formBox);
    if (prefill) openForm();
  }

  async function schedulePage(main, id) {
    const [s, meta] = await Promise.all([api(`/api/schedules/${id}`), api("/api/schedules/meta")]);
    const formBox = h("div");
    const runBtn = h("button.btn.primary", { onclick: async () => {
      await busy(runBtn, async () => { try { const x = await api(`/api/schedules/${id}/run`, { method: "POST" }); go(`#/scan/${x.id}`); } catch (e) { toast(e.message, "err"); } }, "Starting");
    } }, icon("play", "sm"), "Run now");
    const testBtn = h("button.btn", { disabled: !(s.alert.webhook_env || s.alert.email_to), title: s.alert.webhook_env || s.alert.email_to ? "" : "Set a webhook or email first",
      onclick: async () => {
        await busy(testBtn, async () => {
          try { const r = await api(`/api/schedules/${id}/test-alert`, { method: "POST" }); toast(r.results.join("; ")); route(); }
          catch (e) { toast(e.message, "err"); }
        }, "Sending");
      } }, icon("bell", "sm"), "Send test alert");
    const alerts = [s.alert.webhook_env ? `Chat webhook (URL in ${s.alert.webhook_env})` : null, s.alert.email_to ? `Email to ${s.alert.email_to}` : null].filter(Boolean);
    const last = s.runs[0];
    main.replaceChildren(...[
      pageHead({ back: { href: "#/schedules", label: "Schedules" }, title: s.name, sub: `${targetName(s.target)} · ${s.describe} · ${LEVEL[s.level] || s.level} level`,
        actions: [runBtn,
          h("button.btn", { onclick: async () => { try { await api(`/api/schedules/${id}/enabled`, { json: { enabled: !s.enabled } }); toast(s.enabled ? "Schedule paused." : "Schedule resumed."); route(); } catch (e) { toast(e.message, "err"); } } },
            icon(s.enabled ? "pause" : "play", "sm"), s.enabled ? "Pause" : "Resume"),
          h("button.btn", { onclick: () => scheduleForm(formBox, meta, null, s) }, icon("edit", "sm"), "Edit"),
          h("button.btn.ghost.icon", { title: "Delete schedule", "aria-label": "Delete schedule", onclick: async () => {
            if (!await confirmDialog({ title: "Delete this schedule?", body: "Its past runs stay in your scan history.", confirm: "Delete schedule", danger: true })) return;
            await api(`/api/schedules/${id}`, { method: "DELETE" }); toast("Schedule deleted."); go("#/schedules");
          } }, icon("trash"))] }),
      h("div.kpis",
        h("div.panel.kpi", h("span.label", icon("clock", "sm"), "Next run"), h("span.value", { style: "font-size:20px" }, s.enabled ? future(s.next_run) : "Paused"), h("span.foot", s.enabled ? fmtTime(s.next_run) : "Resume to run again")),
        h("div.panel.kpi", h("span.label", icon("shieldcheck", "sm"), "Last result"), h("span.value", last?.grade || "–"), h("span.foot", last ? ago(last.created) : "No runs yet")),
        h("div.panel.kpi", h("span.label", icon("alert", "sm"), "New in last run"), h(`span.value${s.last_new ? ".high" : ""}`, s.last_new ?? "–"), h("span.foot", "compared with the run before")),
        h("div.panel.kpi", h("span.label", icon("check", "sm"), "Fixed in last run"), h("span.value", s.last_fixed ?? "–"), h("span.foot", "no longer found"))),
      s.last_note ? h("div.callout.warn.section", icon("info"), h("div.grow", h("p", s.last_note))) : null,
      h("div.split.section",
        panel("Runs", null, s.runs.length ? h("div", s.runs.map(scanRow)) : empty("clock", "No runs yet", "Press Run now, or wait for the next run.")),
        panel("Alerts", testBtn, h("div.panel-body", h("dl.kv",
          h("dt", "Sent to"), h("dd", alerts.length ? alerts.join(", ") : "Shown here only"),
          h("dt", "When"), h("dd", `New issues rated ${s.alert.min_severity || "high"} or worse${s.target_type === "domain" && s.alert.changes !== false ? ", new subdomains and newly open ports" : ""}${s.alert.on_failure !== false ? ", and when a run fails" : ""}`),
          h("dt", "Last alert"), h("dd", s.last_alert ? (() => { const [t, ...rest] = s.last_alert.split(" · "); return `${fmtTime(t)}: ${rest.join(" · ")}`; })() : "None yet"),
          h("dt", "Runs kept"), h("dd", `The last ${s.keep_runs}`))))),
      formBox].filter(Boolean));
  }

  async function scheduleForm(box, meta, prefill, existing) {
    const src = existing || prefill || {};
    const o = src.options || {};
    const al = (existing && existing.alert) || {};
    const profiles = await api("/api/auth-profiles");
    const err = h("p.form-error", { role: "alert" });
    const name = h("input", { type: "text", value: src.name || "", placeholder: "Shop staging, nightly" });
    const ttype = h("select", ["url", "domain", "git", "image", "host", "path"].map(t => h("option", { value: t, selected: (src.target_type || "url") === t }, KIND[t][0])));
    const target = h("input", { type: "text", value: src.target || "", placeholder: "myshop.com" });
    const level = h("select", ["passive", "safe", "active"].map(l => h("option", { value: l, selected: (src.level || "passive") === l }, LEVEL[l])));
    const profBoxes = profiles.map(p => check(h("input", { type: "checkbox", value: p.id, class: "sf-prof", checked: (o.auth_profiles || []).includes(p.id) }), `${p.name} (${p.config.host})`));
    const spec = h("input", { type: "text", value: o.api_spec || "", placeholder: "https://staging.myshop.com/openapi.json" });
    const depth = h("select", ["quick", "standard", "deep"].map(d => h("option", { value: d, selected: (o.profile || "standard") === d }, d[0].toUpperCase() + d.slice(1))));
    const freq = h("select", [["hours", "Every few hours"], ["daily", "Every day"], ["weekly", "Every week"]].map(([k, v]) => h("option", { value: k, selected: (src.freq || "daily") === k }, v)));
    const every = h("input", { type: "number", min: 1, max: 168, value: src.every_hours || 6 });
    const at = h("input", { type: "time", value: src.at_time || "02:00" });
    const wd = h("select", meta.weekdays.map((d, i) => h("option", { value: i, selected: (src.weekday ?? 0) === i }, d)));
    const tz = h("input", { type: "text", value: src.tz || myTz() });
    const minSev = h("select", SEV.map(x => h("option", { value: x, selected: (al.min_severity || "high") === x }, x[0].toUpperCase() + x.slice(1))));
    const hook = h("input", { type: "text", value: al.webhook_env || "", placeholder: "SECAGENT_WEBHOOK_URL" });
    const email = h("input", { type: "text", value: al.email_to || "", placeholder: meta.smtp ? "me@myshop.com" : "Set up email on the server first", disabled: !meta.smtp && !al.email_to });
    const onFail = h("input", { type: "checkbox", checked: al.on_failure !== false });
    const changes = h("input", { type: "checkbox", checked: al.changes !== false });
    const changesRow = check(changes, "Also alert me about every new subdomain and newly open port, whatever its level");
    const keep = h("input", { type: "number", min: 2, max: 500, value: (existing && existing.keep_runs) || 30 });
    const ok = h("input", { type: "checkbox", checked: !!o.confirmed });
    const offline = h("input", { type: "checkbox", checked: !!o.offline });
    const ai = h("input", { type: "checkbox", checked: !!o.ai });
    const runNow = h("input", { type: "checkbox", checked: !existing });
    const everyF = field("Every how many hours", every), atF = field("At", at, "24-hour time"), wdF = field("On", wd);
    const webOnly = h("div.grid2", field("Scan level", level), field("OpenAPI spec URL", spec, "Optional"),
      h("div.field", h("span", "Log in as"), profBoxes.length ? h("div.stack-sm", profBoxes) : h("span.hint", "No test logins yet")));
    function sync() {
      everyF.classList.toggle("hidden", freq.value !== "hours");
      atF.classList.toggle("hidden", freq.value === "hours");
      wdF.classList.toggle("hidden", freq.value !== "weekly");
      webOnly.classList.toggle("hidden", ttype.value !== "url");
      changesRow.classList.toggle("hidden", ttype.value !== "domain");
      target.placeholder = { domain: "myshop.com", host: "host://local or ssh://deploy@vps.example.com", git: "https://github.com/me/my-app", image: "myapp:1.4", path: "/srv/code/my-app" }[ttype.value] || "myshop.com";
    }
    freq.addEventListener("change", sync);
    ttype.addEventListener("change", sync);
    const save = h("button.btn.primary", { type: "submit" }, icon("check", "sm"), existing ? "Save changes" : "Create schedule");
    const form = h("form.panel", { novalidate: true, onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        const body = { name: name.value.trim(), target_type: ttype.value, target: target.value.trim(), level: ttype.value === "url" ? level.value : "passive",
          confirmed: ok.checked, profile: depth.value, offline: offline.checked, ai: ai.checked, api_spec: spec.value.trim(),
          auth_profiles: $$(".sf-prof:checked", box).map(x => Number(x.value)),
          freq: freq.value, every_hours: Number(every.value), at_time: at.value, weekday: Number(wd.value), tz: tz.value.trim(),
          keep_runs: Number(keep.value), run_now: runNow.checked,
          alert: { min_severity: minSev.value, webhook_env: hook.value.trim(), email_to: email.value.trim(), on_failure: onFail.checked, changes: changes.checked } };
        if (!body.target) { err.textContent = "Enter what to scan."; target.focus(); return; }
        await busy(save, async () => {
          try {
            if (existing) { await api(`/api/schedules/${existing.id}`, { method: "PUT", json: body }); toast("Schedule saved."); route(); }
            else {
              const r = await api("/api/schedules", { json: body });
              toast(r.first_scan ? "Schedule created. The first run has started." : `Schedule created. First run ${future(r.next_run)}.`);
              go(`#/schedule/${r.id}`);
            }
          } catch (ex) { err.textContent = ex.message; }
        }, "Saving");
      } },
      h("div.panel-head", h("h2", existing ? "Edit schedule" : "New schedule"), h("button.btn.ghost.icon", { type: "button", "aria-label": "Close", onclick: () => box.replaceChildren() }, icon("x"))),
      h("div.form-section", h("div.title", h("b", "What to scan")),
        h("div.grid2", field("Name", name), field("Type", ttype)), field("Target", target), webOnly),
      h("div.form-section", h("div.title", h("b", "When")),
        h("div.grid2", field("How often", freq), everyF, atF, wdF, field("Time zone", tz, "A name like Asia/Karachi or Europe/London"))),
      h("div.form-section", h("div.title", h("b", "Alerts"), h("span", "Slack, Discord, Microsoft Teams and Google Chat webhooks are recognised. The URL stays in the server's environment, never in this app.")),
        h("div.grid2", field("Alert me about new issues from", minSev),
          field("Chat webhook", hook, "Name of the environment variable that holds the URL"),
          field("Email to", email, meta.smtp ? "Separate addresses with commas" : "Set SECAGENT_SMTP_HOST and SECAGENT_SMTP_FROM on the server to use email")),
        check(onFail, "Also alert me when a run fails or isn't allowed, for example when a scope entry expires"), changesRow,
        meta.public_url ? null : h("p.hint.small.muted", "Set SECAGENT_WEB_PUBLIC_URL on the server to put a link to each run in the alert.")),
      h("div.form-section", h("div.title", h("b", "Options")),
        h("div.grid2", field("Depth", depth), field("Keep the last", keep, "Runs; older ones are deleted")),
        check(offline, "Offline: skip vulnerability-database lookups"),
        check(ai, "AI triage with DeepSeek on each run (sends redacted findings to the DeepSeek API)")),
      h("div.form-section",
        check(ok, "I own this target or have written permission to test it, now and on every scheduled run."),
        existing ? null : check(runNow, "Run the first scan now. It becomes the starting point for comparisons."),
        err, h("div.form-actions", save, h("button.btn.ghost", { type: "button", onclick: () => box.replaceChildren() }, "Cancel"))));
    box.replaceChildren(h("div.section", form));
    sync();
    form.scrollIntoView({ behavior: "smooth", block: "start" });
    name.focus({ preventScroll: true });
  }

  // ------------------------------------------------------------------ GitHub pull requests
  async function githubPage(main) {
    const g = await api("/api/github");
    const v = id => ($(`#${id}`)?.value || "").trim();
    const sevSel = (id, def, never) => h("select", { id }, [...SEV, ...(never ? ["never"] : [])].map(x => h("option", { value: x, selected: x === def }, x === "never" ? "Never fail the check" : x[0].toUpperCase() + x.slice(1))));
    const err = h("p.form-error", { role: "alert" });
    const addBtn = h("button.btn.primary", { type: "submit" }, icon("plus", "sm"), "Add repository");
    const addForm = h("form.panel", { novalidate: true, onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        if (!v("g-repo")) { err.textContent = "Enter the repository as owner/name."; return; }
        await busy(addBtn, async () => {
          try {
            await api("/api/github/repos", { json: { full_name: v("g-repo"), token_env: v("g-env") || "SECAGENT_GITHUB_TOKEN", engines: v("g-eng"),
              min_severity: $("#g-min").value, fail_on: $("#g-fail").value, comment: $("#g-c").checked, inline: $("#g-i").checked, status: $("#g-s").checked } });
            toast("Repository added."); route();
          } catch (ex) { err.textContent = ex.message; }
        }, "Adding");
      } },
      h("div.panel-head", h("h2", g.repos.length ? "Add another repository" : "Add a repository")),
      h("div.form-section",
        h("div.grid2",
          field("Repository", h("input", { type: "text", id: "g-repo", placeholder: "my-org/my-app" }), "owner/name, or the repository's link"),
          field("Token", h("input", { type: "text", id: "g-env", placeholder: "SECAGENT_GITHUB_TOKEN" }), "Name of the environment variable that holds it"),
          field("List issues in the PR comment from", sevSel("g-min", "high")),
          field("Fail the PR check for new issues from", sevSel("g-fail", "high", true)),
          field("Engines", h("input", { type: "text", id: "g-eng", placeholder: "All installed" }), "Optional, comma-separated, for faster checks: builtin-code,semgrep,gitleaks")),
        h("div.stack-sm",
          check(h("input", { type: "checkbox", id: "g-c", checked: true }), "Post one summary comment, kept up to date on each push"),
          check(h("input", { type: "checkbox", id: "g-i", checked: true }), "Add notes on the exact changed lines"),
          check(h("input", { type: "checkbox", id: "g-s", checked: true }), "Set a pass/fail check (can block merging with branch protection)")),
        err, h("div.form-actions", addBtn)));

    const prErr = h("p.form-error", { role: "alert" });
    const prBtn = h("button.btn.primary", { type: "submit" }, icon("play", "sm"), "Scan pull request");
    const scanForm = h("form.panel.hero", { onsubmit: async e => {
        e.preventDefault(); prErr.textContent = "";
        if (!v("g-pr")) { prErr.textContent = "Paste a pull request link first."; return; }
        await busy(prBtn, async () => { try { const r = await api("/api/github/scan", { json: { pr: v("g-pr") } }); go(`#/scan/${r.id}`); } catch (ex) { prErr.textContent = ex.message; } }, "Starting");
      } },
      h("h2", "Scan a pull request now"),
      h("div.row", { style: "flex-wrap:nowrap" }, h("div.input-icon", icon("pr"), h("input", { type: "text", id: "g-pr", placeholder: "https://github.com/my-org/my-app/pull/42" })), prBtn),
      prErr);

    const setup = h("section.panel",
      h("div.panel-head", h("h2", "Connect GitHub"), h("span.badge", g.secret_set ? h("span", { style: "color:var(--accent)" }, "Webhook secret set") : "Webhook secret not set")),
      h("div.panel-body.stack",
        h("ol.stack-sm", { style: "margin:0;padding-left:20px" },
          h("li", "On the server, set ", h("code", "SECAGENT_GITHUB_WEBHOOK_SECRET"), " (any long random string) and ", h("code", "SECAGENT_GITHUB_TOKEN"),
            " (a fine-grained token with Contents: read, Pull requests: read and write, Commit statuses: read and write), then restart secagent."),
          h("li", "In the repository on GitHub, open Settings, then Webhooks, then Add webhook. Payload URL: ",
            g.webhook_url ? h("code", g.webhook_url) : h("span", "your server's address followed by ", h("code", "/api/github/webhook")),
            ". Content type: application/json. Use the same secret, and choose the Pull requests event."),
          h("li", "Add the repository on this page. Every new or updated pull request is then scanned.")),
        h("p.muted.small", "No server GitHub can reach? Use the ready-made GitHub Action instead (docs/github-pr-workflow.yml). It runs inside GitHub and posts the same comment.")));

    main.replaceChildren(...[
      pageHead({ title: "Pull requests", sub: "Each pull request is scanned as the code it started from and the code it proposes. Only issues the PR adds are reported: one comment, notes on the changed lines and a pass/fail check. The PR's code is only read, never run." }),
      g.repos.length ? scanForm : null,
      g.repos.length ? h("section.panel", h("div.panel-head", h("h2", "Repositories")), h("div.table-wrap", h("table.rtable",
        h("thead", h("tr", ["Repository", "Token", "Comment lists", "Check fails on", "On the PR", ""].map(x => h("th", x)))),
        h("tbody", g.repos.map(r => h("tr", td("Repository", h("b", r.full_name), r.engines ? h("span.sub", `Engines: ${r.engines}`) : null),
          td("Token", r.token_set ? h("span.badge.status.done", h("span.dot"), r.token_env) : h("span.badge.status.failed", h("span.dot"), `${r.token_env} not set`)),
          td("Comment lists", `${r.min_severity}+`), td("Check fails on", r.fail_on === "never" ? "never" : `${r.fail_on}+`),
          td("On the PR", h("span.muted", [r.comment ? "comment" : null, r.inline ? "line notes" : null, r.status ? "check" : null].filter(Boolean).join(", "))),
          h("td.actions", h("button.btn.ghost.icon", { "aria-label": `Remove ${r.full_name}`, title: "Remove", onclick: async () => {
            if (!await confirmDialog({ title: `Remove ${r.full_name}?`, body: "Its pull requests won't be scanned any more. Past scans stay.", confirm: "Remove", danger: true })) return;
            await api(`/api/github/repos/${r.id}`, { method: "DELETE" }); toast("Repository removed."); route();
          } }, icon("trash"))))))))) : null,
      h("div.section", panel("Recent pull request scans", null, g.runs.length ? h("div", g.runs.map(scanRow)) :
        empty("pr", "No pull requests scanned yet", g.repos.length ? "Open or update a pull request, or paste one above." : "Connect a repository below to get started."))),
      g.repos.length ? h("div.section", setup) : null,
      h("div.section", addForm),
      g.repos.length ? null : h("div.section", setup)].filter(Boolean));
  }

  // ------------------------------------------------------------------ scope and ownership
  async function scopePage(main) {
    const rows = await api("/api/scope");
    const verifyBox = h("div");
    const err = h("p.form-error", { role: "alert" });
    const addBtn = h("button.btn.primary", { type: "submit" }, icon("plus", "sm"), "Add to scope");
    const form = h("form.panel", { novalidate: true, onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        if (!$("#s-ok").checked) { err.textContent = "Tick the box to confirm you own this host or may test it."; return; }
        await busy(addBtn, async () => {
          try {
            await api("/api/scope", { json: { host: $("#s-host").value.trim(), max_level: $("#s-level").value, expires: $("#s-exp").value,
              note: $("#s-note").value, confirmed: $("#s-ok").checked } });
            toast("Host added to your scope."); route();
          } catch (ex) { err.textContent = ex.message; }
        }, "Adding");
      } },
      h("div.panel-head", h("h2", "Add a host")),
      h("div.form-section",
        h("div.grid2",
          field("Host", h("input", { type: "text", id: "s-host", placeholder: "staging.myshop.com or *.myshop.com" })),
          field("Highest level allowed", h("select", { id: "s-level" }, h("option", { value: "safe" }, "Safe"), h("option", { value: "active" }, "Active"))),
          field("Permission ends", h("input", { type: "date", id: "s-exp" }), "Optional, for time-boxed engagements"),
          field("Note", h("input", { type: "text", id: "s-note", placeholder: "Who approved it, or the engagement name" }))),
        check(h("input", { type: "checkbox", id: "s-ok" }), "I own this host or have written permission to test it."),
        err, h("div.form-actions", addBtn)));
    main.replaceChildren(
      pageHead({ title: "Scope & ownership", sub: "Scans deeper than Passive only run on hosts listed here. Active tests also need proof that you control the domain." }),
      rows.length ? h("section.panel", h("div.table-wrap", h("table.rtable",
        h("thead", h("tr", ["Host", "Up to", "Ends", "Ownership", "Note", ""].map(x => h("th", x)))),
        h("tbody", rows.map(r => h("tr", td("Host", h("b", r.host)), td("Up to", h("span.badge", LEVEL[r.max_level] || r.max_level)), td("Ends", r.expires || h("span.muted", "No end date")),
          td("Ownership", r.verified ? h("span.badge.status.done", h("span.dot"), "Verified") : h("button.btn.sm", { onclick: () => showVerify(r.host, verifyBox) }, icon("shieldcheck", "sm"), "Prove ownership")),
          td("Note", h("span.muted.small", r.note || "")),
          h("td.actions", h("button.btn.ghost.icon", { "aria-label": `Remove ${r.host}`, title: "Remove", onclick: async () => {
            if (!await confirmDialog({ title: `Remove ${r.host} from your scope?`, body: "Safe and Active scans of it, including scheduled ones, will be refused until you add it again.", confirm: "Remove", danger: true })) return;
            await api(`/api/scope/${r.id}`, { method: "DELETE" }); toast("Host removed."); route();
          } }, icon("trash"))))))))) :
        h("section.panel", empty("shield", "No hosts in scope yet", "Passive checks work on any site. Add the hosts you own here to allow Safe and Active scans.")),
      verifyBox,
      h("div.section", form));
  }

  async function showVerify(host, box) {
    const v = await api(`/api/verify/${encodeURIComponent(host)}`);
    const out = h("p.small");
    const btn = h("button.btn.primary", { type: "button" }, icon("refresh", "sm"), "Check now");
    btn.addEventListener("click", async () => {
      await busy(btn, async () => {
        try {
          const r = await api(`/api/verify/${encodeURIComponent(host)}`, { method: "POST" });
          out.replaceChildren(r.verified ? h("span", { style: "color:var(--accent)" }, `Verified through ${r.how}.`) : h("span.muted", `Not found yet: ${r.how}. DNS changes can take a few minutes.`));
          if (r.verified) setTimeout(route, 1200);
        } catch (e) { out.textContent = e.message; }
      }, "Checking");
    });
    const copyBtn = h("button.btn.sm", { type: "button", onclick: async () => { try { await navigator.clipboard.writeText(v.token); toast("Copied."); } catch { toast("Couldn't copy; select the text instead.", "err"); } } }, "Copy");
    box.replaceChildren(h("section.panel.section",
      h("div.panel-head", h("h2", `Prove you control ${host}`), h("button.btn.ghost.icon", { type: "button", "aria-label": "Close", onclick: () => box.replaceChildren() }, icon("x"))),
      h("div.panel-body.stack",
        h("p", "Do one of these, then press Check now."),
        h("div.stack-sm", h("b", "Option 1: a DNS TXT record"), h("p.muted.small", "On ", h("code", v.dns_names[0]), " or ", h("code", v.dns_names[1]), ", with this value:"),
          h("div.row", { style: "flex-wrap:nowrap" }, h("pre", { style: "flex:1" }, v.token), copyBtn)),
        h("div.stack-sm", h("b", "Option 2: a file on the site"), h("p.muted.small", "Serve ", h("code", v.file_url), " containing the same line.")),
        h("div.form-actions", btn, out))));
    box.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ------------------------------------------------------------------ test logins
  async function loginsPage(main) {
    const rows = await api("/api/auth-profiles");
    const err = h("p.form-error", { role: "alert" });
    const f = (id, label, ph, hint) => field(label, h("input", { type: "text", id, placeholder: ph || "" }), hint);
    const typeSel = h("select", { id: "a-type", onchange: () => sync() },
      [["form", "Login form"], ["json", "JSON login API"], ["bearer", "Bearer token"], ["header", "Custom header"], ["cookie", "Session cookie"], ["basic", "HTTP basic"]].map(([t, l]) => h("option", { value: t }, l)));
    const formOnly = h("div.grid2", f("a-login", "Login page URL", "https://staging.myshop.com/login"),
      f("a-user", "Username or email", "alice@example.com"), f("a-ufield", "Username field name", "email", "The name of the input on the login form"),
      f("a-pfield", "Password field name", "password"), f("a-penv", "Password variable", "SECAGENT_PW_ALICE", "Environment variable on the server that holds the password"));
    const tokenOnly = h("div.grid2", f("a-tenv", "Token variable", "SECAGENT_API_TOKEN", "Environment variable on the server that holds the token"),
      f("a-hname", "Header name", "Authorization"), f("a-cname", "Cookie name", "session", "For the session cookie type"));
    function sync() {
      formOnly.classList.toggle("hidden", !["form", "json", "basic"].includes(typeSel.value));
      tokenOnly.classList.toggle("hidden", !["bearer", "header", "cookie"].includes(typeSel.value));
    }
    const save = h("button.btn.primary", { type: "submit" }, icon("plus", "sm"), "Save login");
    const form = h("form.panel", { novalidate: true, onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        const v = id => ($(`#${id}`)?.value || "").trim();
        await busy(save, async () => {
          try {
            await api("/api/auth-profiles", { json: {
              name: v("a-name"), host: v("a-host"), type: typeSel.value, login_url: v("a-login"), username: v("a-user"),
              username_field: v("a-ufield"), password_field: v("a-pfield"), password_env: v("a-penv"), token_env: v("a-tenv"),
              header_name: v("a-hname"), cookie_name: v("a-cname"), check_url: v("a-check"), success_text: v("a-ok"),
              logout_url: v("a-logout"), exclude: v("a-excl") } });
            toast("Login saved."); route();
          } catch (ex) { err.textContent = ex.message; }
        }, "Saving");
      } },
      h("div.panel-head", h("h2", "Add a test login")),
      h("div.form-section",
        h("div.grid2", f("a-name", "Name", "alice"), f("a-host", "Host", "staging.myshop.com"), field("Login type", typeSel),
          f("a-check", "A page only a signed-in user can see", "https://staging.myshop.com/account"),
          f("a-ok", "Text shown only when signed in", "Sign out"), f("a-logout", "Logout URL", "https://staging.myshop.com/logout", "Optional; lets secagent check that logout really ends the session"),
          f("a-excl", "Paths never to open", "/account/delete, /billing", "Comma-separated")),
        formOnly, tokenOnly,
        h("div.callout", icon("lock"), h("div.grow", h("p.small", "Passwords and tokens are never stored here. Set them as environment variables on the server, for example in the service file, and enter the variable's name."))),
        err, h("div.form-actions", save)));
    main.replaceChildren(
      pageHead({ title: "Test logins", sub: "Add a test user to scan pages behind a sign-in. Add a second user to check whether one user can see another user's data." }),
      rows.length ? h("section.panel", h("div.table-wrap", h("table.rtable",
        h("thead", h("tr", ["Name", "Host", "Type", "Password on server", ""].map(x => h("th", x)))),
        h("tbody", rows.map(r => h("tr", td("Name", h("b", r.name)), td("Host", r.config.host), td("Type", r.config.type || "form"),
          td("Password on server", r.secret_present ? h("span.badge.status.done", h("span.dot"), "Set") : h("span.badge.status.failed", h("span.dot"), "Missing")),
          h("td.actions", h("button.btn.ghost.icon", { "aria-label": `Remove ${r.name}`, title: "Remove", onclick: async () => {
            if (!await confirmDialog({ title: `Remove the login ${r.name}?`, confirm: "Remove", danger: true })) return;
            await api(`/api/auth-profiles/${r.id}`, { method: "DELETE" }); toast("Login removed."); route();
          } }, icon("trash"))))))))) :
        h("section.panel", empty("key", "No test logins yet", "Without one, secagent scans only the pages anyone can see.")),
      h("div.section", form));
    sync();
  }

  // ------------------------------------------------------------------ engines
  async function enginesPage(main) {
    const rows = await api("/api/engines");
    const ready = rows.filter(r => r.available).length;
    main.replaceChildren(
      pageHead({ title: "Engines", sub: "The scanners secagent runs. Built-in checks always work; the professional engines add depth once installed on the server." }),
      h("div.callout", icon("cpu"), h("div.grow", h("b", `${ready} of ${rows.length} engines are ready on this server`),
        h("p.muted.small", "Install the rest on the server with ", h("code", "secagent setup"), ", then confirm each one finds real bugs with ", h("code", "secagent selftest"), "."))),
      h("section.panel.section", h("div.table-wrap", h("table.rtable",
        h("thead", h("tr", ["Engine", "Scans", "From level", "Status"].map(x => h("th", x)))),
        h("tbody", rows.map(r => h("tr", td("Engine", h("b", r.name), h("span.sub", r.description)), td("Scans", r.kinds.join(", ")), td("From level", LEVEL[r.min_level] || r.min_level),
          td("Status", r.available ? h("span.badge.status.done", h("span.dot"), r.builtin ? "Built in" : "Ready") : h("span.badge.status", { title: r.how }, h("span.dot"), "Not installed")))))))));
  }

  // ------------------------------------------------------------------ settings
  // ------------------------------------------------------------------ team (admins)
  const ROLE = { admin: ["Admin", "Everything, including the team, scope, test logins and GitHub"],
    analyst: ["Analyst", "Runs scans and schedules inside the scope an admin set"], viewer: ["Viewer", "Sees results and reports, changes nothing"] };
  function secretCallout(who, temp) {
    const code = h("code.secret", temp);
    return h("div.callout.ok.section", icon("key"), h("div.grow",
      h("b", `One-time password for ${who}`),
      h("p", "Give it to them in person or over a private message. It's shown only now; they choose their own at first sign-in."),
      h("div.row", { style: "gap:10px;flex-wrap:wrap" }, code,
        h("button.btn.sm", { type: "button", onclick: async e => { try { await navigator.clipboard.writeText(temp); e.currentTarget.textContent = "Copied"; } catch { toast("Select the password and copy it.", "err"); } } }, "Copy"))));
  }
  async function teamPage(main) {
    const rows = await api("/api/users");
    const note = h("div");
    const err = h("p.form-error", { role: "alert" });
    const uname = h("input", { type: "text", autocomplete: "off", spellcheck: "false", autocapitalize: "none", placeholder: "sara@myshop.com" });
    const fname = h("input", { type: "text", autocomplete: "off", placeholder: "Sara Khan" });
    const role = h("select", Object.entries(ROLE).map(([k, [l]]) => h("option", { value: k, selected: k === "analyst" }, l)));
    const roleHint = h("span.hint", ROLE.analyst[1]);
    role.addEventListener("change", () => { roleHint.textContent = ROLE[role.value][1]; });
    const add = h("button.btn.primary", { type: "submit" }, icon("plus", "sm"), "Add member");
    const form = h("form.panel", { novalidate: true, onsubmit: async e => {
        e.preventDefault(); err.textContent = "";
        if (!uname.value.trim()) { err.textContent = "Enter a user name or email address."; uname.focus(); return; }
        await busy(add, async () => {
          try {
            const r = await api("/api/users", { json: { username: uname.value.trim(), name: fname.value.trim(), role: role.value } });
            const who = uname.value.trim().toLowerCase();
            uname.value = ""; fname.value = "";
            await teamPage(main);
            $("#team-note").replaceChildren(secretCallout(who, r.temporary_password));
          } catch (ex) { err.textContent = ex.message; }
        }, "Adding");
      } },
      h("div.panel-head", h("h2", "Add a member")),
      h("div.form-section", h("div.grid3", field("User name", uname, "What they type to sign in"), field("Name", fname, "Optional"), h("label.field", h("span", "Role"), role, roleHint))),
      h("div.form-section", err, h("div.form-actions", add)));
    note.id = "team-note";
    const roleSel = r => h("select.sm", { "aria-label": `Role of ${r.username}`, disabled: r.owner || r.id === ME.id, onchange: async e => {
        try { await api(`/api/users/${r.id}`, { method: "PUT", json: { role: e.target.value } }); toast(`${r.username} is now ${ROLE[e.target.value][0].toLowerCase()}. They'll sign in again.`); }
        catch (ex) { toast(ex.message, "err"); e.target.value = r.role; }
      } }, Object.entries(ROLE).map(([k, [l]]) => h("option", { value: k, selected: k === r.role }, l)));
    const actions = r => r.owner || r.id === ME.id ? h("span.muted.small", r.owner ? "Owner" : "You") : h("div.row", { style: "gap:6px;justify-content:flex-end" },
      h("button.btn.sm", { onclick: async e => { await busy(e.currentTarget, async () => {
        try { const x = await api(`/api/users/${r.id}/reset`, { method: "POST" }); $("#team-note").replaceChildren(secretCallout(r.username, x.temporary_password)); }
        catch (ex) { toast(ex.message, "err"); } }); } }, "Reset password"),
      h("button.btn.sm", { onclick: async () => {
        try { await api(`/api/users/${r.id}`, { method: "PUT", json: { disabled: !r.disabled } }); toast(r.disabled ? `${r.username} can sign in again.` : `${r.username} can't sign in now.`); teamPage(main); }
        catch (ex) { toast(ex.message, "err"); } } }, r.disabled ? "Turn on" : "Turn off"),
      h("button.btn.ghost.icon.sm", { title: `Remove ${r.username}`, "aria-label": `Remove ${r.username}`, onclick: async () => {
        if (!await confirmDialog({ title: `Remove ${r.username}?`, body: "They're signed out and can't sign in again. Their past actions stay in the activity log.", confirm: "Remove", danger: true })) return;
        try { await api(`/api/users/${r.id}`, { method: "DELETE" }); toast(`${r.username} removed.`); teamPage(main); } catch (ex) { toast(ex.message, "err"); } } }, icon("trash")));
    main.replaceChildren(
      pageHead({ title: "Team", sub: "Give each person their own sign-in and only the access they need. Every change anyone makes is in the activity log." }),
      note,
      h("section.panel.section", h("div.table-wrap", h("table.rtable",
        h("thead", h("tr", ["Member", "Role", "Last sign-in", ""].map(x => h("th", x)))),
        h("tbody", rows.map(r => h(`tr${r.disabled ? ".muted" : ""}`,
          td("Member", h("b", r.name || r.username), h("span.sub", r.username + (r.must_change ? " · hasn't signed in yet" : "") + (r.disabled ? " · turned off" : ""))),
          td("Role", roleSel(r)),
          td("Last sign-in", r.last_login ? h("span", { title: fmtTime(r.last_login) }, ago(r.last_login)) : h("span.muted", r.owner ? "–" : "Never")),
          h("td.actions", actions(r)))))))),
      h("div.section", form),
      h("div.grid3.section.roles", Object.entries(ROLE).map(([k, [l, d]]) => h("div.panel.panel-body", h("b", l), h("p.muted.small", d)))));
  }

  // ------------------------------------------------------------------ activity log (admins)
  async function activityPage(main) {
    const state = { q: "", user: "", rows: [] };
    const list = h("tbody");
    const more = h("button.btn", { type: "button" }, "Show older");
    const users = await api("/api/users");
    const who = h("select", { "aria-label": "Member" }, [h("option", { value: "" }, "Everyone"), ...users.map(u => h("option", { value: u.username }, u.name ? `${u.name} (${u.username})` : u.username))]);
    const search = h("div.search.input-icon", icon("search", "sm"), h("input", { type: "text", placeholder: "Filter by action, target or address", "aria-label": "Filter activity" }));
    const row = r => h(`tr${r.status >= 400 ? ".warnrow" : ""}`,
      td("When", h("span", { title: fmtTime(r.time) }, ago(r.time))),
      td("Who", h("b", r.user), r.role ? h("span.sub", ROLE[r.role]?.[0] || r.role) : null),
      td("What", r.action, r.status >= 400 ? h("span.badge.sev.high", { style: "margin-left:8px" }, "Refused") : null),
      td("Target", h("span.mono.small.wrap", r.target || "–")),
      td("From", h("span.mono.small", r.ip || "–")));
    async function load(reset) {
      const before = reset || !state.rows.length ? "" : state.rows[state.rows.length - 1].time;
      const qs = new URLSearchParams({ limit: 100, ...(state.q && { q: state.q }), ...(state.user && { user_name: state.user }), ...(before && { before }) });
      const rows = await api(`/api/activity?${qs}`);
      state.rows = reset ? rows : state.rows.concat(rows);
      list.replaceChildren(...(state.rows.length ? state.rows.map(row) : [h("tr", h("td", { colspan: 5 }, empty("log", "Nothing yet", "Sign-ins, scans and changes show up here.")))]));
      more.classList.toggle("hidden", rows.length < 100);
    }
    let t = null;
    $("input", search).addEventListener("input", e => { clearTimeout(t); t = setTimeout(() => { state.q = e.target.value.trim(); load(true); }, 250); });
    who.addEventListener("change", () => { state.user = who.value; load(true); });
    more.addEventListener("click", () => busy(more, () => load(false)));
    main.replaceChildren(
      pageHead({ title: "Activity log", sub: "Who signed in, started scans and changed settings, newest first. Kept for the last 20,000 actions." }),
      h("section.panel", h("div.filters.panel-body", who, search),
        h("div.table-wrap", h("table.rtable", h("thead", h("tr", ["When", "Who", "What", "Target", "From"].map(x => h("th", x)))), list)),
        h("div.panel-body", { style: "text-align:center" }, more)));
    await load(true);
  }

  function ticketSettings() {
    const box = h("section.panel", h("div.panel-head", h("h2", "Tickets"), h("span.muted.small", "Turn findings into GitHub issues or Jira tickets")), h("div.panel-body", h("div.skeleton", { style: "height:80px" })));
    (async () => {
      const cfg = await api("/api/tickets/config");
      const forms = [
        ["github", "GitHub issues", [["repo", "Repository", "owner/name", "The issues go here"], ["token_env", "Token variable", "SECAGENT_GITHUB_TOKEN", "Name of the environment variable that holds a token with Issues: read and write"]]],
        ["jira", "Jira", [["base", "Jira site", "https://yourteam.atlassian.net", ""], ["project", "Project key", "SEC", ""], ["issue_type", "Issue type", "Bug", ""],
          ["email_env", "Email variable", "SECAGENT_JIRA_EMAIL", "Jira Cloud: the variable with the account email. Leave empty for a Data Center personal token"],
          ["token_env", "Token variable", "SECAGENT_JIRA_TOKEN", "Name of the variable that holds the API token"]]],
      ].map(([kind, title, fields]) => {
        const c = cfg[kind] || {};
        const inputs = Object.fromEntries(fields.map(([k, , ph]) => [k, h("input", { type: "text", value: c[k] ?? (k === "token_env" || k === "email_env" ? ph : ""), placeholder: ph, spellcheck: "false", autocomplete: "off" })]));
        const min = h("select", SEV.slice(0, 4).map(x => h("option", { value: x, selected: (c.min_severity || "high") === x }, `${x[0].toUpperCase()}${x.slice(1)} and worse`)));
        const err = h("p.form-error", { role: "alert" });
        const save = h("button.btn.primary.sm", { type: "submit" }, cfg[kind] ? "Save" : `Turn on ${title}`);
        const status = cfg[kind] ? h(`span.badge${cfg[kind].ready ? ".ok" : ""}`, cfg[kind].ready ? "Ready" : "Token variable not set on the server") : h("span.badge", "Off");
        return h("form.form-section", { novalidate: true, onsubmit: async e => {
            e.preventDefault(); err.textContent = "";
            await busy(save, async () => {
              try { await api("/api/tickets/config", { json: { kind, ...Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.value.trim()])), min_severity: min.value } }); toast(`${title} saved.`); route(); }
              catch (ex) { err.textContent = ex.message; }
            }, "Saving");
          } },
          h("div.title", h("b", title), status),
          h("div.grid2", ...fields.map(([k, label, , hint]) => field(label, inputs[k], hint || null)), field("Default for “Create tickets”", min)),
          err, h("div.form-actions", cfg[kind] ? h("button.btn.sm", { type: "button", onclick: async () => { await api(`/api/tickets/config/${kind}`, { method: "DELETE" }); toast(`${title} turned off.`); route(); } }, "Turn off") : null, save));
      });
      box.replaceChildren(box.firstChild, ...forms,
        h("div.panel-body", h("p.muted.small", "Tokens stay in the server's environment; only the variable's name is saved here. Each finding gets one ticket: running it again links the existing one.")));
    })().catch(e => box.replaceChildren(box.firstChild, h("div.panel-body", h("p.form-error", e.message))));
    return box;
  }

  async function settingsPage(main) {
    const me = await api("/api/me");
    const cur = (() => { try { return localStorage.getItem("secagent-theme") || "system"; } catch { return "system"; } })();
    const THEMES = [["system", "System"], ["light", "Light"], ["dark", "Dark"]];
    const themeBtns = THEMES.map(([k, l]) => h("button", { type: "button", "aria-pressed": String(k === cur), onclick: () => {
      try { k === "system" ? localStorage.removeItem("secagent-theme") : localStorage.setItem("secagent-theme", k); } catch { /* storage blocked */ }
      k === "system" ? document.documentElement.removeAttribute("data-theme") : document.documentElement.setAttribute("data-theme", k);
      themeBtns.forEach((b, i) => b.setAttribute("aria-pressed", String(THEMES[i][0] === k)));
    } }, l));
    const err = h("p.form-error", { role: "alert" });
    const save = h("button.btn.primary", { type: "submit" }, "Change password");
    main.replaceChildren(
      pageHead({ title: "Settings", sub: `Signed in as ${ME.name || ME.username} (${ROLE[ME.role]?.[0] || ME.role})` }),
      ME.must_change ? h("div.callout.warn.section", icon("key"), h("div.grow", h("b", "Choose your own password"),
        h("p", "You signed in with a one-time password. Pick your own below; until then you can look around but not change anything."))) : null,
      h("div.stack",
        panel("Appearance", null, h("div.panel-body.row", { style: "justify-content:space-between" },
          h("div", h("b", "Theme"), h("p.muted.small", "System follows your device's light or dark setting.")), h("div.seg", themeBtns))),
        h("form.panel", { novalidate: true, onsubmit: async e => {
            e.preventDefault(); err.textContent = "";
            if ($("#p-new").value.length < 12) { err.textContent = "Use at least 12 characters for the new password."; return; }
            await busy(save, async () => {
              try { await api("/api/password", { json: { current: $("#p-cur").value, new: $("#p-new").value } }); toast("Password changed. Please sign in again."); ME.must_change = false; showLogin(); }
              catch (ex) { err.textContent = ex.message; }
            }, "Saving");
          } },
          h("div.panel-head", h("h2", ME.id === 0 ? "Owner password" : "Your password")),
          h("div.form-section", h("div.grid2",
            field("Current password", h("input", { type: "password", id: "p-cur", autocomplete: "current-password" })),
            field("New password", h("input", { type: "password", id: "p-new", autocomplete: "new-password", minlength: 12 }), "At least 12 characters. Everyone signed in is signed out.")),
            err, h("div.form-actions", save))),
        can("admin") ? ticketSettings() : null,
        panel("Session", null, h("div.panel-body.row", { style: "justify-content:space-between" },
          h("div", h("b", "Sign out of this browser"), h("p.muted.small", `secagent ${me.version}`)),
          h("button.btn", { onclick: async () => { await api("/api/logout", { method: "POST" }); showLogin(); } }, icon("logout", "sm"), "Sign out")))));
  }

  boot().then(() => { if ($("#app-view").classList.contains("hidden")) showLogin(); });
}
