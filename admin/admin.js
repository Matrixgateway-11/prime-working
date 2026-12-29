/* Prime Working — admin panel. Token held in memory only (a refresh returns
   to the login card by design). All dynamic data is rendered via
   textContent / createElement — never innerHTML — so stored user text
   (UA, referrer, inquiry fields, security detail) cannot script this UI. */
(function () {
  "use strict";

  /* ---------- state ---------- */
  var token = null;
  var pollTimer = null;
  var lastOverview = null;
  var viewsOffset = 0;
  var viewsTotal = 0;
  var dismissedAt = 0;
  var lastCritTs = 0;

  var $ = function (id) { return document.getElementById(id); };

  /* ---------- element helpers (data-safe) ---------- */
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function td(text, cls) {
    var c = document.createElement("td");
    if (cls) c.className = cls;
    c.textContent = text == null ? "" : String(text);
    return c;
  }
  function emptyRow(msg) {
    var tr = el("tr");
    var c = document.createElement("td");
    c.colSpan = 8;
    c.className = "wrapcell";
    c.textContent = msg;
    c.style.cssText = "white-space:normal;text-align:center;color:var(--ink-2);padding:26px 0;font-size:0.95rem;background:var(--tint);";
    tr.appendChild(c);
    return tr;
  }

  /* ---------- formatting ---------- */
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function fmtTime(ts) {
    var d = new Date(ts * 1000);
    return MONTHS[d.getMonth()] + " " + d.getDate() +
      " " + ("0" + d.getHours()).slice(-2) + ":" + ("0" + d.getMinutes()).slice(-2);
  }
  function timeAgo(ts) {
    var s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  }
  function fmtDate(d) {
    var p = String(d).split("-");
    return p[2] + " " + MONTHS[parseInt(p[1], 10) - 1];
  }

  /* ---------- API helper ---------- */
  function api(path, opts) {
    opts = opts || {};
    var headers = Object.assign({}, opts.headers);
    if (token) headers["X-Admin-Token"] = token;
    return fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body
    }).then(function (res) {
      if (res.status === 401 && path.indexOf("/api/login") === -1) {
        sessionLost();
      }
      return res;
    });
  }
  function sessionLost() {
    token = null;
    stopPoll();
    $("dash").hidden = true;
    $("login-view").hidden = false;
    $("login-error").hidden = false;
    $("login-error").textContent = "Session expired — sign in again.";
  }
  function jres(res) {
    return res.json().catch(function () { return {}; });
  }

  /* ---------- login ---------- */
  $("login-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var pw = $("login-password").value;
    $("login-error").hidden = true;
    fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pw })
    }).then(function (res) {
      return jres(res).then(function (d) { return { res: res, d: d }; });
    }).then(function (o) {
      if (o.res.ok) {
        token = o.d.token;
        enterDash();
      } else if (o.res.status === 429) {
        $("login-error").hidden = false;
        $("login-error").textContent = "Too many attempts — try again in " +
          (o.d.retry_after || 300) + " seconds.";
      } else {
        $("login-error").hidden = false;
        $("login-error").textContent = "Wrong password — check and try again.";
      }
    }).catch(function () {
      $("login-error").hidden = false;
      $("login-error").textContent = "Could not reach the server.";
    });
  });

  $("signout").addEventListener("click", function () {
    api("/api/logout", { method: "POST" }).catch(function () {});
    token = null;
    stopPoll();
    $("dash").hidden = true;
    $("login-view").hidden = false;
  });

  function enterDash() {
    $("login-view").hidden = true;
    $("dash").hidden = false;
    loadSettings();
    refreshAll(true);
    startPoll();
  }

  /* ---------- tabs ---------- */
  Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (b) {
    b.addEventListener("click", function () { switchTab(b.getAttribute("data-tab")); });
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-goto]"), function (b) {
    b.addEventListener("click", function () { switchTab(b.getAttribute("data-goto")); });
  });
  function switchTab(name) {
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (b) {
      b.classList.toggle("on", b.getAttribute("data-tab") === name);
    });
    Array.prototype.forEach.call(document.querySelectorAll(".tabpane"), function (p) {
      p.hidden = p.id !== "tab-" + name;
    });
    if (name === "views") loadViews(0);
    if (name === "inquiries") loadInquiries();
    if (name === "security") { loadEvents(); loadBlocklist(); }
    if (name === "logins") loadLogins();
  }

  /* ---------- polling ---------- */
  function startPoll() {
    stopPoll();
    pollTimer = setInterval(refreshAll, 10000);
  }
  function stopPoll() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) stopPoll();
    else if (token) { refreshAll(true); startPoll(); }
  });
  function refreshAll(force) {
    if (!token) return;
    loadOverview(force || true);
  }

  /* ---------- overview ---------- */
  function loadOverview() {
    api("/api/overview").then(function (res) {
      return jres(res).then(function (o) {
        lastOverview = o;
        renderKPIs(o);
        renderChart(o.series || []);
        renderTopPages(o.top_pages || []);
        renderRecentLogins(o.recent_logins || []);
        renderBanner(o.security || {});
        renderInqBadge((o.inquiries || {}).new || 0);
        renderSecBadge((o.security || {}).events_15m || 0);
        $("ov-updated").textContent = "Updated " +
          new Date().toLocaleTimeString("en-GB");
      });
    }).catch(function () {});
  }

  function kpiCard(num, label, sub, alert) {
    var c = el("div", "kpi" + (alert ? " alert" : ""));
    c.appendChild(el("div", "kpi-num", String(num)));
    c.appendChild(el("div", "kpi-label", label));
    if (sub) c.appendChild(el("div", "kpi-sub", sub));
    return c;
  }
  function renderKPIs(o) {
    var grid = $("kpi-grid");
    grid.textContent = "";
    var inq = o.inquiries || {}, sec = o.security || {}, lg = o.logins_24h || {};
    grid.appendChild(kpiCard(o.views_today, "Views today",
      (o.views_7d || 0) + " in last 7 days"));
    grid.appendChild(kpiCard(inq.new || 0, "Open inquiries",
      (inq.total || 0) + " total · " + (inq.converted || 0) + " converted"));
    grid.appendChild(kpiCard(sec.events_15m || 0, "Security events · 15 min",
      (sec.blocked || 0) + " IP" + ((sec.blocked || 0) === 1 ? "" : "s") + " blocked",
      !!sec.live));
    grid.appendChild(kpiCard(lg.ok || 0, "Logins · 24 h",
      (lg.fail || 0) + " failed attempt" + ((lg.fail || 0) === 1 ? "" : "s"),
      (lg.fail || 0) > (lg.ok || 0)));
  }

  /* ---------- chart (pure SVG, no dependencies) ---------- */
  function renderChart(series) {
    var host = $("chart");
    host.textContent = "";
    if (!series.length || series.every(function (d) { return !d.views && !d.unique; })) {
      host.appendChild(el("div", "chart-empty",
        "No views yet — open the site and the chart fills in."));
      return;
    }
    var W = 800, H = 240, padL = 34, padR = 10, padT = 14, padB = 30;
    var iw = W - padL - padR, ih = H - padT - padB;
    var max = 1;
    series.forEach(function (d) { max = Math.max(max, d.views || 0, d.unique || 0); });
    function X(i) { return padL + (series.length > 1 ? iw * i / (series.length - 1) : iw / 2); }
    function Y(v) { return padT + ih - (v / max) * ih; }

    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Page views and unique IPs per day, last 30 days");

    // gridlines + y labels
    for (var g = 0; g <= 4; g++) {
      var y = padT + ih * g / 4;
      var ln = document.createElementNS("http://www.w3.org/2000/svg", "line");
      ln.setAttribute("x1", padL); ln.setAttribute("x2", W - padR);
      ln.setAttribute("y1", y); ln.setAttribute("y2", y);
      ln.setAttribute("stroke", "#D3DDE6");
      ln.setAttribute("stroke-width", "1");
      svg.appendChild(ln);
      var t = document.createElementNS("http://www.w3.org/2000/svg", "text");
      t.setAttribute("x", padL - 6); t.setAttribute("y", y + 4);
      t.setAttribute("text-anchor", "end");
      t.setAttribute("font-size", "10");
      t.setAttribute("fill", "#4B5E70");
      t.textContent = String(Math.round(max * (1 - g / 4)));
      svg.appendChild(t);
    }
    // area under views
    var area = document.createElementNS("http://www.w3.org/2000/svg", "polygon");
    area.setAttribute("points",
      (padL + "," + (padT + ih)) + " " +
      series.map(function (d, i) { return X(i) + "," + Y(d.views || 0); }).join(" ") +
      " " + (W - padR) + "," + (padT + ih));
    area.setAttribute("fill", "rgba(59,121,180,0.08)");
    svg.appendChild(area);
    // polylines
    function poly(key, color, dash) {
      var p = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
      p.setAttribute("points", series.map(function (d, i) {
        return X(i) + "," + Y(d[key] || 0);
      }).join(" "));
      p.setAttribute("fill", "none");
      p.setAttribute("stroke", color);
      p.setAttribute("stroke-width", key === "views" ? "2.5" : "2");
      if (dash) p.setAttribute("stroke-dasharray", "5 4");
      svg.appendChild(p);
    }
    poly("views", "#3B79B4", false);
    poly("unique", "#A5D149", true);
    // x labels every 5th day
    series.forEach(function (d, i) {
      if (i % 5 === 0 || i === series.length - 1) {
        var tx = document.createElementNS("http://www.w3.org/2000/svg", "text");
        tx.setAttribute("x", X(i)); tx.setAttribute("y", H - 8);
        tx.setAttribute("text-anchor", "middle");
        tx.setAttribute("font-size", "10");
        tx.setAttribute("fill", "#4B5E70");
        tx.textContent = fmtDate(d.d);
        svg.appendChild(tx);
      }
    });
    host.appendChild(svg);

    var legend = el("div", "chart-legend");
    var s1 = el("span"); s1.appendChild(el("span", "swatch", "")).firstChild.style.background = "#3B79B4";
    s1.appendChild(document.createTextNode(" Views"));
    var s2 = el("span"); s2.appendChild(el("span", "swatch", "")).firstChild.style.background = "#A5D149";
    s2.appendChild(document.createTextNode(" Unique IPs (dashed)"));
    legend.appendChild(s1); legend.appendChild(s2);
    host.appendChild(legend);
  }

  function renderTopPages(rows) {
    var host = $("top-pages");
    host.textContent = "";
    if (!rows.length) {
      host.appendChild(el("p", "bl-empty", "No views yet."));
      return;
    }
    rows.forEach(function (r) {
      var line = el("div", "topline");
      line.appendChild(el("span", "lbl", r.path || "/"));
      line.appendChild(el("span", "n", String(r.views)));
      host.appendChild(line);
    });
  }
  function renderRecentLogins(rows) {
    var host = $("recent-logins");
    host.textContent = "";
    if (!rows.length) {
      host.appendChild(el("p", "bl-empty", "No logins yet."));
      return;
    }
    rows.forEach(function (r) {
      var line = el("div", "topline");
      line.appendChild(el("span", "lbl", r.ip || "—"));
      var chip = el("span", "chip " + (r.ok ? "chip-ok" : "chip-failed"),
        r.ok ? "success" : "failed");
      var when = el("span", "when", timeAgo(r.ts));
      line.appendChild(when);
      line.appendChild(chip);
      host.appendChild(line);
    });
  }
  function renderInqBadge(n) {
    var b = $("badge-inq");
    if (n > 0) { b.hidden = false; b.textContent = String(n); }
    else b.hidden = true;
  }
  function renderSecBadge(n) {
    var b = $("badge-sec");
    if (n > 0) { b.hidden = false; b.textContent = String(n); }
    else b.hidden = true;
  }

  /* ---------- attack banner ---------- */
  function renderBanner(sec) {
    var banner = $("attack-banner");
    var last = sec.last;
    var live = sec.live && last;
    if (live && last.ts > dismissedAt && last.ts >= lastCritTs) {
      $("attack-text").textContent = "Security alert — " +
        (last.detail || last.type || "activity") + " from " + last.ip +
        " (" + timeAgo(last.ts) + ")";
      banner.hidden = false;
      if (["high", "crit"].indexOf(last.severity) >= 0 && last.ts > lastCritTs) {
        lastCritTs = last.ts;
        dismissedAt = 0;
      }
    } else {
      banner.hidden = true;
    }
  }
  $("attack-go").addEventListener("click", function () { switchTab("security"); });

  /* ---------- views ---------- */
  function loadViews(offset) {
    api("/api/views?limit=50&offset=" + (offset || 0)).then(function (res) {
      return jres(res).then(function (d) {
        viewsOffset = offset || 0;
        viewsTotal = d.total || 0;
        var body = $("views-body");
        if (offset === 0) body.textContent = "";
        var rows = d.rows || [];
        if (!rows.length && offset === 0) {
          $("views-empty").hidden = false;
        } else {
          $("views-empty").hidden = true;
          rows.forEach(function (v) {
            var tr = el("tr");
            tr.appendChild(td(fmtTime(v.ts)));
            tr.appendChild(td(v.ip, "mono"));
            tr.appendChild(td(v.path, "mono"));
            tr.appendChild(td(v.ua || "—", "mono"));
            tr.appendChild(td(v.referrer || "—", "mono"));
            body.appendChild(tr);
          });
        }
        $("views-more").hidden = (viewsOffset + rows.length) >= viewsTotal;
      });
    }).catch(function () {});
  }
  $("views-more").addEventListener("click", function () { loadViews(viewsOffset + 50); });
  $("views-export").addEventListener("click", function () { exportCSV("views"); });

  /* ---------- inquiries ---------- */
  var inqFilter = "all";
  var inqSearch = "";
  function loadInquiries() {
    var qs = "/api/inquiries?status=" + encodeURIComponent(inqFilter) +
      (inqSearch ? "&q=" + encodeURIComponent(inqSearch) : "");
    api(qs).then(function (res) {
      return jres(res).then(function (d) {
        var body = $("inq-body");
        body.textContent = "";
        var rows = d.rows || [];
        $("inq-empty").hidden = rows.length > 0;
        rows.forEach(function (r) { body.appendChild(inqRow(r)); });
      });
    }).catch(function () {});
  }
  function inqRow(r) {
    var tr = el("tr");
    var nameTd = td(r.name || "—");
    if (r.company) nameTd.appendChild(el("div", "dim", " " + r.company));
    tr.appendChild(nameTd);
    tr.appendChild(td(r.phone, "mono"));
    tr.appendChild(td(r.product || "—", null));
    tr.appendChild(td(r.message || "—", "wrapcell"));
    tr.appendChild(tdChip(r.status, "chip-" + r.status));
    tr.appendChild(td(timeAgo(r.ts)));
    var act = document.createElement("td");
    act.className = "wrapcell";
    var actions = el("div", "row-actions");
    if (r.status === "new") {
      actions.appendChild(inqAction(r.id, "contacted", "Contacted"));
      actions.appendChild(inqAction(r.id, "converted", "Convert"));
      actions.appendChild(inqAction(r.id, "rejected", "Reject"));
    } else if (r.status === "contacted") {
      actions.appendChild(inqAction(r.id, "converted", "Convert"));
      actions.appendChild(inqAction(r.id, "rejected", "Reject"));
    } else {
      actions.appendChild(inqAction(r.id, "new", "Reopen"));
    }
    var del = el("button", "pip danger", "Delete");
    del.addEventListener("click", function () {
      if (!confirm("Delete this inquiry? This cannot be undone.")) return;
      api("/api/inquiries/" + r.id, { method: "DELETE" })
        .then(function () { loadInquiries(); loadOverview(); })
        .catch(function () {});
    });
    actions.appendChild(del);
    act.appendChild(actions);
    tr.appendChild(act);
    return tr;
  }
  function tdChip(text, cls) {
    var c = document.createElement("td");
    c.appendChild(el("span", "chip " + cls, text));
    return c;
  }
  function inqAction(id, status, label) {
    var b = el("button", "pip", label);
    b.addEventListener("click", function () {
      api("/api/inquiries/" + id + "/status", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: status })
      }).then(function () { loadInquiries(); loadOverview(); })
        .catch(function () {});
    });
    return b;
  }
  $("inq-status-filter").addEventListener("change", function () {
    inqFilter = this.value;
    loadInquiries();
  });
  var searchTimer = null;
  $("inq-search").addEventListener("input", function () {
    var v = this.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function () { inqSearch = v.trim(); loadInquiries(); }, 350);
  });
  $("inq-export").addEventListener("click", function () { exportCSV("inquiries"); });

  /* ---------- security ---------- */
  function loadEvents() {
    api("/api/events?limit=100").then(function (res) {
      return jres(res).then(function (d) {
        var body = $("sec-body");
        body.textContent = "";
        var rows = d.rows || [];
        $("sec-empty").hidden = rows.length > 0;
        var myIp = lastOverview ? lastOverview.my_ip : "";
        rows.forEach(function (ev) {
          var tr = el("tr");
          tr.appendChild(td(timeAgo(ev.ts)));
          var sevTd = document.createElement("td");
          sevTd.appendChild(el("span", "chip sev sev-" + ev.severity, ev.severity));
          tr.appendChild(sevTd);
          tr.appendChild(td(ev.type || "—", "mono"));
          var ipTd = td(ev.ip || "—", "mono");
          if (ev.ip === myIp) {
            var you = el("span", "chip chip-you");
            you.textContent = "you ";
            ipTd.insertBefore(you, ipTd.firstChild);
          }
          tr.appendChild(ipTd);
          tr.appendChild(td(ev.detail || "—", "wrapcell"));
          var act = document.createElement("td");
          var blockBtn = el("button", "pip danger", "Block");
          if (ev.ip === myIp) blockBtn.disabled = true;
          blockBtn.addEventListener("click", function () { blockIp(ev.ip); });
          act.appendChild(blockBtn);
          tr.appendChild(act);
          body.appendChild(tr);
        });
        renderOffenders(d.offenders || [], myIp);
      });
    }).catch(function () {});
  }
  function renderOffenders(rows, myIp) {
    var host = $("top-offenders");
    host.textContent = "";
    if (!rows.length) {
      host.appendChild(el("p", "bl-empty", "No repeat offenders in the last 24 h."));
      return;
    }
    rows.forEach(function (o) {
      var line = el("div", "topline");
      line.appendChild(el("span", "lbl", o.ip));
      line.appendChild(el("span", "n", o.n + " event" + (o.n === 1 ? "" : "s")));
      var b = el("button", "pip", "Block");
      if (o.ip === myIp) b.disabled = true;
      b.addEventListener("click", function () { blockIp(o.ip); });
      line.appendChild(b);
      host.appendChild(line);
    });
  }
  function loadBlocklist() {
    api("/api/blocklist").then(function (res) {
      return jres(res).then(function (d) {
        var host = $("blocklist");
        host.textContent = "";
        var rows = d.rows || [];
        if (!rows.length) {
          host.appendChild(el("p", "bl-empty", "Nothing blocked."));
          return;
        }
        rows.forEach(function (b) {
          var item = el("div", "bl-item");
          item.appendChild(el("span", "ip", b.ip));
          item.appendChild(el("span", "chip chip-blocked", b.auto ? "auto" : "manual"));
          item.appendChild(el("span", "note", (b.note || "") + " · " +
            (b.expires_at ? "expires " + timeAgo(-b.expires_at) : "permanent")));
          var x = el("button", "x", "×");
          x.title = "Unblock " + b.ip;
          x.addEventListener("click", function () { unblockIp(b.ip); });
          item.appendChild(x);
          host.appendChild(item);
        });
      });
    }).catch(function () {});
  }
  function blockIp(ip) {
    if (!ip) return;
    api("/api/block", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: ip })
    }).then(function (res) {
      return jres(res).then(function (d) {
        var msg = $("block-msg");
        msg.className = "fine-print " + (res.ok ? "ok" : "err");
        msg.textContent = res.ok ? "Blocked " + ip + "." :
          (d.error === "own address" ? "That is the IP this browser is using — " +
          "blocking it would lock you out." :
          (d.error || "Could not block " + ip + "."));
        if (res.ok) { loadBlocklist(); loadOverview(); }
      });
    }).catch(function () {});
  }
  function unblockIp(ip) {
    api("/api/block/" + encodeURIComponent(ip), { method: "DELETE" })
      .then(function () { loadBlocklist(); loadOverview(); })
      .catch(function () {});
  }
  $("manual-block").addEventListener("submit", function (e) {
    e.preventDefault();
    var ip = $("manual-block-ip").value.trim();
    if (!ip) return;
    blockIp(ip);
    $("manual-block-ip").value = "";
  });
  $("sec-export").addEventListener("click", function () { exportCSV("events"); });

  /* ---------- logins ---------- */
  function loadLogins() {
    api("/api/logins?limit=100").then(function (res) {
      return jres(res).then(function (d) {
        var body = $("logins-body");
        body.textContent = "";
        var rows = d.rows || [];
        $("logins-empty").hidden = rows.length > 0;
        rows.forEach(function (l) {
          var tr = el("tr");
          tr.appendChild(td(fmtTime(l.ts)));
          tr.appendChild(td(l.ip || "—", "mono"));
          tr.appendChild(tdChip(l.ok ? "success" : "failed",
            l.ok ? "chip-ok" : "chip-failed"));
          tr.appendChild(td(l.ua || "—", "mono"));
          body.appendChild(tr);
        });
      });
    }).catch(function () {});
  }
  $("logins-export").addEventListener("click", function () { exportCSV("logins"); });

  /* ---------- settings ---------- */
  function loadSettings() {
    api("/api/settings").then(function (res) {
      return jres(res).then(function (s) {
        if (s.auto_block !== undefined) $("auto-block-toggle").checked = s.auto_block === "1";
        if (s.block_hours) $("block-hours").value = String(s.block_hours);
        if (s.pending_password_change === "1") {
          var msg = $("pw-msg");
          msg.className = "fine-print err";
          msg.textContent = "You are using the temporary password from first start — change it now.";
        }
      });
    }).catch(function () {});
    // session info
    api("/api/me").then(function (res) {
      return jres(res).then(function (o) {
        var host = $("session-info");
        host.textContent = "";
        if (o.expires_at) {
          host.appendChild(el("div", null, ""));
          var d1 = el("div");
          d1.appendChild(el("span", null, "Connected from "));
          d1.appendChild(el("strong", "mono", o.ip || "—"));
          var d2 = el("div", null, "Session expires " +
            new Date(o.expires_at * 1000).toLocaleString("en-GB"));
          host.appendChild(d1);
          host.appendChild(d2);
        }
      });
    }).catch(function () {});
  }

  function putSettings(obj, savedMsg) {
    api("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(obj)
    }).then(function (res) {
      return jres(res).then(function () {
        if (res.ok) flashMsg("block-msg", savedMsg, true);
      });
    }).catch(function () {});
  }
  $("auto-block-toggle").addEventListener("change", function () {
    var on = this.checked;
    putSettings({ auto_block: on }, "Auto-block " + (on ? "on" : "off") + " — saved.");
  });
  $("block-hours").addEventListener("change", function () {
    putSettings({ block_hours: parseInt(this.value, 10) }, "Block duration saved.");
  });
  function flashMsg(id, text, ok) {
    var m = $(id);
    m.className = "fine-print " + (ok ? "ok" : "err");
    m.textContent = text;
    setTimeout(function () { if (m.textContent === text) m.textContent = ""; }, 4000);
  }

  $("pw-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var cur = $("pw-current").value, n1 = $("pw-new").value, n2 = $("pw-new2").value;
    var msg = $("pw-msg");
    if (n1 !== n2) {
      msg.className = "fine-print err";
      msg.textContent = "New passwords do not match.";
      return;
    }
    api("/api/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current: cur, new: n1 })
    }).then(function (res) {
      return jres(res).then(function (d) {
        if (res.ok) {
          msg.className = "fine-print ok";
          msg.textContent = "Password updated. Other devices must sign in again.";
          this.reset();
          loadSettings();
        } else {
          msg.className = "fine-print err";
          msg.textContent = d.error || "Could not update the password.";
        }
      });
    }).catch(function () {
      msg.className = "fine-print err";
      msg.textContent = "Could not reach the server.";
    });
  });

  /* ---------- CSV export ---------- */
  function exportCSV(kind) {
    api("/api/export/" + kind + ".csv").then(function (res) {
      return res.blob();
    }).then(function (blob) {
      var url = URL.createObjectURL(blob);
      var a = el("a", null, "Download " + kind + ".csv");
      a.href = url;
      a.download = "prime-" + kind + "-" + new Date().toISOString().slice(0, 10) + ".csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
    }).catch(function () {});
  }

  /* ---------- boot ---------- */
  // The token lives only in this JS variable. A refresh always starts at the
  // login card — deliberate, so stale credentials can't outlive the page.
  $("login-view").hidden = false;
  $("dash").hidden = true;
})();
