/* Loaded in <head>, before anything is painted, and only from this server: the content security
   policy allows no inline scripts. */
(function () {
  "use strict";
  var KEY = "ipsecui-theme", root = document.documentElement;

  function stored() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function paint(theme) { root.setAttribute("data-bs-theme", theme === "dark" ? "dark" : "light"); }
  var system = window.matchMedia("(prefers-color-scheme: dark)");
  paint(stored() || (system.matches ? "dark" : "light"));
  system.addEventListener("change", function (e) { if (!stored()) paint(e.matches ? "dark" : "light"); });

  function all(selector, fn) { document.querySelectorAll(selector).forEach(fn); }
  function text(name) { return document.body.getAttribute("data-text-" + name) || ""; }

  function toast(message) {
    var t = document.createElement("div");
    t.className = "copy-toast";
    t.setAttribute("role", "status");
    t.textContent = message;
    document.body.appendChild(t);
    setTimeout(function () { t.classList.add("hide"); }, 1200);
    setTimeout(function () { t.remove(); }, 1600);
  }

  function copy(value) {
    function fallback() {
      var area = document.createElement("textarea");
      area.value = value;
      area.readOnly = true;                         // no keyboard on phones
      area.className = "copy-area";
      document.body.appendChild(area);
      area.select();
      area.setSelectionRange(0, value.length);      // iPhones need this one
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { /* not allowed */ }
      area.remove();
      toast(text(ok ? "copied" : "copy-failed"));
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(value).then(function () { toast(text("copied")); }, fallback);
    } else {
      fallback();
    }
  }

  // ---- times: the server sends UTC, the reader sees their own clock
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function clock(d) { return pad(d.getHours()) + ":" + pad(d.getMinutes()); }
  function day(d) { return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
  function localTimes() {
    all("time[data-ts]", function (el) {
      var d = new Date(parseInt(el.getAttribute("data-ts"), 10) * 1000), fmt = el.getAttribute("data-fmt");
      el.textContent = fmt === "time" ? clock(d) : fmt === "log" ? day(d) + " " + clock(d) + ":" + pad(d.getSeconds())
        : day(d) + " " + clock(d);
      if (fmt !== "log") el.title = d.toString();
    });
  }

  // ---- traffic chart: one tooltip for whichever column is hovered or focused
  function chartTips() {
    var tip = null;
    function line(cls, value) {
      var row = document.createElement("div"), key = document.createElement("i"), strong = document.createElement("strong");
      key.className = "chart-key " + cls;
      strong.textContent = value;
      row.append(key, strong);
      return row;
    }
    function show(slot) {
      hide();
      var start = new Date(parseInt(slot.getAttribute("data-tip-time"), 10) * 1000), end = new Date(start.getTime() + 3600000);
      tip = document.createElement("div");
      tip.className = "chart-tip small";
      var when = document.createElement("div");
      when.className = "chart-tip-time";
      when.textContent = clock(start) + " – " + clock(end);
      tip.append(when, line("chart-rx", slot.getAttribute("data-tip-rx")), line("chart-tx", slot.getAttribute("data-tip-tx")));
      slot.closest(".chart-plot").appendChild(tip);
      var plot = tip.parentElement.getBoundingClientRect(), box = slot.getBoundingClientRect(), width = tip.offsetWidth + 6;
      var right = box.right - plot.left + 6;        // next to the column, on the side where there is room
      tip.style.left = (right + width <= plot.width ? right : box.left - plot.left - width) + "px";
      slot.classList.add("active");
    }
    function hide() {
      all(".chart-slot.active", function (s) { s.classList.remove("active"); });
      if (tip) { tip.remove(); tip = null; }
    }
    all(".chart-slot", function (slot) {
      slot.addEventListener("pointerenter", function () { show(slot); });
      slot.addEventListener("focus", function () { show(slot); });
      slot.addEventListener("pointerleave", function (e) { if (e.pointerType !== "touch") hide(); });
      slot.addEventListener("blur", hide);
    });
    // a finger is gone as soon as it has tapped: the numbers stay until it taps somewhere else
    document.addEventListener("pointerdown", function (e) { if (!e.target.closest(".chart-slot")) hide(); });
  }

  // ---- forms
  function forms(tabler) {
    // radio buttons that decide which of several fields is shown
    all("input[data-shows]", function (radio) {
      function update() {
        all('input[name="' + radio.name + '"][data-shows]', function (other) {
          all(other.getAttribute("data-shows"), function (target) {
            target.classList.toggle("d-none", !other.checked);
            target.querySelectorAll("input").forEach(function (input) {
              input.disabled = !other.checked;
              input.required = other.checked && input.hasAttribute("data-required");
            });
          });
        });
      }
      radio.addEventListener("change", update);
      if (radio.checked) update();
    });

    all("form[data-autosubmit]", function (form) {
      form.addEventListener("change", function () { form.requestSubmit(); });
    });

    // <form data-confirm="question" data-confirm-button="Delete" data-confirm-style="warning">
    var modal = document.getElementById("confirm-modal"), pending = null;
    function snapshot(form) { return new URLSearchParams(new FormData(form)).toString(); }
    all("form[data-confirm-if-changed]", function (form) { form.initial = snapshot(form); });
    document.addEventListener("submit", function (e) {
      var form = e.target, question = form.getAttribute("data-confirm");
      if (!question || form.confirmed || (form.initial && form.initial === snapshot(form))) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      pending = form;
      var warning = form.getAttribute("data-confirm-style") === "warning", ok = modal.querySelector("[data-confirm-ok]");
      modal.querySelector("[data-confirm-text]").textContent = question;
      modal.querySelector(".modal-status").className = "modal-status " + (warning ? "bg-warning" : "bg-danger");
      ok.textContent = form.getAttribute("data-confirm-button");
      ok.className = "btn w-100 " + (warning ? "btn-warning" : "btn-danger");
      tabler.Modal.getOrCreateInstance(modal).show();
    }, true);
    if (modal) {
      modal.querySelector("[data-confirm-ok]").addEventListener("click", function () {
        if (!pending) return;
        pending.confirmed = true;
        pending.requestSubmit();
        pending = null;
      });
    }

    // a form that was refused comes back with what was typed into it, except for passwords
    var SAVED = "ipsecui-form", SECRET = /password|again|current/;
    function remember(form) {
      var values = [];
      new FormData(form).forEach(function (value, name) { if (name !== "csrf" && !SECRET.test(name)) values.push([name, value]); });
      try {
        sessionStorage.setItem(SAVED, JSON.stringify({page: location.pathname, action: form.getAttribute("action"), values: values}));
      } catch (e) { /* private mode */ }
    }
    (function restore() {
      var saved = null, reason = document.querySelector(".alert-danger");
      try { saved = JSON.parse(sessionStorage.getItem(SAVED)); sessionStorage.removeItem(SAVED); } catch (e) { /* private mode */ }
      if (!saved || saved.page !== location.pathname || !reason) return;
      all("form[method=post]:not([data-autosubmit])", function (form) {
        if (form.getAttribute("action") !== saved.action) return;
        form.querySelectorAll("input:not([type=hidden]), select").forEach(function (input) {
          var values = saved.values.filter(function (v) { return v[0] === input.name; }).map(function (v) { return v[1]; });
          if (input.type === "checkbox" || input.type === "radio") {
            input.checked = values.indexOf(input.value) >= 0;
            if (input.checked) input.dispatchEvent(new Event("change"));
          } else if (values.length) {
            input.value = values[0];
          }
        });
        if (form.closest(".modal")) {
          form.closest(".modal").setAttribute("data-autoshow", "");
          form.querySelector(".modal-body").prepend(reason);
        }
      });
    })();

    // no double submits on slow links
    document.addEventListener("submit", function (e) {
      if (e.defaultPrevented || e.target.method === "get") return;
      remember(e.target);
      e.target.querySelectorAll("button:not([type=button])").forEach(function (b) {
        setTimeout(function () { b.disabled = true; }, 0);
      });
    });

    all(".modal[data-autoshow]", function (m) { tabler.Modal.getOrCreateInstance(m).show(); });
    all(".modal", function (m) {
      m.addEventListener("shown.bs.modal", function () {
        var first = m.querySelector("input[type=text]:not([disabled]), input:not([type]):not([disabled])");
        if (first) first.focus();
      });
    });
  }

  // the browser's Back button may bring a page as it was: outdated, and with its buttons switched off
  window.addEventListener("pageshow", function (e) { if (e.persisted) location.reload(); });

  document.addEventListener("DOMContentLoaded", function () {
    all("[data-theme-set]", function (b) {
      b.addEventListener("click", function (e) {
        e.preventDefault();
        var theme = b.getAttribute("data-theme-set");
        try { localStorage.setItem(KEY, theme); } catch (x) { /* private mode */ }
        paint(theme);
      });
    });
    localTimes();
    chartTips();
    forms(window.tabler);

    document.addEventListener("click", function (e) {
      var c = e.target.closest("[data-copy]"), r = e.target.closest("[data-reveal]");
      if (c) { e.preventDefault(); copy(c.getAttribute("data-copy")); }
      if (r) {
        e.preventDefault();
        var input = document.getElementById(r.getAttribute("data-reveal")), show = input.type === "password";
        input.type = show ? "text" : "password";
        r.classList.toggle("revealed", show);
      }
    });

    all("input[data-filter]", function (input) {
      var rows = document.querySelectorAll(input.getAttribute("data-filter") + " tbody tr");
      input.addEventListener("input", function () {
        var q = input.value.trim().toLowerCase();
        rows.forEach(function (tr) {
          tr.hidden = q !== "" && (tr.getAttribute("data-search") || tr.textContent).toLowerCase().indexOf(q) < 0;
        });
      });
    });
  });
})();
