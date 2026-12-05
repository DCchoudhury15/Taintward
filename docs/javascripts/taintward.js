/* Small interactive parts of the docs. Runs on every page load, including
   the in-place page loads of the theme's instant navigation. */

(function () {
  "use strict";

  // What each destination gets for the sample message on the home page.
  // Tokens are real output of Taintward with the public demo key.
  var OUT = {
    raw: ["Alice Lee", "234-12-1234", "alice.lee@example.com"],
    internal: ["c4lcr x7r", "281-06-6172", "clxj4.w7n@0m9dmp1.v4s"],
    llm: ["<PERSON_1>", "<SSN_1>", "<EMAIL_1>"],
    external: ["[PII]", "[PII]", "[PII]"],
    log: ["[PII]", "[PII]", "[PII]"],
    rag: ["[PII]", "[PII]", "[PII]"]
  };

  var WHY = {
    raw: "<b>Without Taintward</b> all three values leave exactly as they are, to every tool, model and log.",
    internal: "<b>internal</b> is a system you trust, such as your own database. It gets <b>reversible tokens</b> with the same shape. Only the key holder can turn them back.",
    llm: "<b>llm</b> is the model provider. It gets <b>numbered placeholders</b>, so it can still tell the values apart. The real values are put back into the answer before your code sees it.",
    external: "<b>external</b> is a third party API, an email or a webhook. It gets a <b>one-way mask</b>. A tool you did not list is treated as external.",
    log: "<b>log</b> is a log line, a span or a file. It gets a <b>one-way mask</b>, so raw values never reach storage.",
    rag: "<b>rag</b> is a vector store or search index. It gets a <b>one-way mask</b>, because embeddings can be turned back into text."
  };

  function setupTry(root) {
    if (root.dataset.ready) return;
    root.dataset.ready = "1";
    var out = root.querySelector(".tw-msg.out");
    var why = root.querySelector(".tw-why");
    var buttons = root.querySelectorAll("button[data-dest]");
    if (!out || !why || !buttons.length) return;
    var marks = out.querySelectorAll("mark");

    function show(dest) {
      var values = OUT[dest] || OUT.raw;
      marks.forEach(function (m, i) {
        m.textContent = values[i];
        m.setAttribute("data-dest", dest === "raw" ? "external" : dest);
        m.classList.remove("flash");
        void m.offsetWidth;
        m.classList.add("flash");
      });
      out.classList.toggle("raw", dest === "raw");
      why.innerHTML = WHY[dest];
      buttons.forEach(function (b) {
        b.setAttribute("aria-pressed", b.dataset.dest === dest ? "true" : "false");
      });
    }

    buttons.forEach(function (b) {
      b.addEventListener("click", function () { show(b.dataset.dest); });
    });
    show(root.dataset.start || "llm");
  }

  function setupExplorer(root) {
    if (root.dataset.ready) return;
    root.dataset.ready = "1";
    var tabs = root.querySelectorAll(".tw-stages button");
    var panels = root.querySelectorAll(".tw-stage");
    if (!tabs.length || !panels.length) return;
    root.classList.add("tw-js");

    function select(i) {
      tabs.forEach(function (t, j) {
        t.setAttribute("aria-selected", i === j ? "true" : "false");
        t.tabIndex = i === j ? 0 : -1;
      });
      panels.forEach(function (p, j) { p.hidden = i !== j; });
    }

    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { select(i); });
      t.addEventListener("keydown", function (e) {
        var next = null;
        if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
        if (e.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
        if (next !== null) {
          e.preventDefault();
          select(next);
          tabs[next].focus();
        }
      });
    });
    select(0);
  }

  function init() {
    document.querySelectorAll(".tw-try").forEach(setupTry);
    document.querySelectorAll(".tw-explorer").forEach(setupExplorer);
  }

  if (window.document$ && typeof window.document$.subscribe === "function") {
    window.document$.subscribe(init);
  } else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
