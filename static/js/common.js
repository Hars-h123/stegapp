/* Shared helpers: DOM, fetch with cold-start handling, toasts, formatting. */
(function () {
  "use strict";

  var STEG = (window.STEG = window.STEG || {});

  /* ── DOM ──────────────────────────────────────────────────────────────── */

  STEG.$ = function (selector, scope) {
    return (scope || document).querySelector(selector);
  };

  STEG.$$ = function (selector, scope) {
    return Array.prototype.slice.call((scope || document).querySelectorAll(selector));
  };

  STEG.show = function (element) {
    if (element) element.classList.remove("hidden");
  };

  STEG.hide = function (element) {
    if (element) element.classList.add("hidden");
  };

  STEG.escapeHtml = function (value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (char) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char];
    });
  };

  /* ── Formatting ───────────────────────────────────────────────────────── */

  STEG.formatBytes = function (bytes, decimals) {
    var value = Number(bytes) || 0;
    if (value < 1024) return value + " B";
    var units = ["KB", "MB", "GB"];
    var index = -1;
    do {
      value /= 1024;
      index += 1;
    } while (value >= 1024 && index < units.length - 1);
    return value.toFixed(decimals == null ? (value >= 100 ? 0 : 1) : decimals) + " " + units[index];
  };

  STEG.formatDuration = function (seconds) {
    var total = Math.max(0, Math.round(Number(seconds) || 0));
    if (total < 60) return total + " seconds";
    var minutes = Math.round(total / 60);
    if (minutes < 60) return minutes + (minutes === 1 ? " minute" : " minutes");
    var hours = Math.round(minutes / 60);
    return hours + (hours === 1 ? " hour" : " hours");
  };

  STEG.truncateMiddle = function (text, keep) {
    var source = String(text || "");
    var limit = keep || 18;
    if (source.length <= limit * 2 + 3) return source;
    return source.slice(0, limit) + "…" + source.slice(-limit);
  };

  /* ── Toasts ───────────────────────────────────────────────────────────── */

  function toastStack() {
    var stack = document.querySelector(".toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.className = "toast-stack";
      stack.setAttribute("role", "status");
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    return stack;
  }

  STEG.toast = function (message, tone, timeout) {
    var stack = toastStack();
    var node = document.createElement("div");
    node.className = "toast" + (tone ? " toast--" + tone : "");
    var icon = tone === "ok" ? "✓" : tone === "error" ? "!" : "i";
    node.innerHTML =
      '<span aria-hidden="true" style="font-weight:700">' + icon + "</span><span>" +
      STEG.escapeHtml(message) +
      "</span>";
    stack.appendChild(node);

    window.setTimeout(function () {
      node.classList.add("is-leaving");
      window.setTimeout(function () {
        if (node.parentNode) node.parentNode.removeChild(node);
      }, 220);
    }, timeout || 3400);
  };

  /* ── Clipboard ────────────────────────────────────────────────────────── */

  STEG.copyText = function (text) {
    var value = String(text == null ? "" : text);

    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(value).catch(function () {
        return legacyCopy(value);
      });
    }
    return legacyCopy(value);

    function legacyCopy(input) {
      return new Promise(function (resolve, reject) {
        var area = document.createElement("textarea");
        area.value = input;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.top = "-1000px";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        var ok = false;
        try {
          ok = document.execCommand("copy");
        } catch (err) {
          ok = false;
        }
        document.body.removeChild(area);
        ok ? resolve() : reject(new Error("copy failed"));
      });
    }
  };

  /* ── Fetch with cold-start tolerance ──────────────────────────────────── */

  function sleep(ms) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, ms);
    });
  }

  /**
   * POST a request and normalise the outcome.
   *
   * Render free instances spin down; the first request then waits for the
   * container to boot and can fail with a network error or a 502/503.  We
   * retry those (never 4xx, never a POST the server may have accepted) and
   * surface "waking up" to the caller via onStatus.
   *
   * Resolves with {ok, status, data}; rejects only for genuine network
   * failures after all retries, with error.retryable = true.
   */
  STEG.postForm = async function (url, formData, options) {
    var opts = options || {};
    var attempts = opts.attempts || 3;
    var onStatus = opts.onStatus || function () {};
    var lastError = null;

    for (var attempt = 0; attempt < attempts; attempt += 1) {
      try {
        onStatus(attempt === 0 ? "requesting" : "waking");
        var response = await fetch(url, {
          method: "POST",
          body: formData,
          credentials: "same-origin",
          headers: { Accept: "application/json" },
          cache: "no-store",
        });

        // Gateway errors from a cold container: retry.
        if (response.status === 502 || response.status === 503 || response.status === 504) {
          lastError = new Error("The server is starting up.");
          lastError.retryable = true;
          if (attempt < attempts - 1) {
            await sleep(1400 * (attempt + 1));
            continue;
          }
          throw lastError;
        }

        var payload = null;
        var text = await response.text();
        if (text) {
          try {
            payload = JSON.parse(text);
          } catch (parseError) {
            payload = null;
          }
        }

        if (payload === null) {
          lastError = new Error(
            "The server returned an unreadable response. Please try again."
          );
          lastError.status = response.status;
          throw lastError;
        }

        onStatus("done");
        return { ok: response.ok, status: response.status, data: payload };
      } catch (error) {
        // A parse/validation failure above already carries a status: no retry.
        if (error.status && error.status < 500) throw error;

        lastError = error;
        lastError.retryable = true;
        if (attempt < attempts - 1) {
          await sleep(1400 * (attempt + 1));
          continue;
        }
      }
    }

    lastError = lastError || new Error("Network request failed.");
    lastError.retryable = true;
    throw lastError;
  };

  STEG.errorMessage = function (result, fallback) {
    if (result && result.data && result.data.error) return result.data.error;
    if (result && result.status === 413) return "That upload is too large for this server.";
    if (result && result.status === 429) return "Too many requests — please wait a moment.";
    return fallback || "Something went wrong. Please try again.";
  };

  /* ── Overlay / progress ───────────────────────────────────────────────── */

  STEG.overlay = {
    open: function (title, subtitle, steps) {
      var node = document.getElementById("overlay");
      if (!node) return null;
      var titleEl = document.getElementById("overlay-title");
      var subEl = document.getElementById("overlay-sub");
      var listEl = document.getElementById("overlay-steps");
      if (titleEl && title) titleEl.textContent = title;
      if (subEl && subtitle) subEl.textContent = subtitle;
      if (listEl) {
        listEl.innerHTML = "";
        (steps || []).forEach(function (step) {
          var li = document.createElement("li");
          li.textContent = step;
          listEl.appendChild(li);
        });
      }
      node.classList.remove("hidden");
      return node;
    },
    step: function (index, state) {
      var listEl = document.getElementById("overlay-steps");
      if (!listEl) return;
      var items = listEl.children;
      if (items[index]) {
        items[index].className = state === "done" ? "is-done" : state === "active" ? "is-active" : "";
      }
    },
    close: function () {
      var node = document.getElementById("overlay");
      if (node) node.classList.add("hidden");
    },
  };

  /* ── File input helpers ───────────────────────────────────────────────── */

  STEG.pickFile = function (input, file, accept) {
    // Enforce `accept` on drag-and-drop, which bypasses it natively.
    if (accept && file) {
      var name = (file.name || "").toLowerCase();
      var allowed = accept
        .split(",")
        .map(function (item) {
          return item.trim().toLowerCase();
        })
        .filter(Boolean);

      var matches = allowed.some(function (rule) {
        if (rule.startsWith(".")) return name.endsWith(rule);
        if (rule.endsWith("/*")) return (file.type || "").startsWith(rule.slice(0, -1));
        return (file.type || "") === rule;
      });
      if (!matches) return false;
    }

    try {
      var transfer = new DataTransfer();
      transfer.items.add(file);
      input.files = transfer.files;
    } catch (err) {
      return false;
    }
    return true;
  };

  STEG.bindDropzone = function (zone, input, onFile) {
    var depth = 0;

    zone.addEventListener("click", function (event) {
      if (event.target !== input) input.click();
    });

    zone.addEventListener("keydown", function (event) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        input.click();
      }
    });

    ["dragenter", "dragover"].forEach(function (type) {
      zone.addEventListener(type, function (event) {
        event.preventDefault();
        if (type === "dragenter") depth += 1;
        zone.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach(function (type) {
      zone.addEventListener(type, function (event) {
        event.preventDefault();
        if (type === "dragleave") depth = Math.max(0, depth - 1);
        if (type === "drop") depth = 0;
        if (depth === 0) zone.classList.remove("is-dragover");
      });
    });

    zone.addEventListener("drop", function (event) {
      var files = event.dataTransfer && event.dataTransfer.files;
      if (!files || !files.length) return;
      var file = files[0];
      if (STEG.pickFile(input, file, input.getAttribute("accept"))) {
        onFile(file);
      } else {
        STEG.toast("That file type is not supported here.", "error");
      }
    });

    input.addEventListener("change", function () {
      if (input.files && input.files.length) onFile(input.files[0]);
    });
  };

  /* ── Password strength ────────────────────────────────────────────────── */

  STEG.passwordScore = function (value) {
    var password = String(value || "");
    var passed = {
      length: password.length >= 8,
      upper: /[A-Z]/.test(password),
      lower: /[a-z]/.test(password),
      number: /\d/.test(password),
      special: /[^A-Za-z0-9]/.test(password),
    };
    var count = Object.keys(passed).filter(function (key) {
      return passed[key];
    }).length;

    var level = 0;
    if (password.length === 0) level = 0;
    else if (count <= 2) level = 1;
    else if (count === 3) level = 2;
    else if (count === 4) level = 3;
    else if (count === 5 && password.length >= 10) level = 4;
    else if (count === 5) level = 3;

    return { passed: passed, count: count, level: level, length: password.length };
  };

  STEG.bindPasswordStrength = function (input, rulesRoot, strengthRoot) {
    var rules = {
      length: rulesRoot ? rulesRoot.querySelector('[data-rule="length"]') : null,
      upper: rulesRoot ? rulesRoot.querySelector('[data-rule="upper"]') : null,
      lower: rulesRoot ? rulesRoot.querySelector('[data-rule="lower"]') : null,
      number: rulesRoot ? rulesRoot.querySelector('[data-rule="number"]') : null,
      special: rulesRoot ? rulesRoot.querySelector('[data-rule="special"]') : null,
    };

    function update() {
      var result = STEG.passwordScore(input.value);
      Object.keys(rules).forEach(function (key) {
        if (!rules[key]) return;
        rules[key].classList.toggle("is-ok", Boolean(result.passed[key]));
      });
      if (strengthRoot) strengthRoot.setAttribute("data-level", String(result.level));
      return result;
    }

    input.addEventListener("input", update);
    update();          // paint the initial state
    return update;     // the caller can re-evaluate on demand
  };

  STEG.bindPasswordToggle = function (button, input) {
    if (!button || !input) return;
    button.addEventListener("click", function () {
      var showing = input.getAttribute("type") === "text";
      input.setAttribute("type", showing ? "password" : "text");
      button.textContent = showing ? "Show" : "Hide";
      button.setAttribute("aria-pressed", showing ? "false" : "true");
      input.focus();
    });
  };
})();
