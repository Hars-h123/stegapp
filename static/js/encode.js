/* Encode page: real state machine driven by actual backend responses. */
(function () {
  "use strict";

  var $ = STEG.$;
  var $$ = STEG.$$;

  function readConfig() {
    var node = document.getElementById("encode-config");
    var config = {
      samples: [],
      maxCoverBytes: 20 * 1024 * 1024,
      maxSecretBytes: 32 * 1024 * 1024,
      preselectSample: "",
    };
    if (!node) return config;

    try {
      if (node.dataset.samples) config.samples = JSON.parse(node.dataset.samples) || [];
    } catch (error) {
      config.samples = [];
    }
    if (node.dataset.maxCoverBytes) config.maxCoverBytes = Number(node.dataset.maxCoverBytes);
    if (node.dataset.maxSecretBytes) config.maxSecretBytes = Number(node.dataset.maxSecretBytes);
    config.preselectSample = node.dataset.preselectSample || "";
    return config;
  }

  document.addEventListener("DOMContentLoaded", function () {
    var cfg = readConfig();

    /* ── Elements ─────────────────────────────────────────────────────── */
    var form = $("#encode-form");
    var formCard = $("#encode-form-card");
    var resultScreen = $("#result-screen");

    var coverModeButtons = $$("[data-cover-mode]");
    var samplePanel = $("#sample-panel");
    var uploadPanel = $("#upload-panel");
    var imageSourceInput = $("#image_source");

    var coverInput = $("#cover-input");
    var coverDropzone = $("#cover-dropzone");
    var coverPreview = $("#cover-preview");
    var coverPreviewImg = $("#cover-preview-img");
    var coverPreviewBadge = $("#cover-preview-badge");
    var coverClear = $("#cover-clear");

    var secretModeButtons = $$("[data-secret-mode]");
    var textPanel = $("#text-panel");
    var filePanel = $("#file-panel");
    var secretTypeInput = $("#secret_type");
    var messageInput = $("#message-input");
    var messageCount = $("#message-count");
    var secretInput = $("#secret-input");
    var secretDropzone = $("#secret-dropzone");
    var secretTile = $("#secret-tile");
    var secretTileName = $("#secret-tile-name");
    var secretTileMeta = $("#secret-tile-meta");
    var secretTileExt = $("#secret-tile-ext");
    var secretClear = $("#secret-clear");

    var passwordInput = $("#encode-password");
    var passwordConfirm = $("#encode-password-confirm");
    var confirmHint = $("#confirm-hint");
    var passwordRules = $("#password-rules");
    var passwordStrength = $("#password-strength");

    var meter = $("#capacity-meter");
    var meterFill = $("#meter-fill");
    var meterTrack = $("#meter-track");
    var meterUsage = $("#meter-usage");
    var meterLabel = $("#meter-label");
    var meterDims = $("#meter-dims");
    var meterCapacity = $("#meter-capacity");
    var meterPayload = $("#meter-payload");
    var meterOverhead = $("#meter-overhead");
    var capacityError = $("#capacity-error");

    var asideCover = $("#aside-cover");
    var asideContent = $("#aside-content");
    var asidePayload = $("#aside-payload");
    var asideCapacity = $("#aside-capacity");
    var asideFits = $("#aside-fits");

    var encodeBtn = $("#encode-btn");
    var encodeBtnLabel = $("#encode-btn-label");
    var formError = $("#form-error");
    var formErrorText = $("#form-error-text");

    /* ── State ────────────────────────────────────────────────────────── */
    var state = {
      coverMode: "sample",
      secretMode: "text",
      coverFile: null,
      secretFile: null,
      capacity: null, // {capacity_bytes, overhead_bytes, width, height}
      sampleName: null,
      busy: false,
      coverObjectUrl: null,
    };

    var updateStrength = STEG.bindPasswordStrength(passwordInput, passwordRules, passwordStrength);
    STEG.bindPasswordToggle($("#password-toggle"), passwordInput);

    // Restore a sample preselected from the landing page.
    if (cfg.preselectSample) {
      var match = $$('input[name="sample_img"]').filter(function (radio) {
        return radio.value === cfg.preselectSample;
      })[0];
      if (match) setSample(match.value, match);
    } else {
      var checked = $('input[name="sample_img"]:checked');
      if (checked) setSample(checked.value, checked);
    }

    /* ── Cover mode ───────────────────────────────────────────────────── */
    coverModeButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        setCoverMode(button.getAttribute("data-cover-mode"));
      });
    });

    function setCoverMode(mode) {
      state.coverMode = mode;
      imageSourceInput.value = mode;

      coverModeButtons.forEach(function (button) {
        button.setAttribute("aria-pressed", button.getAttribute("data-cover-mode") === mode ? "true" : "false");
      });

      if (mode === "sample") {
        STEG.show(samplePanel);
        STEG.hide(uploadPanel);
        var checked = $('input[name="sample_img"]:checked');
        if (checked) {
          setSample(checked.value, checked);
        } else {
          location.reload(); // no sample chosen yet
        }
      } else {
        STEG.hide(samplePanel);
        STEG.show(uploadPanel);
        state.sampleName = null;
        if (state.coverFile) {
          requestCapacity(state.coverFile);
        } else {
          hideMeter();
        }
        asideCover.textContent = state.coverFile ? state.coverFile.name : "Upload";
      }
      updateFitsSummary();
    }

    function setSample(name, radio) {
      state.sampleName = name;
      state.coverFile = null;
      if (radio) radio.checked = true;
      asideCover.textContent = "Sample";
      requestCapacity(null);
    }

    $$('input[name="sample_img"]').forEach(function (radio) {
      radio.addEventListener("change", function () {
        setSample(radio.value, radio);
      });
    });

    /* ── Cover upload ─────────────────────────────────────────────────── */
    STEG.bindDropzone(coverDropzone, coverInput, function (file) {
      if (file.size > cfg.maxCoverBytes) {
        showFormError("That cover image is too large. The limit is " + STEG.formatBytes(cfg.maxCoverBytes) + ".");
        return;
      }
      state.coverFile = file;
      state.sampleName = null;

      if (state.coverObjectUrl) URL.revokeObjectURL(state.coverObjectUrl);
      state.coverObjectUrl = URL.createObjectURL(file);
      coverPreviewImg.src = state.coverObjectUrl;
      STEG.show(coverPreview);
      coverDropzone.classList.add("is-filled");
      asideCover.textContent = file.name;

      requestCapacity(file);
    });

    if (coverClear) {
      coverClear.addEventListener("click", function (event) {
        event.stopPropagation();
        clearCover();
      });
    }

    function clearCover() {
      state.coverFile = null;
      coverInput.value = "";
      coverPreviewImg.removeAttribute("src");
      STEG.hide(coverPreview);
      coverDropzone.classList.remove("is-filled");
      if (state.coverObjectUrl) URL.revokeObjectURL(state.coverObjectUrl);
      state.coverObjectUrl = null;
      hideMeter();
      asideCover.textContent = "Not selected";
      updateFitsSummary();
    }

    /* ── Secret mode ──────────────────────────────────────────────────── */
    secretModeButtons.forEach(function (button) {
      button.addEventListener("click", function () {
        setSecretMode(button.getAttribute("data-secret-mode"));
      });
    });

    function setSecretMode(mode) {
      state.secretMode = mode;
      secretTypeInput.value = mode;

      secretModeButtons.forEach(function (button) {
        button.setAttribute("aria-pressed", button.getAttribute("data-secret-mode") === mode ? "true" : "false");
      });

      if (mode === "text") {
        STEG.show(textPanel);
        STEG.hide(filePanel);
        asideContent.textContent = "Text";
      } else {
        STEG.hide(textPanel);
        STEG.show(filePanel);
        asideContent.textContent = state.secretFile ? state.secretFile.name : "File";
      }
      updatePayloadEstimate();
    }

    messageInput.addEventListener("input", function () {
      messageCount.textContent = messageInput.value.length + " character" + (messageInput.value.length === 1 ? "" : "s");
      updatePayloadEstimate();
    });

    STEG.bindDropzone(secretDropzone, secretInput, function (file) {
      setSecretFile(file);
    });

    if (secretClear) {
      secretClear.addEventListener("click", function () {
        state.secretFile = null;
        secretInput.value = "";
        STEG.hide(secretTile);
        secretDropzone.classList.remove("is-filled");
        asideContent.textContent = "File";
        updatePayloadEstimate();
      });
    }

    function setSecretFile(file) {
      if (file.size > cfg.maxSecretBytes) {
        showFormError("That file is too large to hide. The limit is " + STEG.formatBytes(cfg.maxSecretBytes) + ".");
        return;
      }
      state.secretFile = file;
      secretDropzone.classList.add("is-filled");
      secretTileName.textContent = file.name;
      secretTileMeta.textContent = STEG.formatBytes(file.size) + " · " + (file.type || "unknown type");
      secretTileExt.textContent = (file.name.split(".").pop() || "file").slice(0, 4);
      STEG.show(secretTile);
      asideContent.textContent = file.name;
      updatePayloadEstimate();
    }

    passwordConfirm.addEventListener("input", function () {
      var matches = passwordConfirm.value === passwordInput.value;
      confirmHint.textContent = passwordConfirm.value ? (matches ? "Matches" : "Does not match") : "Must match";
      confirmHint.style.color = passwordConfirm.value ? (matches ? "var(--success)" : "var(--danger)") : "";
      passwordConfirm.setAttribute("aria-invalid", passwordConfirm.value && !matches ? "true" : "false");
    });

    /* ── Capacity ─────────────────────────────────────────────────────── */
    var capacityRequest = 0;

    function requestCapacity(file) {
      var requestId = ++capacityRequest;
      var body = new FormData();
      body.append("image_source", state.coverMode);
      if (state.secretMode === "file" && state.secretFile) {
        body.append("secret_type", "file");
        body.append("secret_name", state.secretFile.name);
      } else {
        body.append("secret_type", "text");
        body.append("secret_name", "message.txt");
      }

      if (state.coverMode === "sample") {
        body.append("sample_img", state.sampleName || "");
      } else if (file) {
        body.append("image", file, file.name);
      } else {
        hideMeter();
        return;
      }

      meterLabel.textContent = "Measuring capacity…";
      STEG.show(meter);

      STEG.postForm("/api/capacity", body, { attempts: 2 })
        .then(function (result) {
          if (requestId !== capacityRequest) return; // a newer request won
          if (!result.ok) {
            hideMeter();
            showCapacityError(STEG.errorMessage(result, "Could not read that cover image."));
            return;
          }
          capacityError.classList.add("hidden");
          state.capacity = result.data.capacity;
          renderMeter();
          updatePayloadEstimate();
        })
        .catch(function (error) {
          if (requestId !== capacityRequest) return;
          hideMeter();
          showCapacityError(
            error.retryable
              ? "The server did not respond. It may be waking up — check your connection and try again."
              : "Could not read that cover image."
          );
        });
    }

    function showCapacityError(message) {
      capacityError.textContent = message;
      STEG.show(capacityError);
      state.capacity = null;
      updateFitsSummary();
    }

    function hideMeter() {
      STEG.hide(meter);
      state.capacity = null;
    }

    function estimatedPayloadBytes() {
      if (!state.capacity) return 0;
      var base = state.capacity.overhead_bytes || 0;
      if (state.secretMode === "file") {
        return state.secretFile ? base + state.secretFile.size : 0;
      }
      var bytes = new TextEncoder().encode(messageInput.value).length;
      return bytes ? base + bytes : 0;
    }

    function renderMeter() {
      if (!state.capacity) return;
      var cap = state.capacity;
      var estimate = estimatedPayloadBytes();
      var ratio = cap.capacity_bytes ? estimate / cap.capacity_bytes : 0;

      meterDims.textContent = cap.width + "×" + cap.height;
      meterCapacity.textContent = STEG.formatBytes(cap.capacity_bytes);
      meterPayload.textContent = estimate ? STEG.formatBytes(estimate) : "—";
      meterOverhead.textContent = STEG.formatBytes(cap.overhead_bytes || 0);

      var pct = Math.min(100, Math.max(0, ratio * 100));
      meterFill.style.width = pct.toFixed(1) + "%";
      meterUsage.textContent = estimate
        ? pct.toFixed(pct < 10 ? 1 : 0) + "% used · " + STEG.formatBytes(Math.max(0, cap.capacity_bytes - estimate)) + " free"
        : STEG.formatBytes(cap.capacity_bytes) + " available";

      meter.classList.toggle("is-warn", ratio > 0.8 && ratio <= 1);
      meter.classList.toggle("is-over", ratio > 1);
      meterTrack.setAttribute("aria-valuenow", String(Math.round(pct)));

      if (ratio > 1) {
        meterLabel.textContent = "Too large for this image";
        showCapacityError(
          "This content needs " + STEG.formatBytes(estimate) + " but the image can hold " +
          STEG.formatBytes(cap.capacity_bytes) + ". Choose a larger cover image or smaller content."
        );
      } else {
        meterLabel.textContent = "Capacity";
        capacityError.classList.add("hidden");
      }
      updateFitsSummary();
    }

    function updatePayloadEstimate() {
      if (state.capacity) {
        renderMeter();
      }
      var estimate = state.capacity ? estimatedPayloadBytes() : 0;
      asidePayload.textContent = estimate ? STEG.formatBytes(estimate) : "—";
      asideCapacity.textContent = state.capacity ? STEG.formatBytes(state.capacity.capacity_bytes) : "—";
      updateFitsSummary();
    }

    function updateFitsSummary() {
      if (!state.capacity) {
        asideFits.textContent = "—";
        asideFits.style.color = "";
        return;
      }
      var estimate = estimatedPayloadBytes();
      if (!estimate) {
        asideFits.textContent = "Awaiting content";
        asideFits.style.color = "";
        return;
      }
      var fits = estimate <= state.capacity.capacity_bytes;
      asideFits.textContent = fits ? "Yes" : "No";
      asideFits.style.color = fits ? "var(--success)" : "var(--danger)";
    }

    /* ── Validation + submit ──────────────────────────────────────────── */
    function showFormError(message) {
      formErrorText.textContent = message;
      STEG.show(formError);
      formError.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    function clearFormError() {
      STEG.hide(formError);
      formErrorText.textContent = "";
    }

    /** Validate in the order the form is filled, reporting the first problem. */
    function validate() {
      if (state.coverMode === "sample" && !state.sampleName) {
        return "Choose a sample cover image.";
      }
      if (state.coverMode === "upload" && !state.coverFile) {
        return "Upload a cover image, or switch to a sample.";
      }

      if (state.secretMode === "text" && !messageInput.value.trim()) {
        return "Type the message you want to hide.";
      }
      if (state.secretMode === "file" && !state.secretFile) {
        return "Choose the file you want to hide.";
      }

      // Password policy: mirror the rules shown under the field.
      var score = updateStrength();
      if (!score.passed.length) return "Your password must be at least 8 characters.";
      if (!score.passed.upper) return "Your password needs at least one uppercase letter.";
      if (!score.passed.lower) return "Your password needs at least one lowercase letter.";
      if (!score.passed.number) return "Your password needs at least one number.";
      if (passwordInput.value !== passwordConfirm.value) {
        return "The two passwords do not match.";
      }

      if (state.capacity) {
        var estimate = estimatedPayloadBytes();
        if (estimate > state.capacity.capacity_bytes) {
          return "Your content does not fit in this image. Pick a larger cover image or smaller content.";
        }
      }
      return null;
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (state.busy) return;
      clearFormError();

      var problem = validate();
      if (problem) {
        showFormError(problem);
        return;
      }

      var body = new FormData();
      body.append("image_source", state.coverMode);
      body.append("secret_type", state.secretMode);
      body.append("password", passwordInput.value);

      if (state.coverMode === "sample") {
        body.append("sample_img", state.sampleName);
      } else {
        body.append("image", state.coverFile, state.coverFile.name);
      }

      if (state.secretMode === "file") {
        body.append("secret_file", state.secretFile, state.secretFile.name);
      } else {
        body.append("message", messageInput.value);
      }

      setBusy(true);
      STEG.overlay.open("Encoding your image", "Encrypting the payload and embedding it in the pixels.", [
        "Validating uploads",
        "Encrypting with AES-256-GCM",
        "Embedding into pixel data",
        "Preparing the download",
      ]);
      STEG.overlay.step(0, "active");

      STEG.postForm("/api/encode", body, {
        attempts: 3,
        onStatus: function (status) {
          if (status === "waking") {
            var sub = document.getElementById("overlay-sub");
            if (sub) sub.textContent = "The server is waking up. This can take up to a minute on the free tier.";
          }
        },
      })
        .then(function (result) {
          if (!result.ok) {
            STEG.overlay.close();
            setBusy(false);
            showFormError(STEG.errorMessage(result, "Encoding failed."));
            return;
          }
          STEG.overlay.step(2, "done");
          STEG.overlay.step(3, "done");
          STEG.overlay.close();
          setBusy(false);
          showResult(result.data);
        })
        .catch(function (error) {
          STEG.overlay.close();
          setBusy(false);
          showFormError(
            error.retryable
              ? "The server could not be reached. It may be starting up — wait a moment and try again."
              : "Encoding failed. Please try again."
          );
        });
    });

    function setBusy(busy) {
      state.busy = busy;
      encodeBtn.disabled = busy;
      encodeBtnLabel.textContent = busy ? "Encoding…" : "Encrypt & create image";
      encodeBtn.setAttribute("aria-busy", busy ? "true" : "false");
    }

    function showResult(data) {
      $("#result-preview").src = data.download_url + "?inline=1";
      $("#result-preview-badge").textContent = "PNG · " + STEG.formatBytes(data.output_bytes);
      $("#result-share-link").value = data.share_url;
      $("#result-qr").src = data.qr_url;
      $("#download-btn").href = data.download_url;
      $("#gmail-btn").href =
        "https://mail.google.com/mail/?view=cm&fs=1" +
        "&su=" + encodeURIComponent("A StegApp image for you") +
        "&body=" + encodeURIComponent(
          "I've hidden a message for you inside this image.\n\n" + data.share_url +
          "\n\nThe download link expires in about " + STEG.formatDuration(data.expires_in) +
          ". The password will be sent separately — never in the same message or email."
        );
      $("#result-size").textContent = STEG.formatBytes(data.output_bytes);
      $("#result-payload").textContent = STEG.formatBytes(data.encrypted_bytes);
      $("#result-usage").textContent =
        data.capacity.capacity_bytes
          ? ((data.encrypted_bytes / data.capacity.capacity_bytes) * 100).toFixed(1) + "% of " +
            STEG.formatBytes(data.capacity.capacity_bytes)
          : "—";
      $("#result-sha").textContent = STEG.truncateMiddle(data.output_sha256, 12);
      $("#result-sha").title = data.output_sha256;
      $("#result-expiry").textContent = "This link expires in about " + STEG.formatDuration(data.expires_in) + ".";
      $("#result-subtitle").textContent =
        data.kind === "text"
          ? "Your message was encrypted and embedded successfully."
          : "Your file was encrypted and embedded successfully.";

      STEG.hide(formCard);
      STEG.show(resultScreen);
      resultScreen.removeAttribute("hidden");
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function resetToForm(keepCover) {
      STEG.show(formCard);
      STEG.hide(resultScreen);
      resultScreen.setAttribute("hidden", "");
      $("#result-preview").removeAttribute("src");
      clearFormError();
      if (!keepCover) {
        clearCover();
      }
      messageInput.value = "";
      messageCount.textContent = "0 characters";
      passwordInput.value = "";
      passwordConfirm.value = "";
      confirmHint.textContent = "Must match";
      confirmHint.style.color = "";
      updateStrength();
      hideMeter();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    $("#reset-btn").addEventListener("click", function () {
      resetToForm(true);
    });

    $("#copy-link-btn").addEventListener("click", function () {
      STEG.copyText($("#result-share-link").value)
        .then(function () {
          STEG.toast("Share link copied", "ok");
        })
        .catch(function () {
          STEG.toast("Could not copy — select the link and copy it manually.", "error");
        });
    });

    // Warn before leaving with unsaved work in the form.
    window.addEventListener("beforeunload", function (event) {
      if (state.busy || (!formCard.classList.contains("hidden") && state.secretFile) ) {
        event.preventDefault();
        event.returnValue = "";
      }
    });

    updateFitsSummary();
  });
})();
