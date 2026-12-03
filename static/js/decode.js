/* Decode page: real state machine, no simulated success. */
(function () {
  "use strict";

  var $ = STEG.$;

  document.addEventListener("DOMContentLoaded", function () {
    var form = $("#decode-form");
    var formCard = $("#decode-form-card");

    var dropzone = $("#decode-dropzone");
    var fileInput = $("#decode-input");
    var preview = $("#decode-preview");
    var previewImg = $("#decode-preview-img");
    var previewBadge = $("#decode-preview-badge");
    var clearBtn = $("#decode-clear");

    var passwordInput = $("#decode-password");
    var decodeBtn = $("#decode-btn");
    var decodeBtnLabel = $("#decode-btn-label");
    var formError = $("#decode-form-error");
    var formErrorText = $("#decode-form-error-text");

    var result = $("#decode-result");
    var errorScreen = $("#decode-error");

    var state = { file: null, objectUrl: null, busy: false, decodedText: null };

    STEG.bindPasswordToggle($("#decode-password-toggle"), passwordInput);

    /* ── Upload ───────────────────────────────────────────────────────── */
    STEG.bindDropzone(dropzone, fileInput, function (file) {
      if (file.size > 12 * 1024 * 1024) {
        showFormError("That image is too large to upload (limit 12 MB).");
        return;
      }
      state.file = file;

      if (state.objectUrl) URL.revokeObjectURL(state.objectUrl);
      state.objectUrl = URL.createObjectURL(file);
      previewImg.src = state.objectUrl;
      previewBadge.textContent = file.name + " · " + STEG.formatBytes(file.size);
      STEG.show(preview);
      dropzone.classList.add("is-filled");
      clearFormError();
      hide(result);
      hide(errorScreen);
    });

    clearBtn.addEventListener("click", function (event) {
      event.stopPropagation();
      clearFile();
    });

    function clearFile() {
      state.file = null;
      fileInput.value = "";
      previewImg.removeAttribute("src");
      hide(preview);
      dropzone.classList.remove("is-filled");
      if (state.objectUrl) URL.revokeObjectURL(state.objectUrl);
      state.objectUrl = null;
    }

    function showFormError(message) {
      formErrorText.textContent = message;
      STEG.show(formError);
    }

    function clearFormError() {
      hide(formError);
      formErrorText.textContent = "";
    }

    function hide(node) {
      if (!node) return;
      node.classList.add("hidden");
      node.setAttribute("hidden", "");
    }

    function unhide(node) {
      if (!node) return;
      node.classList.remove("hidden");
      node.removeAttribute("hidden");
    }

    /* ── Submit ───────────────────────────────────────────────────────── */
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (state.busy) return;
      clearFormError();
      hide(result);
      hide(errorScreen);

      if (!state.file) {
        showFormError("Choose the encoded image you want to decode.");
        return;
      }
      if (!passwordInput.value) {
        showFormError("Enter the password that was used when encoding.");
        passwordInput.focus();
        return;
      }

      var body = new FormData();
      body.append("image", state.file, state.file.name);
      body.append("password", passwordInput.value);

      setBusy(true);
      STEG.overlay.open("Decoding your image", "Verifying the password and extracting the payload.", [
        "Reading the image",
        "Deriving the key",
        "Verifying authenticity",
        "Decrypting the content",
      ]);
      STEG.overlay.step(0, "active");

      STEG.postForm("/api/decode", body, {
        attempts: 3,
        onStatus: function (status) {
          if (status === "waking") {
            var sub = document.getElementById("overlay-sub");
            if (sub) sub.textContent = "The server is waking up. This can take up to a minute on the free tier.";
          }
        },
      })
        .then(function (response) {
          STEG.overlay.close();
          setBusy(false);

          if (!response.ok || !response.data || response.data.ok === false) {
            showError(STEG.errorMessage(response, "Decoding failed."));
            return;
          }
          showSuccess(response.data);
        })
        .catch(function (error) {
          STEG.overlay.close();
          setBusy(false);
          showError(
            error.retryable
              ? "The server could not be reached. It may still be starting up — please try again in a moment."
              : "Decoding failed. Please try again."
          );
        });
    });

    function setBusy(busy) {
      state.busy = busy;
      decodeBtn.disabled = busy;
      decodeBtnLabel.textContent = busy ? "Decoding…" : "Decode secret";
      decodeBtn.setAttribute("aria-busy", busy ? "true" : "false");
    }

    /* ── Success ──────────────────────────────────────────────────────── */
    function showSuccess(data) {
      hide(formCard);

      var subtitle = $("#result-subtitle");
      var textResult = $("#text-result");
      var fileResult = $("#file-result");
      var notice = $("#result-notice");

      if (data.type === "text") {
        unhide(textResult);
        hide(fileResult);
        state.decodedText = data.message;
        $("#decoded-message").textContent = data.message;
        $("#text-size").textContent = STEG.formatBytes(data.size) + " · " + data.message.length + " characters";
        subtitle.textContent = "Your decrypted message is shown below. Its checksum was verified.";
      } else {
        hide(textResult);
        unhide(fileResult);
        state.decodedText = null;

        $("#file-name").textContent = data.filename;
        $("#file-meta").textContent = STEG.formatBytes(data.size) + " · integrity verified";
        $("#file-ext").textContent = (data.filename.split(".").pop() || "file").slice(0, 4);
        $("#file-mime").textContent = data.mime || "application/octet-stream";
        $("#file-sha").textContent = STEG.truncateMiddle(data.sha256, 12);
        $("#file-sha").title = data.sha256;
        $("#file-format").textContent = data.format === "legacy-v1" ? "StegApp 1.x (legacy)" : "StegApp 2.x";
        $("#file-download").href = data.download_url;
        $("#file-download").setAttribute("download", data.filename);
        $("#file-expiry").textContent = data.expires_in
          ? "This download link expires in about " + STEG.formatDuration(data.expires_in) + ". Save the file now."
          : "";
        subtitle.textContent = "Your file was recovered and its SHA-256 digest matches the original.";
      }

      if (data.notice) {
        notice.textContent = data.notice;
        unhide(notice);
      } else {
        hide(notice);
      }

      unhide(result);
      result.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    /* ── Failure ──────────────────────────────────────────────────────── */
    function showError(message) {
      hide(formCard);
      hide(result);
      $("#error-message").textContent = message;
      $("#error-subtitle").textContent =
        "The password is incorrect, the image has no StegApp payload, or the hidden data was damaged.";
      unhide(errorScreen);
      errorScreen.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    function backToForm() {
      unhide(formCard);
      hide(result);
      hide(errorScreen);
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    $("#error-retry").addEventListener("click", backToForm);
    $("#decode-again").addEventListener("click", function () {
      backToForm();
      clearFile();
      passwordInput.value = "";
    });

    $("#copy-text-btn").addEventListener("click", function () {
      STEG.copyText(state.decodedText || "")
        .then(function () {
          STEG.toast("Message copied", "ok");
        })
        .catch(function () {
          STEG.toast("Could not copy. Select the text and copy it manually.", "error");
        });
    });

    $("#download-text-btn").addEventListener("click", function () {
      var blob = new Blob([state.decodedText || ""], { type: "text/plain;charset=utf-8" });
      var url = URL.createObjectURL(blob);
      var anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "stegapp-message.txt";
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    });
  });
})();
