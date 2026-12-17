/* Progressive enhancement for the local GUI form.
 * Without JavaScript the form still posts normally; the server keeps inputs.
 * With JavaScript it prevents duplicate submits, shows a loading status, keeps
 * the form usable after errors, and adds a client-side request timeout.
 */
(function () {
  "use strict";

  var DEFAULT_TIMEOUT_MS = 120000;
  var pending = false;

  function statusElement() {
    return document.getElementById("request-status");
  }

  function setStatus(text, isError) {
    var node = statusElement();
    if (!node) {
      return;
    }
    node.textContent = text;
    node.classList.toggle("error", Boolean(isError));
  }

  function setPending(value) {
    pending = value;
    var button = document.getElementById("analyze-submit");
    if (button) {
      button.disabled = value;
      button.setAttribute("aria-busy", value ? "true" : "false");
    }
  }

  document.addEventListener("click", function (event) {
    var target = event.target;
    if (!target || !target.closest) {
      return;
    }
    var button = target.closest("button.example[data-fill-target]");
    if (!button) {
      return;
    }
    var input = document.getElementById(button.getAttribute("data-fill-target"));
    if (input) {
      input.value = button.getAttribute("data-fill-value") || "";
      input.focus();
    }
  });

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form || form.id !== "analyze-form") {
      return;
    }
    event.preventDefault();
    if (pending) {
      setStatus("A request is already running. Please wait for it to finish.", false);
      return;
    }

    var timeoutMs = parseInt(form.getAttribute("data-timeout-ms") || "", 10);
    if (!isFinite(timeoutMs) || timeoutMs <= 0) {
      timeoutMs = DEFAULT_TIMEOUT_MS;
    }
    var controller = new AbortController();
    var timer = window.setTimeout(function () {
      controller.abort();
    }, timeoutMs);

    setPending(true);
    setStatus(
      "Analyzing… local processing may take a while if an explicit T5 generator is enabled.",
      false
    );

    fetch(form.action, {
      method: "POST",
      body: new FormData(form),
      credentials: "same-origin",
      signal: controller.signal
    })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("HTTP " + response.status);
        }
        return response.text();
      })
      .then(function (html) {
        var parsed = new DOMParser().parseFromString(html, "text/html");
        var newMain = parsed.getElementById("main-content");
        if (!newMain) {
          throw new Error("unexpected response");
        }
        var currentMain = document.getElementById("main-content");
        if (currentMain) {
          currentMain.replaceWith(newMain);
        }
        setPending(false);
        setStatus("");
        if (newMain.querySelector(".panel.error")) {
          newMain.querySelector(".panel.error").scrollIntoView({ block: "center" });
        }
      })
      .catch(function (error) {
        setPending(false);
        if (error && error.name === "AbortError") {
          setStatus(
            "Request timed out after " + Math.round(timeoutMs / 1000) +
              " s. The local server may still be processing. Wait for it to finish, then retry; " +
              "to avoid model loading, restart the GUI without --checkpoint. Your input is kept below.",
            true
          );
        } else {
          setStatus(
            "Request failed before a result arrived. Is the local GUI still running? " +
              "Your input is kept; retry when ready.",
            true
          );
        }
      })
      .finally(function () {
        window.clearTimeout(timer);
      });
  });

  window.addEventListener("pageshow", function () {
    setPending(false);
  });
})();
