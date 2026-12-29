/* Prime Working — nav, CTA prefill, and seat registration */
(function () {
  "use strict";

  // Page-view beacon — counted by the admin server (admin/server.py).
  // Silently no-ops when the API is unreachable (e.g. static hosting).
  function viewBeacon() {
    var body = "path=" + encodeURIComponent(location.pathname) +
      "&referrer=" + encodeURIComponent(document.referrer || "");
    var sent = false;
    if (navigator.sendBeacon) {
      try { sent = navigator.sendBeacon("/api/view", body); } catch (e) { sent = false; }
    }
    if (!sent) {
      fetch("/api/view", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body,
        keepalive: true,
        credentials: "omit"
      })["catch"](function () {});
    }
  }
  viewBeacon();

  // Mobile nav toggle
  var toggle = document.querySelector(".nav-toggle");
  var list = document.getElementById("nav-list");
  if (toggle && list) {
    toggle.addEventListener("click", function () {
      var open = list.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    list.addEventListener("click", function (e) {
      if (e.target.tagName === "A") {
        list.classList.remove("open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  // CTA buttons prefill the registration form's workspace select
  var productSelect = document.getElementById("f-product");
  var durationSelect = document.getElementById("f-duration");
  document.querySelectorAll("[data-need]").forEach(function (el) {
    el.addEventListener("click", function () {
      var product = el.dataset.product;
      if (product && productSelect) {
        for (var i = 0; i < productSelect.options.length; i++) {
          if (productSelect.options[i].text === product) {
            productSelect.selectedIndex = i;
            break;
          }
        }
        if (productSelect.selectedIndex < 0) productSelect.selectedIndex = 1;
      }
      // Only set short-term when the button explicitly asks for it
      // (day pass / meeting room). Never override what the user chose
      // in the form — Monthly/Annual stays their call.
      if (durationSelect && el.dataset.need === "short-term" && durationSelect.value !== "short-term") {
        durationSelect.value = "short-term";
        durationSelect.style.outline = "2px solid #A5D149";
        durationSelect.scrollIntoView({ behavior: "smooth", block: "center" });
        setTimeout(function () {
          durationSelect.style.outline = "";
        }, 1200);
      }
    });
  });

  // Registration form
  var form = document.getElementById("registration-form");
  var success = document.getElementById("registration-success");
  var successText = document.getElementById("success-text");
  var errorEl = document.getElementById("form-error");

  form.addEventListener("submit", function (e) {
    e.preventDefault();

    var name = document.getElementById("f-name");
    var phone = document.getElementById("f-phone");

    var phoneRe = /^[0-9+() -]{7,16}$/;
    var bad = {
      name: !name.value.trim(),
      phone: !phone.value.trim() || !phoneRe.test(phone.value.trim()),
      product: productSelect.selectedIndex < 1
    };

    // Highlight invalid fields
    name.style.borderColor = bad.name ? "#FF8A6B" : "";
    phone.style.borderColor = bad.phone ? "#FF8A6B" : "";
    productSelect.style.borderColor = bad.product ? "#FF8A6B" : "";
    if (bad.phone && phone.value.trim()) {
      phone.placeholder = "Use digits only, e.g. +91 98765 43210";
    }

    if (bad.name || bad.phone || bad.product) {
      errorEl.hidden = false;
      (bad.name ? name : bad.phone ? phone : productSelect).focus();
      return;
    }

    // Build the confirmation message
    var productLabel = productSelect.options[productSelect.selectedIndex].text;
    var durationLabel = durationSelect ? durationSelect.options[durationSelect.selectedIndex].text : "Monthly";
    var first = name.value.trim().split(/\s+/)[0];

    var msg = "Thanks " + first + " — your " + durationLabel.toLowerCase() + " " + productLabel.toLowerCase() +
      " request is in. We'll call " + phone.value.trim() + " within one working day to confirm your seat.";

    // Send the inquiry to the admin server (captured under Inquiries).
    // The success screen shows regardless — it is the client-side fallback
    // when the server is unreachable (e.g. static hosting).
    var payload = {
      name: name.value.trim(),
      phone: phone.value.trim(),
      email: (document.getElementById("f-email").value || "").trim(),
      product: productLabel,
      duration: durationSelect ? durationSelect.value : "monthly",
      company: (document.getElementById("f-company").value || "").trim(),
      message: (document.getElementById("f-message").value || "").trim()
    };
    try {
      fetch("/api/inquiry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        keepalive: true,
        credentials: "omit"
      })["catch"](function () {});
    } catch (e) { /* keep the client-side flow */ }

    successText.textContent = msg;
    form.hidden = true;
    success.hidden = false;
    success.scrollIntoView({ behavior: "smooth", block: "center" });
  });

  // Syncing the form itself: pick "Day pass" -> Access flips to Short-term;
  // any monthly workspace -> Access flips back to Monthly
  productSelect.addEventListener("change", function () {
    if (!durationSelect) return;
    if (productSelect.value === "Day pass") {
      durationSelect.value = "short-term";
    } else if (durationSelect.value === "short-term") {
      // leaving a short-term product with Access on short-term: snap to Monthly
      durationSelect.value = "monthly";
    }
    // Monthly / Annual selections are never overridden
  });

  // Reset when user wants to register another
  var again = document.getElementById("register-another");
  if (again) {
    again.addEventListener("click", function () {
      form.reset();
      form.hidden = false;
      success.hidden = true;
      errorEl.hidden = true;
      form.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  // Clear error highlight on input
  form.addEventListener("input", function (e) {
    errorEl.hidden = true;
    var phoneInput = document.getElementById("f-phone");
    if (e.target === phoneInput && phoneInput.value.trim() && /^[0-9+() -]{7,16}$/.test(phoneInput.value.trim())) {
      phoneInput.placeholder = "+91 90000 00000";
    }
  });
})();
