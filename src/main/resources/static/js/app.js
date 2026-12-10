(function () {
    "use strict";

    document.addEventListener("DOMContentLoaded", function () {
        // Silently refresh CSRF token when an auth page was idle or refocused before submitting
        var csrfForms = document.querySelectorAll("form[data-csrf-refresh]");
        csrfForms.forEach(function (form) {
            var csrfLoadedAt = Date.now();
            var refreshCsrfToken = function () {
                return fetch("/api/csrf", {
                    method: "GET",
                    credentials: "same-origin",
                    headers: { "Accept": "application/json" }
                })
                    .then(function (res) { return res.ok ? res.json() : null; })
                    .then(function (data) {
                        if (data && data.token) {
                            var input = form.querySelector('input[name="_csrf"]');
                            if (input) {
                                input.value = data.token;
                            }
                            csrfLoadedAt = Date.now();
                        }
                    })
                    .catch(function () {
                        // Ignore transient errors; normal form submit still runs server validation
                    });
            };

            document.addEventListener("visibilitychange", function () {
                if (document.visibilityState === "visible" && Date.now() - csrfLoadedAt > 300000) {
                    refreshCsrfToken();
                }
            });

            window.addEventListener("focus", function () {
                if (Date.now() - csrfLoadedAt > 300000) {
                    refreshCsrfToken();
                }
            });

            form.addEventListener("submit", function (event) {
                if (form.getAttribute("data-csrf-submitting") === "true") {
                    return;
                }
                if (Date.now() - csrfLoadedAt > 300000) {
                    event.preventDefault();
                    refreshCsrfToken().finally(function () {
                        form.setAttribute("data-csrf-submitting", "true");
                        form.submit();
                    });
                }
            });
        });

        // Password visibility toggle (eye icon on registration and login)
        var passwordToggles = document.querySelectorAll("[data-password-toggle]");
        passwordToggles.forEach(function (toggleBtn) {
            toggleBtn.addEventListener("click", function () {
                var targetId = toggleBtn.getAttribute("data-password-toggle");
                var input = targetId ? document.getElementById(targetId) : null;
                if (!input) {
                    return;
                }
                var show = input.type === "password";
                input.type = show ? "text" : "password";
                toggleBtn.setAttribute("aria-pressed", show ? "true" : "false");
                toggleBtn.setAttribute("aria-label", show ? "Hide password" : "Show password");

                var openIcon = toggleBtn.querySelector("[data-eye-open]");
                var closedIcon = toggleBtn.querySelector("[data-eye-closed]");
                if (openIcon && closedIcon) {
                    openIcon.hidden = show;
                    closedIcon.hidden = !show;
                }
            });
        });

        // Live password rule checklist on registration page
        var ruleInputs = document.querySelectorAll("[data-password-rules]");
        ruleInputs.forEach(function (input) {
            var listId = input.getAttribute("data-password-rules");
            var list = listId ? document.getElementById(listId) : null;
            if (!list) {
                return;
            }
            var updateRules = function () {
                var val = input.value || "";
                var checks = {
                    length: val.length >= 10 && val.length <= 128 && !/\s/.test(val),
                    upper: /[A-Z]/.test(val),
                    lower: /[a-z]/.test(val),
                    digit: /\d/.test(val),
                    symbol: /[^A-Za-z0-9\s]/.test(val)
                };
                Object.keys(checks).forEach(function (ruleName) {
                    var item = list.querySelector('[data-rule="' + ruleName + '"]');
                    if (!item) {
                        return;
                    }
                    var ok = checks[ruleName];
                    item.classList.toggle("is-met", ok);
                    var badge = item.querySelector("[data-rule-state]");
                    if (badge) {
                        badge.textContent = ok ? "OK" : "Need";
                    }
                });
            };
            input.addEventListener("input", updateRules);
            updateRules();
        });

        var sidebar = document.querySelector("[data-sidebar]");
        var openBtn = document.querySelector("[data-nav-toggle]");
        var closeBtn = document.querySelector("[data-nav-close]");

        if (sidebar && openBtn) {
            openBtn.addEventListener("click", function () {
                sidebar.classList.add("is-open");
                openBtn.setAttribute("aria-expanded", "true");
            });
        }
        if (sidebar && closeBtn) {
            closeBtn.addEventListener("click", function () {
                sidebar.classList.remove("is-open");
                if (openBtn) {
                    openBtn.setAttribute("aria-expanded", "false");
                }
            });
        }

        // Confirmation prompt for destructive actions (Revoke, Delete)
        var confirmForms = document.querySelectorAll("form[data-confirm]");
        confirmForms.forEach(function (form) {
            form.addEventListener("submit", function (event) {
                var message = form.getAttribute("data-confirm") || "Are you sure?";
                if (!window.confirm(message)) {
                    event.preventDefault();
                }
            });
        });

        // Upload dropzone feedback and client-side size guard (server still enforces 10 MB)
        var dropzone = document.querySelector("[data-dropzone]");
        var fileInput = document.querySelector("[data-file-input]");
        var fileLabel = document.querySelector("[data-file-label]");
        var uploadForm = document.querySelector("[data-upload-form]");
        var uploadError = document.querySelector("[data-upload-error]");

        var formatSizeMb = function (bytes) {
            return (bytes / (1024 * 1024)).toFixed(2) + " MB";
        };

        var validateSelectedFile = function () {
            if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
                if (uploadError) {
                    uploadError.textContent = "";
                    uploadError.hidden = true;
                }
                return true;
            }
            var selected = fileInput.files[0];
            var maxBytes = parseInt(fileInput.getAttribute("data-max-bytes") || "10485760", 10);
            if (selected.size === 0) {
                if (uploadError) {
                    uploadError.textContent = "Selected file is empty (0 bytes). Please choose a non-empty file.";
                    uploadError.hidden = false;
                }
                return false;
            }
            if (selected.size > maxBytes) {
                if (uploadError) {
                    uploadError.textContent = "File exceeds the 10 MB limit (" + formatSizeMb(selected.size) + "). Please choose a smaller file.";
                    uploadError.hidden = false;
                }
                return false;
            }
            if (uploadError) {
                uploadError.textContent = "";
                uploadError.hidden = true;
            }
            return true;
        };

        if (fileInput && fileLabel) {
            fileInput.addEventListener("change", function () {
                if (fileInput.files && fileInput.files.length > 0) {
                    var selected = fileInput.files[0];
                    fileLabel.textContent = "Selected: " + selected.name + " (" + formatSizeMb(selected.size) + ")";
                } else {
                    fileLabel.textContent = "PDF, PNG, JPEG, TXT, MD, or CSV · max 10 MB · magic bytes verified";
                }
                validateSelectedFile();
            });
        }

        if (uploadForm) {
            uploadForm.addEventListener("submit", function (event) {
                if (!validateSelectedFile()) {
                    event.preventDefault();
                }
            });
        }

        if (dropzone && fileInput) {
            dropzone.addEventListener("dragover", function (event) {
                event.preventDefault();
                dropzone.classList.add("is-dragover");
            });
            dropzone.addEventListener("dragleave", function () {
                dropzone.classList.remove("is-dragover");
            });
            dropzone.addEventListener("drop", function (event) {
                event.preventDefault();
                dropzone.classList.remove("is-dragover");
                if (event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files.length > 0) {
                    fileInput.files = event.dataTransfer.files;
                    fileInput.dispatchEvent(new Event("change"));
                }
            });
        }
    });
})();
