(function () {
    "use strict";

    document.addEventListener("DOMContentLoaded", function () {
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

        // Upload dropzone feedback
        var dropzone = document.querySelector("[data-dropzone]");
        var fileInput = document.querySelector("[data-file-input]");
        var fileLabel = document.querySelector("[data-file-label]");

        if (fileInput && fileLabel) {
            fileInput.addEventListener("change", function () {
                if (fileInput.files && fileInput.files.length > 0) {
                    fileLabel.textContent = "Selected: " + fileInput.files[0].name;
                } else {
                    fileLabel.textContent = "PDF, PNG, JPEG, TXT, MD, or CSV · max 10 MB";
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
