package com.trustvault.web.ui;

import com.trustvault.common.dto.SignupRequest;
import com.trustvault.common.exception.RegistrationException;
import com.trustvault.identity.LoginAuditHandlers;
import com.trustvault.identity.SignupService;
import com.trustvault.identity.User;
import com.trustvault.identity.VaultPrincipal;
import com.trustvault.vault.DashboardService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * Authentication UI routes (/login, /signup) and Phase 2 authenticated home route.
 */
@Controller
public class AuthController {

    private final SignupService signupService;
    private final DashboardService dashboardService;

    public AuthController(SignupService signupService, DashboardService dashboardService) {
        this.signupService = signupService;
        this.dashboardService = dashboardService;
    }

    @GetMapping("/login")
    public String loginPage(HttpServletRequest request, Model model) {
        if (request.getAttribute(CsrfToken.class.getName()) instanceof CsrfToken csrfToken) {
            csrfToken.getToken();
        }
        if (hasQueryFlag(request, "error")) {
            model.addAttribute("errorMessage", "Invalid email or password");
        }
        if (hasQueryFlag(request, "logout")) {
            model.addAttribute("infoMessage", "You have been signed out.");
        }
        if (hasQueryFlag(request, "registered")) {
            model.addAttribute("infoMessage", "Account created. Please sign in.");
        }
        return "auth/login";
    }

    private static boolean hasQueryFlag(HttpServletRequest request, String name) {
        if (request.getParameterMap().containsKey(name)) {
            return true;
        }
        String qs = request.getQueryString();
        return qs != null && qs.matches("(^|.*&)" + name + "(=[^&]*)?(&.*|$)");
    }

    @GetMapping("/signup")
    public String signupPage(HttpServletRequest request, Model model) {
        if (request.getAttribute(CsrfToken.class.getName()) instanceof CsrfToken csrfToken) {
            csrfToken.getToken();
        }
        if (!model.containsAttribute("signupRequest")) {
            model.addAttribute("signupRequest", new SignupRequest("", "", ""));
        }
        return "auth/signup";
    }

    @PostMapping(value = "/signup", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public String signupForm(
            @Valid @ModelAttribute("signupRequest") SignupRequest signupRequest,
            BindingResult bindingResult,
            HttpServletRequest request,
            Model model) {
        if (bindingResult.hasErrors()) {
            return "auth/signup";
        }
        try {
            signupService.register(signupRequest, LoginAuditHandlers.clientIp(request));
            return "redirect:/login?registered";
        } catch (RegistrationException ex) {
            model.addAttribute("errorMessage", ex.getMessage());
            return "auth/signup";
        }
    }

    @PostMapping(value = "/signup", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<Map<String, String>> signupJson(
            @Valid @RequestBody SignupRequest signupRequest,
            HttpServletRequest request) {
        try {
            User created = signupService.register(signupRequest, LoginAuditHandlers.clientIp(request));
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(Map.of(
                            "publicId", created.getPublicId(),
                            "email", created.getEmail(),
                            "displayName", created.getDisplayName(),
                            "role", created.getRole().name()));
        } catch (RegistrationException ex) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", ex.getMessage()));
        }
    }

    @GetMapping("/")
    public String home(@AuthenticationPrincipal VaultPrincipal principal, Model model) {
        if (principal == null) {
            return "landing";
        }
        model.addAttribute("activeNav", "overview");
        model.addAttribute("pageTitle", "Overview");
        model.addAttribute("dashboard", dashboardService.buildOverview(principal));
        return "dashboard/index";
    }
}
