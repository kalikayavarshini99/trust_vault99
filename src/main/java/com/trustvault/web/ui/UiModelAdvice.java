package com.trustvault.web.ui;

import com.trustvault.access.NotificationService;
import com.trustvault.access.NotificationService.NotificationFeed;
import com.trustvault.identity.VaultPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/**
 * Populates authenticated user identity attributes and live share notifications
 * for the shared sidebar/topbar fragments and dashboard.
 */
@ControllerAdvice(basePackages = "com.trustvault.web.ui")
public class UiModelAdvice {

    private final NotificationService notificationService;

    public UiModelAdvice(NotificationService notificationService) {
        this.notificationService = notificationService;
    }

    @ModelAttribute
    public void addPrincipalAttributes(
            @AuthenticationPrincipal VaultPrincipal principal,
            HttpServletRequest request,
            Model model) {
        if (principal == null) {
            return;
        }

        model.addAttribute("currentUserName", principal.displayName());
        model.addAttribute("currentUserEmail", principal.email());
        model.addAttribute("currentUserRole", principal.role().name());
        model.addAttribute("isAdmin", principal.isAdmin());

        if (!"GET".equalsIgnoreCase(request.getMethod())) {
            return;
        }

        String uri = request.getRequestURI();
        if ("/".equals(uri) || "/notifications".equals(uri)) {
            NotificationFeed feed = notificationService.forActor(principal);
            model.addAttribute("notificationFeed", feed);
            model.addAttribute("unreadNotifications", feed.unreadCount());
        } else {
            model.addAttribute("unreadNotifications", notificationService.countUnread(principal));
        }
    }
}
