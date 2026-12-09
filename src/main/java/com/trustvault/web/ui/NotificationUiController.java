package com.trustvault.web.ui;

import com.trustvault.access.NotificationService;
import com.trustvault.identity.VaultPrincipal;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Displays sent/received share notifications and marks the actor's notifications as read.
 */
@Controller
public class NotificationUiController {

    private final NotificationService notificationService;

    public NotificationUiController(NotificationService notificationService) {
        this.notificationService = notificationService;
    }

    @GetMapping("/notifications")
    public String notifications(Model model) {
        model.addAttribute("activeNav", "notifications");
        model.addAttribute("pageTitle", "Notifications");
        return "notifications/index";
    }

    @PostMapping("/notifications/read")
    public String markAllRead(
            @AuthenticationPrincipal VaultPrincipal actor,
            @RequestParam(defaultValue = "notifications") String next) {
        notificationService.markAllRead(actor);
        if ("home".equals(next)) {
            return "redirect:/";
        }
        return "redirect:/notifications";
    }
}
