package com.trustvault.config;

import com.trustvault.identity.LoginAuditHandlers;
import com.trustvault.identity.LoginThrottle;
import com.trustvault.identity.MfaEnforcementFilter;
import com.trustvault.identity.VaultUserDetailsService;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.header.writers.CacheControlHeadersWriter;
import org.springframework.security.web.header.writers.DelegatingRequestMatcherHeaderWriter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.StaticHeadersWriter;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Deny-by-default Spring Security configuration with form login, MongoDB-backed sessions,
 * CSRF enforcement, login throttling, and strict security headers.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final int BCRYPT_STRENGTH = 12;
    private static final String CSP_POLICY =
            "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; "
                    + "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

    @Bean
    public PasswordEncoder passwordEncoder() {
        Map<String, PasswordEncoder> encoders = Map.of("bcrypt", new BCryptPasswordEncoder(BCRYPT_STRENGTH));
        return new DelegatingPasswordEncoder("bcrypt", encoders);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            Environment environment,
            VaultProperties properties,
            LoginThrottle loginThrottle,
            LoginAuditHandlers loginAuditHandlers) throws Exception {
        boolean isProd = environment.acceptsProfiles(Profiles.of("prod"));
        String sessionCookieName = properties.getSession().getCookieName();

        PathPatternRequestMatcher loginPostMatcher = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/login");
        PathPatternRequestMatcher apiMatcher = PathPatternRequestMatcher.withDefaults().matcher("/api/**");

        OncePerRequestFilter throttleFilter = new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(
                    HttpServletRequest request,
                    HttpServletResponse response,
                    FilterChain filterChain) throws ServletException, IOException {
                if (loginPostMatcher.matches(request)) {
                    String email = VaultUserDetailsService.normalizeEmail(request.getParameter("email"));
                    String ip = LoginAuditHandlers.clientIp(request);
                    LoginThrottle.ThrottleStatus status = loginThrottle.checkThrottle(email, ip);
                    if (status.blocked()) {
                        loginAuditHandlers.onAuthenticationFailure(
                                request, response, new LockedException("Invalid email or password"));
                        return;
                    }
                    if (!status.hasRecord()) {
                        request.setAttribute(LoginThrottle.ATTR_NO_THROTTLE_RECORD, Boolean.TRUE);
                    }
                }
                filterChain.doFilter(request, response);
            }
        };

        http
                .cors(Customizer.withDefaults())
                // AUTHZ: Deny by default; permit only health probe, auth pages, static assets, CSRF endpoint,
                // internal ASYNC dispatches for StreamingResponseBody, and internal ERROR dispatches to /error.
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ASYNC, DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.GET, "/").permitAll()
                        .requestMatchers("/healthz", "/login", "/signup", "/api/csrf",
                                "/css/**", "/js/**", "/images/**", "/fonts/**").permitAll()
                        .requestMatchers("/admin/**", "/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .addFilterBefore(throttleFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(new MfaEnforcementFilter(), AuthorizationFilter.class)
                .formLogin(form -> form
                        .loginPage("/login")
                        .loginProcessingUrl("/login")
                        .usernameParameter("email")
                        .passwordParameter("password")
                        .successHandler(loginAuditHandlers)
                        .failureHandler(loginAuditHandlers)
                        .permitAll())
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessHandler(loginAuditHandlers)
                        .invalidateHttpSession(true)
                        .clearAuthentication(true)
                        .deleteCookies(sessionCookieName))
                .sessionManagement(session -> session
                        .sessionFixation(fix -> fix.changeSessionId()))
                .exceptionHandling(ex -> ex
                        .defaultAuthenticationEntryPointFor(
                                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED),
                                apiMatcher)
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"),
                                request -> !apiMatcher.matches(request)))
                .headers(headers -> {
                    RequestMatcher immutableFonts = PathPatternRequestMatcher.withDefaults().matcher("/fonts/**");
                    RequestMatcher staticAssets = new OrRequestMatcher(
                            PathPatternRequestMatcher.withDefaults().matcher("/css/**"),
                            PathPatternRequestMatcher.withDefaults().matcher("/js/**"),
                            PathPatternRequestMatcher.withDefaults().matcher("/images/**"));
                    RequestMatcher allPublicStatic = new OrRequestMatcher(staticAssets, immutableFonts);
                    headers
                            .cacheControl(cache -> cache.disable())
                            .addHeaderWriter(new DelegatingRequestMatcherHeaderWriter(
                                    new NegatedRequestMatcher(allPublicStatic),
                                    new CacheControlHeadersWriter()))
                            .addHeaderWriter(new DelegatingRequestMatcherHeaderWriter(
                                    staticAssets,
                                    new StaticHeadersWriter("Cache-Control", "public, max-age=3600")))
                            .addHeaderWriter(new DelegatingRequestMatcherHeaderWriter(
                                    immutableFonts,
                                    new StaticHeadersWriter("Cache-Control", "public, max-age=31536000, immutable")))
                            .contentSecurityPolicy(csp -> csp.policyDirectives(CSP_POLICY))
                            .referrerPolicy(ref -> ref.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                            .frameOptions(frame -> frame.deny());
                    if (isProd) {
                        headers.httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(31536000));
                    }
                });

        return http.build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource(VaultProperties properties) {
        List<String> safeOrigins = properties.getCors().getAllowedOriginPatterns().stream()
                .map(String::trim)
                .filter(origin -> !origin.isEmpty() && !"*".equals(origin))
                .toList();

        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOriginPatterns(safeOrigins);
        configuration.setAllowedMethods(List.of("GET", "POST", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of(
                "Content-Type",
                "X-CSRF-TOKEN",
                "X-XSRF-TOKEN",
                "Authorization",
                "Accept",
                "Origin"));
        configuration.setExposedHeaders(List.of("Content-Disposition", "X-CSRF-TOKEN"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", configuration);
        return source;
    }
}
