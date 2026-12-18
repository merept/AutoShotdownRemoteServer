package pt.mere.autoshutdown.remote.auth.account;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

@Configuration
class AccountSecurity {
    @Bean
    PasswordEncoder passwordEncoder() {
        return new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2);
    }

    @Bean
    HttpSessionSecurityContextRepository accountSessions() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    SecurityFilterChain accountFilter(HttpSecurity http, HttpSessionSecurityContextRepository sessions) throws Exception {
        return http.securityMatcher("/api/auth/**", "/api/account/**", "/api/devices", "/api/devices/**",
                "/api/pairings", "/api/pairings/**", "/api/events")
            .securityContext(context -> context.securityContextRepository(sessions))
            .authorizeHttpRequests(requests -> requests
                .requestMatchers("/api/auth/csrf", "/api/auth/registration-code",
                    "/api/auth/register", "/api/auth/login").permitAll()
                .anyRequest().authenticated())
            .exceptionHandling(errors -> errors.authenticationEntryPoint((request, response, error) ->
                response.sendError(401)))
            .logout(logout -> logout.logoutUrl("/api/auth/logout").deleteCookies("JSESSIONID")
                .logoutSuccessHandler((request, response, authentication) -> response.setStatus(204)))
            .build();
    }
}
