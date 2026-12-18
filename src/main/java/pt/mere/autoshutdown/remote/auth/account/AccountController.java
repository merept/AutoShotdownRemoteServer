package pt.mere.autoshutdown.remote.auth.account;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
class AccountController {
    record Email(String email) {}
    record Credentials(String email, String password) {}
    record Registration(String email, String code, String password, String displayName) {}
    record DisplayName(String displayName) {}
    record PasswordChange(String currentPassword, String newPassword) {}
    record Profile(String id, String email, String displayName) {}
    record Principal(String id, int version) implements Serializable {}

    private final AccountStore store;
    private final PasswordEncoder passwords;
    private final HttpSessionSecurityContextRepository sessions;
    private final JavaMailSender mail;
    private final String sender;
    private final SecureRandom random = new SecureRandom();
    private final byte[] codeKey = random.generateSeed(32);
    private final String dummyPasswordHash;

    AccountController(AccountStore store, PasswordEncoder passwords, HttpSessionSecurityContextRepository sessions,
                      JavaMailSender mail, @Value("${remote.mail.from:no-reply@localhost}") String sender) {
        this.store = store;
        this.passwords = passwords;
        this.sessions = sessions;
        this.mail = mail;
        this.sender = sender;
        dummyPasswordHash = passwords.encode(HexFormat.of().formatHex(random.generateSeed(32)));
    }

    @GetMapping("/auth/csrf")
    CsrfToken csrf(CsrfToken token) {
        return token;
    }

    @PostMapping("/auth/registration-code")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void registrationCode(@RequestBody Email input, HttpServletRequest request) {
        String email = email(input.email());
        limit("mail", request, 5);
        if (store.byEmail(email) != null) return;
        String code = String.format(Locale.ROOT, "%08d", random.nextInt(100_000_000));
        String digest = digest(email, code);
        if (!store.issue(email, digest, now())) return;
        var message = new SimpleMailMessage();
        message.setFrom(sender);
        message.setTo(email);
        message.setSubject("AutoShutdown 注册验证码");
        message.setText("你的注册验证码为 " + code + "，10 分钟内有效。");
        try {
            mail.send(message);
        } catch (MailException error) {
            store.discardCode(email, digest);
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "邮件服务暂不可用");
        }
    }

    @PostMapping("/auth/register")
    @ResponseStatus(HttpStatus.CREATED)
    void register(@RequestBody Registration input, HttpServletRequest request) {
        String email = email(input.email());
        String name = name(input.displayName());
        String password = newPassword(input.password());
        if (input.code() == null || !input.code().matches("[0-9]{8}")) {
            throw bad("请输入 8 位验证码");
        }
        limit("register", request, 10);
        if (!store.register(email, digest(email, input.code()), name, passwords.encode(password), now())) {
            throw bad("注册未完成，请检查验证码或重新获取");
        }
    }

    @PostMapping("/auth/login")
    Profile login(@RequestBody Credentials input, HttpServletRequest request, HttpServletResponse response) {
        String email = email(input.email());
        limit("login", request, 12);
        if (!store.limit("login-email:" + email, 8, now())) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
        }
        var account = store.byEmail(email);
        boolean matched = passwords.matches(credential(input.password()), account == null ? dummyPasswordHash : account.hash());
        if (account == null || !matched) {
            throw unauthorized();
        }
        var previous = request.getSession(false);
        if (previous != null) {
            previous.invalidate();
        }
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
            new Principal(account.id(), account.version()), null, List.of()));
        SecurityContextHolder.setContext(context);
        sessions.saveContext(context, request, response);
        return profile(account);
    }

    @GetMapping("/account/me")
    Profile me(@AuthenticationPrincipal Principal principal, HttpServletRequest request) {
        return profile(current(principal, request));
    }

    @PatchMapping("/account/me")
    Profile changeDisplayName(@AuthenticationPrincipal Principal principal, @RequestBody DisplayName input,
                              HttpServletRequest request) {
        var account = current(principal, request);
        String name = name(input.displayName());
        if (!store.changeName(account, name)) {
            throw unauthorized();
        }
        return new Profile(account.id(), account.email(), name);
    }

    @PutMapping("/account/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void changePassword(@AuthenticationPrincipal Principal principal, @RequestBody PasswordChange input,
                        HttpServletRequest request) {
        var account = current(principal, request);
        limit("password", request, 6);
        if (!passwords.matches(credential(input.currentPassword()), account.hash())) {
            throw bad("当前密码错误");
        }
        String replacement = newPassword(input.newPassword());
        if (replacement.equals(input.currentPassword())) {
            throw bad("新密码需要与当前密码不同");
        }
        if (!store.changePassword(account, passwords.encode(replacement))) {
            throw unauthorized();
        }
        invalidate(request);
    }

    private AccountStore.Account current(Principal principal, HttpServletRequest request) {
        var account = principal == null ? null : store.byId(principal.id());
        if (account == null || account.version() != principal.version()) {
            invalidate(request);
            throw unauthorized();
        }
        return account;
    }

    private void invalidate(HttpServletRequest request) {
        var session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
    }

    private Profile profile(AccountStore.Account account) {
        return new Profile(account.id(), account.email(), account.name());
    }

    private void limit(String action, HttpServletRequest request, int maximum) {
        if (!store.limit(action + ":" + request.getRemoteAddr(), maximum, now())) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
        }
    }

    private String digest(String email, String code) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(codeKey, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal((email + "\n" + code).getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException("无法生成验证码摘要", error);
        }
    }

    private long now() {
        return Instant.now().getEpochSecond();
    }

    private String email(String value) {
        String email = value == null ? "" : value.strip().toLowerCase(Locale.ROOT);
        if (email.length() > 254 || !email.matches("[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
                || email.indexOf('@') > 64) {
            throw bad("请输入有效的邮箱地址");
        }
        return email;
    }

    private String name(String value) {
        String name = value == null ? "" : value.strip();
        if (name.isEmpty() || name.codePointCount(0, name.length()) > 40 || name.codePoints().anyMatch(Character::isISOControl)) {
            throw bad("昵称须为 1 到 40 个字符");
        }
        return name;
    }

    private String newPassword(String value) {
        if (value == null || !value.matches("(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])[A-Za-z0-9!@#$%^&*._-]{8,128}")) {
            throw bad("密码须为 8 到 128 位，包含大小写字母和数字，可用符号 !@#$%^&*._-");
        }
        return value;
    }

    private String credential(String value) {
        if (value == null || value.length() > 256) {
            throw unauthorized();
        }
        return value;
    }

    private ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private ResponseStatusException unauthorized() {
        return new ResponseStatusException(HttpStatus.UNAUTHORIZED, "邮箱、密码或会话无效");
    }
}
