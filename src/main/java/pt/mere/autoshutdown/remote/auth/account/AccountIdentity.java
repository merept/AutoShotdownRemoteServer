package pt.mere.autoshutdown.remote.auth.account;

import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AccountIdentity {
    public record User(String id, String label) {}
    private final AccountStore accounts;

    public AccountIdentity(AccountStore accounts) {
        this.accounts = accounts;
    }

    public User require(HttpSession session) {
        var user = current(session);
        if (user == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        return user;
    }

    public User current(HttpSession session) {
        if (session == null) return null;
        try {
            if (!(session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY) instanceof SecurityContext context)
                    || context.getAuthentication() == null
                    || !(context.getAuthentication().getPrincipal() instanceof AccountController.Principal principal)) {
                return null;
            }
            var account = accounts.byId(principal.id());
            if (account == null || account.version() != principal.version()) return null;
            return new User(account.id(), label(account.id(), account.name(), account.email()));
        } catch (IllegalStateException invalidSession) {
            if (invalidSession.getCause() != null) throw invalidSession;
            return null;
        }
    }

    public User owner(String id) {
        if (id == null) return null;
        var account = accounts.byId(id);
        return account == null ? null : new User(id, label(id, account.name(), account.email()));
    }

    private String label(String id, String name, String email) {
        int at = email.indexOf('@');
        return name + " · " + email.substring(0, 1) + "***" + email.substring(at) + " · " + id.substring(0, 8);
    }
}
