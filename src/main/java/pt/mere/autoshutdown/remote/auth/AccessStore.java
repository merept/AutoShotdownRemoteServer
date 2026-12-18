package pt.mere.autoshutdown.remote.auth;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Repository;

@Repository
public class AccessStore {
    private final String url;

    public AccessStore(@Value("${remote.data:./data}") String directory) throws Exception {
        var path = Path.of(directory);
        Files.createDirectories(path);
        url = "jdbc:sqlite:" + path.resolve("remote.sqlite").toAbsolutePath();
        execute("CREATE TABLE IF NOT EXISTS device (id TEXT PRIMARY KEY, secret TEXT NOT NULL, name TEXT NOT NULL)");
        execute("CREATE TABLE IF NOT EXISTS account_device (device TEXT PRIMARY KEY, account TEXT NOT NULL)");
    }

    public boolean register(String id, String secret, String name) {
        execute("INSERT OR IGNORE INTO device VALUES (?, ?, ?)", id, secret, name);
        return has("SELECT id FROM device WHERE id=? AND secret=?", id, secret);
    }

    public synchronized boolean grant(String account, String device) {
        execute("INSERT INTO account_device VALUES (?, ?) ON CONFLICT(device) DO NOTHING", device, account);
        return allowed(account, device);
    }

    public synchronized boolean revoke(String account, String device) {
        return execute("DELETE FROM account_device WHERE account=? AND device=?", account, device) == 1;
    }

    public boolean allowed(String account, String device) {
        return account != null && has("SELECT device FROM account_device WHERE account=? AND device=?", account, device);
    }

    public List<String> devices(String account) {
        return rows("SELECT device FROM account_device WHERE account=? ORDER BY device", account);
    }

    public String owner(String device) {
        return rows("SELECT account FROM account_device WHERE device=?", device).stream().findFirst().orElse(null);
    }

    public String name(String device) {
        return rows("SELECT name FROM device WHERE id=?", device).getFirst();
    }

    private boolean has(String query, String... values) {
        return !rows(query, values).isEmpty();
    }

    private List<String> rows(String query, String... values) {
        try (var connection = open(); var statement = connection.prepareStatement(query)) {
            bind(statement, values);
            try (var result = statement.executeQuery()) {
                var rows = new ArrayList<String>();
                while (result.next()) {
                    rows.add(result.getString(1));
                }
                return rows;
            }
        } catch (SQLException error) {
            throw new IllegalStateException("Unable to read remote-control database", error);
        }
    }

    private int execute(String query, String... values) {
        try (var connection = open(); var statement = connection.prepareStatement(query)) {
            bind(statement, values);
            return statement.executeUpdate();
        } catch (SQLException error) {
            throw new IllegalStateException("Unable to write remote-control database", error);
        }
    }

    private Connection open() throws SQLException {
        return DriverManager.getConnection(url + "?busy_timeout=5000");
    }

    private void bind(PreparedStatement statement, String[] values) throws SQLException {
        for (int index = 0; index < values.length; index++) {
            statement.setString(index + 1, values[index]);
        }
    }
}
