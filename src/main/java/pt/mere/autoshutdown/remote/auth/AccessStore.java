package pt.mere.autoshutdown.remote.auth;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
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
        execute("CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY)");
        execute("CREATE TABLE IF NOT EXISTS grant_access (session TEXT NOT NULL, device TEXT NOT NULL, PRIMARY KEY(session, device))");
    }

    public String session(String existing) {
        if (existing != null && has("SELECT id FROM session WHERE id=?", existing)) {
            return existing;
        }
        var id = UUID.randomUUID().toString();
        execute("INSERT INTO session VALUES (?)", id);
        return id;
    }

    public boolean register(String id, String secret, String name) {
        execute("INSERT OR IGNORE INTO device VALUES (?, ?, ?)", id, secret, name);
        return has("SELECT id FROM device WHERE id=? AND secret=?", id, secret);
    }

    public void grant(String session, String device) {
        execute("INSERT OR IGNORE INTO grant_access VALUES (?, ?)", session, device);
    }

    public void revoke(String session, String device) {
        execute("DELETE FROM grant_access WHERE session=? AND device=?", session, device);
    }

    public boolean allowed(String session, String device) {
        return session != null && has("SELECT device FROM grant_access WHERE session=? AND device=?", session, device);
    }

    public List<String> devices(String session) {
        return rows("SELECT device FROM grant_access WHERE session=? ORDER BY device", session);
    }

    public List<String> controllers(String device) {
        return rows("SELECT session FROM grant_access WHERE device=?", device);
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

    private void execute(String query, String... values) {
        try (var connection = open(); var statement = connection.prepareStatement(query)) {
            bind(statement, values);
            statement.executeUpdate();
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
