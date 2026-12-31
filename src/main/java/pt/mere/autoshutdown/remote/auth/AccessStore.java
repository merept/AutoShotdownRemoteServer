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
        addAliasColumn("device_alias");
        addAliasColumn("browser_alias");
    }

    private void addAliasColumn(String column) {
        if (!has("SELECT name FROM pragma_table_info('grant_access') WHERE name=?", column)) {
            execute("ALTER TABLE grant_access ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''");
        }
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
        return execute("INSERT INTO device VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name WHERE device.secret=excluded.secret",
            id, secret, name) == 1;
    }

    public void grant(String session, String device) {
        execute("INSERT OR IGNORE INTO grant_access (session, device) VALUES (?, ?)", session, device);
    }

    public boolean revoke(String session, String device) {
        return execute("DELETE FROM grant_access WHERE session=? AND device=?", session, device) == 1;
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

    public String name(String session, String device) {
        return rows("SELECT COALESCE(NULLIF(g.device_alias, ''), d.name) FROM device d LEFT JOIN grant_access g ON g.device=d.id AND g.session=? WHERE d.id=?",
            session, device).getFirst();
    }

    public boolean renameDevice(String session, String device, String alias) {
        return execute("UPDATE grant_access SET device_alias=? WHERE session=? AND device=?", alias, session, device) == 1;
    }

    public boolean renameBrowser(String session, String device, String alias) {
        return execute("UPDATE grant_access SET browser_alias=? WHERE session=? AND device=?", alias, session, device) == 1;
    }

    public String browserAlias(String session, String device) {
        return rows("SELECT browser_alias FROM grant_access WHERE session=? AND device=?", session, device)
            .stream().findFirst().orElse("");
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
