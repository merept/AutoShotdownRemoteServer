package pt.mere.autoshutdown.remote.auth.account;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Repository;

@Repository
class AccountStore {
    record Account(String id, String email, String name, String hash, int version) {}
    private final String url;

    AccountStore(@Value("${remote.data:./data}") String directory) throws Exception {
        Path path = Files.createDirectories(Path.of(directory));
        url = "jdbc:sqlite:" + path.resolve("remote.sqlite").toAbsolutePath() + "?busy_timeout=5000";
        write("CREATE TABLE IF NOT EXISTS account (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, hash TEXT NOT NULL, version INTEGER NOT NULL)");
        write("CREATE TABLE IF NOT EXISTS account_code (email TEXT PRIMARY KEY, digest TEXT NOT NULL, expires INTEGER NOT NULL, sent INTEGER NOT NULL, attempts INTEGER NOT NULL)");
        write("CREATE TABLE IF NOT EXISTS account_limit (bucket TEXT PRIMARY KEY, expires INTEGER NOT NULL, hits INTEGER NOT NULL)");
    }

    Account byEmail(String email) {
        return find("email", email);
    }

    Account byId(String id) {
        return find("id", id);
    }

    private Account find(String column, String value) {
        try (var connection = open();
             var query = connection.prepareStatement("SELECT id,email,name,hash,version FROM account WHERE " + column + "=?")) {
            query.setString(1, value);
            try (var row = query.executeQuery()) {
                if (!row.next()) return null;
                return new Account(row.getString(1), row.getString(2), row.getString(3), row.getString(4), row.getInt(5));
            }
        } catch (SQLException error) {
            throw failure(error);
        }
    }

    boolean issue(String email, String digest, long now) {
        write("DELETE FROM account_code WHERE expires <= ?", now);
        return write("""
            INSERT INTO account_code VALUES (?, ?, ?, ?, 0)
            ON CONFLICT(email) DO UPDATE SET digest=excluded.digest, expires=excluded.expires,
                sent=excluded.sent, attempts=0 WHERE account_code.sent <= ?
            """, email, digest, now + 600, now, now - 60) == 1;
    }

    boolean register(String email, String digest, String name, String hash, long now) {
        try (var connection = open()) {
            connection.setAutoCommit(false);
            try {
                int attempted = execute(connection, """
                    UPDATE account_code SET attempts=attempts+1 WHERE email=? AND expires>? AND attempts<5
                    """, email, now);
                int consumed = attempted == 1 ? execute(connection,
                    "DELETE FROM account_code WHERE email=? AND digest=?", email, digest) : 0;
                int inserted = consumed == 1 ? execute(connection,
                    "INSERT INTO account VALUES (?, ?, ?, ?, 0) ON CONFLICT(email) DO NOTHING",
                    UUID.randomUUID().toString(), email, name, hash) : 0;
                connection.commit();
                return inserted == 1;
            } catch (SQLException error) {
                connection.rollback();
                throw error;
            }
        } catch (SQLException error) {
            throw failure(error);
        }
    }

    void discardCode(String email, String digest) {
        write("DELETE FROM account_code WHERE email=? AND digest=?", email, digest);
    }

    boolean limit(String bucket, int maximum, long now) {
        write("DELETE FROM account_limit WHERE expires <= ?", now);
        return write("""
            INSERT INTO account_limit VALUES (?, ?, 1) ON CONFLICT(bucket) DO UPDATE SET hits=account_limit.hits+1
            WHERE account_limit.hits < ?
            """, bucket, now + 60, maximum) == 1;
    }

    boolean changeName(Account account, String name) {
        return write("UPDATE account SET name=? WHERE id=? AND version=?", name, account.id(), account.version()) == 1;
    }

    boolean changePassword(Account account, String hash) {
        return write("UPDATE account SET hash=?,version=version+1 WHERE id=? AND version=?",
            hash, account.id(), account.version()) == 1;
    }

    private Connection open() throws SQLException {
        return DriverManager.getConnection(url);
    }

    private int write(String sql, Object... values) {
        try (var connection = open()) {
            return execute(connection, sql, values);
        } catch (SQLException error) {
            throw failure(error);
        }
    }

    private int execute(Connection connection, String sql, Object... values) throws SQLException {
        try (var statement = connection.prepareStatement(sql)) {
            for (int index = 0; index < values.length; index++) {
                statement.setObject(index + 1, values[index]);
            }
            return statement.executeUpdate();
        }
    }

    private IllegalStateException failure(SQLException error) {
        return new IllegalStateException("账号数据库操作失败", error);
    }
}
