package com.identity.auth.support;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;
import java.util.UUID;

import org.junit.jupiter.api.Assumptions;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.mysql.MySQLContainer;

/**
 * A throwaway MySQL schema for integration tests (Phase F3, decision D18).
 *
 * <ol>
 *   <li>If {@code TEST_MYSQL_URL} is set (a server URL such as {@code jdbc:mysql://localhost:3306/}, with
 *       {@code TEST_MYSQL_USER} and {@code TEST_MYSQL_PASSWORD}), a schema named {@code authz_test_<random>} is
 *       created on that server and dropped by {@link #close()}. Only schemas with that prefix are ever dropped.</li>
 *   <li>Otherwise, if Docker is available (CI), a {@code mysql:8.0.42} container is started.</li>
 *   <li>Otherwise the calling test is skipped, with the reason in the report.</li>
 * </ol>
 */
public final class MySqlTestDatabase implements AutoCloseable {

    public static final String SCHEMA_PREFIX = "authz_test_";
    private static final String IMAGE = "mysql:8.0.42";

    private final String serverUrl;
    private final String user;
    private final String password;
    private final String schema;
    private final MySQLContainer container;

    private MySqlTestDatabase(String serverUrl, String user, String password, String schema, MySQLContainer container) {
        this.serverUrl = serverUrl;
        this.user = user;
        this.password = password;
        this.schema = schema;
        this.container = container;
    }

    /** Creates an empty schema, or skips the test when no MySQL is available. */
    public static MySqlTestDatabase create() {
        String url = System.getenv("TEST_MYSQL_URL");
        if (url != null && !url.isBlank()) {
            String schema = SCHEMA_PREFIX + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
            MySqlTestDatabase db = new MySqlTestDatabase(stripSchema(url), System.getenv("TEST_MYSQL_USER"),
                    System.getenv("TEST_MYSQL_PASSWORD"), schema, null);
            db.executeOnServer("CREATE DATABASE `" + schema + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            return db;
        }

        boolean docker;
        try {
            docker = DockerClientFactory.instance().isDockerAvailable();
        } catch (RuntimeException e) {
            docker = false;
        }
        Assumptions.assumeTrue(docker,
                "No MySQL for integration tests: set TEST_MYSQL_URL/TEST_MYSQL_USER/TEST_MYSQL_PASSWORD or install Docker.");

        MySQLContainer container = new MySQLContainer(IMAGE).withDatabaseName("authz_test");
        container.start();
        return new MySqlTestDatabase(stripSchema(container.getJdbcUrl()), "root", container.getPassword(),
                "authz_test", container);
    }

    public String schema() {
        return schema;
    }

    public String jdbcUrl() {
        return serverUrl + schema + "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
    }

    public String user() {
        return user;
    }

    public String password() {
        return password;
    }

    public Connection connect() throws SQLException {
        return DriverManager.getConnection(jdbcUrl(), user, password);
    }

    public void execute(String... statements) {
        try (Connection connection = connect(); Statement statement = connection.createStatement()) {
            for (String sql : statements) {
                statement.execute(sql);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("SQL failed in test schema " + schema, e);
        }
    }

    @Override
    public void close() {
        if (container != null) {
            container.stop();
            return;
        }
        if (schema.startsWith(SCHEMA_PREFIX)) {
            executeOnServer("DROP DATABASE IF EXISTS `" + schema + "`");
        }
    }

    private void executeOnServer(String sql) {
        try (Connection connection = DriverManager.getConnection(serverUrl + "?useSSL=false&allowPublicKeyRetrieval=true",
                user, password); Statement statement = connection.createStatement()) {
            statement.execute(sql);
        } catch (SQLException e) {
            throw new IllegalStateException("Could not prepare the MySQL test schema", e);
        }
    }

    /** {@code jdbc:mysql://host:3306/anything?x=y} becomes {@code jdbc:mysql://host:3306/}. */
    private static String stripSchema(String url) {
        String base = url.contains("?") ? url.substring(0, url.indexOf('?')) : url;
        int slash = base.indexOf('/', "jdbc:mysql://".length());
        return (slash < 0 ? base + "/" : base.substring(0, slash + 1));
    }

    /** Table names compare case-insensitively: the live server stores them in lower case. */
    public static String normalizeTable(String table) {
        return table.toLowerCase(Locale.ROOT);
    }
}
