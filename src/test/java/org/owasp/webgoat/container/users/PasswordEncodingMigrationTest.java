/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;

class PasswordEncodingMigrationTest {

  private final DriverManagerDataSource dataSource =
      new DriverManagerDataSource("jdbc:hsqldb:mem:" + UUID.randomUUID(), "sa", "");

  @Test
  @DisplayName("an account from before the password encoding can still log in")
  void existingPasswordStillMatches() {
    var jdbc = new JdbcTemplate(dataSource);
    flyway().target("7").load().migrate();
    jdbc.update(
        "INSERT INTO CONTAINER.web_goat_user (username, password, role) VALUES (?, ?, ?)",
        "tester",
        "secret",
        WebGoatUser.ROLE_USER);

    flyway().load().migrate();

    var stored =
        jdbc.queryForObject(
            "SELECT password FROM CONTAINER.web_goat_user WHERE username = 'tester'", String.class);
    var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    assertThat(encoder.matches("secret", stored)).isTrue();
    assertThat(encoder.matches("wrong", stored)).isFalse();
  }

  private FluentConfiguration flyway() {
    return Flyway.configure()
        .dataSource(dataSource)
        .schemas("CONTAINER")
        .locations("db/container");
  }
}
