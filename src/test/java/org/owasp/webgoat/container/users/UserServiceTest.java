/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.function.Function;
import org.assertj.core.api.Assertions;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.webgoat.container.mailbox.MailboxRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

  @Mock private UserRepository userRepository;
  @Mock private UserProgressRepository userTrackerRepository;
  @Mock private JdbcTemplate jdbcTemplate;
  @Mock private Function<String, Flyway> flywayLessons;
  @Mock private MailboxRepository mailboxRepository;

  private final PasswordEncoder passwordEncoder =
      PasswordEncoderFactories.createDelegatingPasswordEncoder();

  @Test
  void shouldThrowExceptionWhenUserIsNotFound() {
    when(userRepository.findByUsername(any())).thenReturn(null);
    Assertions.assertThatThrownBy(() -> userService().loadUserByUsername("unknown"))
        .isInstanceOf(UsernameNotFoundException.class);
  }

  @Test
  void addUserStoresOnlyAHashOfThePassword() {
    when(userRepository.existsByUsername("tester")).thenReturn(true);

    userService().addUser("tester", "secret");

    assertHashOf("secret");
  }

  @Test
  void resetPasswordStoresOnlyAHashOfThePassword() {
    when(userRepository.findByUsername("tester")).thenReturn(new WebGoatUser("tester", "old"));

    userService().resetPassword("tester", "secret");

    assertHashOf("secret");
  }

  private void assertHashOf(String password) {
    var saved = ArgumentCaptor.forClass(WebGoatUser.class);
    verify(userRepository).save(saved.capture());
    Assertions.assertThat(saved.getValue().getPassword()).startsWith("{bcrypt}");
    Assertions.assertThat(passwordEncoder.matches(password, saved.getValue().getPassword()))
        .isTrue();
  }

  private UserService userService() {
    return new UserService(
        userRepository,
        userTrackerRepository,
        jdbcTemplate,
        flywayLessons,
        List.of(),
        mailboxRepository,
        passwordEncoder);
  }
}
