/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.tracks;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.owasp.webgoat.container.users.WebGoatUser;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/** Negative tests for {@code POST /service/admin/tracks/export}, with the security filters on. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class TrackExportSecurityTest {

  private static final String VALID_BODY =
      "{\"title\":\"Workshop\",\"lessons\":[\"SqlInjection\"]}";

  @Autowired private WebApplicationContext context;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setup() {
    mockMvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
  }

  @Test
  @DisplayName("authentication: a request without a session is rejected with 401")
  void anonymousIsRejected() throws Exception {
    // The header makes the entry point answer 401 instead of redirecting to the login page.
    mockMvc
        .perform(export(VALID_BODY).header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized())
        .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION));
  }

  @Test
  @DisplayName("authorization: a regular user is rejected with 403")
  void regularUserIsForbidden() throws Exception {
    mockMvc
        .perform(export(VALID_BODY).with(user("student").authorities(() -> WebGoatUser.ROLE_USER)))
        .andExpect(status().isForbidden())
        .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION));
  }

  @Test
  @DisplayName("input validation: a lesson that does not exist is rejected with 400")
  void unknownLessonIsRejected() throws Exception {
    var body = "{\"title\":\"Workshop\",\"lessons\":[\"SqlInjection\",\"DoesNotExist\"]}";

    mockMvc
        .perform(export(body).with(admin()))
        .andExpect(status().isBadRequest())
        .andExpect(content().json("{\"error\":\"unknown.lessons\"}"));
  }

  @Test
  @DisplayName("error handling: an invalid path answers only an error code, no internal details")
  void invalidPathDoesNotLeakDetails() throws Exception {
    var body = "{\"title\":\"" + "a".repeat(81) + "\",\"lessons\":[\"SqlInjection\"]}";

    mockMvc
        .perform(export(body).with(admin()))
        .andExpect(status().isBadRequest())
        // Strict: any extra field (message, trace, exception) fails the test.
        .andExpect(content().json("{\"error\":\"too.long\"}", true));
  }

  private static MockHttpServletRequestBuilder export(String body) {
    return post(TrackAdminController.URL_EXPORT)
        .contentType(MediaType.APPLICATION_JSON)
        .content(body);
  }

  private static org.springframework.test.web.servlet.request.RequestPostProcessor admin() {
    return user("teacher").authorities(() -> WebGoatUser.ROLE_ADMIN);
  }
}
