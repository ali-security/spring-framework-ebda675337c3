/*
 * Copyright 2002-2024 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.filter;

import java.io.IOException;
import java.util.Locale;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;

import org.springframework.web.testfixture.servlet.MockHttpServletRequest;
import org.springframework.web.testfixture.servlet.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Regression tests for CVE-2024-38820: verifies that HiddenHttpMethodFilter
 * uses Locale.ROOT for case conversion, avoiding Turkish locale issues where
 * "i".toUpperCase() produces "İ" (LATIN CAPITAL LETTER I WITH DOT ABOVE)
 * instead of "I".
 *
 * @author Seal Security
 */
public class HiddenHttpMethodFilterLocaleTests {

	private final HiddenHttpMethodFilter filter = new HiddenHttpMethodFilter();

	@Test
	public void filterWithParameterUnderTurkishLocale() throws IOException, ServletException {
		// The Turkish locale 'I' problem: "put".toUpperCase(new Locale("tr"))
		// produces "PUT" with a dotted-I which would NOT match "PUT" and the
		// method would be silently dropped. With Locale.ROOT it works correctly.
		Locale original = Locale.getDefault();
		try {
			Locale.setDefault(new Locale("tr"));
			MockHttpServletRequest request = new MockHttpServletRequest("POST", "/resources");
			request.addParameter("_method", "put");
			MockHttpServletResponse response = new MockHttpServletResponse();

			FilterChain filterChain = (filterRequest, filterResponse) ->
					assertThat(((HttpServletRequest) filterRequest).getMethod())
						.as("Method should be PUT regardless of default locale").isEqualTo("PUT");
			this.filter.doFilter(request, response, filterChain);
		}
		finally {
			Locale.setDefault(original);
		}
	}

	@Test
	public void filterWithDeleteUnderTurkishLocale() throws IOException, ServletException {
		Locale original = Locale.getDefault();
		try {
			Locale.setDefault(new Locale("tr"));
			MockHttpServletRequest request = new MockHttpServletRequest("POST", "/resources/1");
			request.addParameter("_method", "delete");
			MockHttpServletResponse response = new MockHttpServletResponse();

			FilterChain filterChain = (filterRequest, filterResponse) ->
					assertThat(((HttpServletRequest) filterRequest).getMethod())
						.as("Method should be DELETE regardless of default locale").isEqualTo("DELETE");
			this.filter.doFilter(request, response, filterChain);
		}
		finally {
			Locale.setDefault(original);
		}
	}

	@Test
	public void filterWithPatchUnderTurkishLocale() throws IOException, ServletException {
		Locale original = Locale.getDefault();
		try {
			Locale.setDefault(new Locale("tr"));
			MockHttpServletRequest request = new MockHttpServletRequest("POST", "/resources/1");
			request.addParameter("_method", "patch");
			MockHttpServletResponse response = new MockHttpServletResponse();

			FilterChain filterChain = (filterRequest, filterResponse) ->
					assertThat(((HttpServletRequest) filterRequest).getMethod())
						.as("Method should be PATCH regardless of default locale").isEqualTo("PATCH");
			this.filter.doFilter(request, response, filterChain);
		}
		finally {
			Locale.setDefault(original);
		}
	}
}
