/*
 * Copyright © 2015-2018 Aeneas Rekkas <aeneas+oss@aeneas.io>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * @author		Aeneas Rekkas <aeneas+oss@aeneas.io>
 * @Copyright 	2017-2018 Aeneas Rekkas <aeneas+oss@aeneas.io>
 * @license 	Apache-2.0
 */

package consent

import (
	"net/http"

	"github.com/ory/x/errorsx"
	"github.com/ory/x/logrusx"
	"github.com/sirupsen/logrus"

	"github.com/gorilla/sessions"

	"github.com/ory/fosite"
	"github.com/ory/x/mapx"

	"github.com/ory/hydra/client"
)

// truncateToken returns first 4 and last 4 chars of a token for safe logging
// e.g., "a1b2c3d4e5f6g7h8" -> "a1b2...g7h8"
func truncateToken(token string) string {
	if len(token) <= 8 {
		return "***"
	}
	return token[:4] + "..." + token[len(token)-4:]
}

// getCookieNames returns list of cookie names from request
func getCookieNames(r *http.Request) []string {
	var names []string
	for _, c := range r.Cookies() {
		names = append(names, c.Name)
	}
	return names
}

func sanitizeClientFromRequest(ar fosite.AuthorizeRequester) *client.Client {
	return sanitizeClient(ar.GetClient().(*client.Client))
}

func sanitizeClient(c *client.Client) *client.Client {
	cc := new(client.Client)
	// Remove the hashed secret here
	*cc = *c
	cc.Secret = ""
	return cc
}

func matchScopes(scopeStrategy fosite.ScopeStrategy, previousConsent []HandledConsentRequest, requestedScope []string) *HandledConsentRequest {
	for _, cs := range previousConsent {
		var found = true
		for _, scope := range requestedScope {
			if !scopeStrategy(cs.GrantedScope, scope) {
				found = false
				break
			}
		}

		if found {
			return &cs
		}
	}

	return nil
}

func createCsrfSession(w http.ResponseWriter, r *http.Request, store sessions.Store, name, csrf string, secure bool, sameSiteMode http.SameSite, sameSiteLegacyWorkaround bool) error {
	// Errors can be ignored here, because we always get a session session back. Error typically means that the
	// session doesn't exist yet.
	session, _ := store.Get(r, CookieName(secure, name))
	session.Values["csrf"] = csrf
	session.Options.HttpOnly = true
	session.Options.Secure = secure
	session.Options.SameSite = sameSiteMode
	if err := session.Save(r, w); err != nil {
		return errorsx.WithStack(err)
	}
	if sameSiteMode == http.SameSiteNoneMode && sameSiteLegacyWorkaround {
		return createCsrfSession(w, r, store, legacyCsrfSessionName(name), csrf, secure, 0, false)
	}
	return nil
}

func validateCsrfSession(r *http.Request, store sessions.Store, name, expectedCSRF string, sameSiteLegacyWorkaround, secure bool, logger *logrusx.Logger, csrfDebug bool) error {
	cookieName := CookieName(secure, name)

	cookie, err := getCsrfSession(r, store, name, sameSiteLegacyWorkaround, secure)
	if err != nil {
		if csrfDebug {
			logger.WithFields(logrus.Fields{
				"csrf_cookie_name":   cookieName,
				"cookies_present":    getCookieNames(r),
				"user_agent":         r.UserAgent(),
				"error":              err.Error(),
				"expected_csrf_hint": truncateToken(expectedCSRF),
			}).Warn("CSRF validation failed: cookie could not be decoded")
		}
		return errorsx.WithStack(fosite.ErrRequestForbidden.WithHint("CSRF session cookie could not be decoded."))
	}

	csrf, err := mapx.GetString(cookie.Values, "csrf")
	if err != nil {
		if csrfDebug {
			logger.WithFields(logrus.Fields{
				"csrf_cookie_name":   cookieName,
				"cookies_present":    getCookieNames(r),
				"user_agent":         r.UserAgent(),
				"expected_csrf_hint": truncateToken(expectedCSRF),
			}).Warn("CSRF validation failed: no CSRF value in session cookie")
		}
		return errorsx.WithStack(fosite.ErrRequestForbidden.WithHint("No CSRF value available in the session cookie."))
	}

	if csrf != expectedCSRF {
		if csrfDebug {
			logger.WithFields(logrus.Fields{
				"csrf_cookie_name":   cookieName,
				"cookies_present":    getCookieNames(r),
				"user_agent":         r.UserAgent(),
				"received_csrf_hint": truncateToken(csrf),
				"expected_csrf_hint": truncateToken(expectedCSRF),
				"match":              false,
			}).Warn("CSRF validation failed: token mismatch")
		}
		return errorsx.WithStack(fosite.ErrRequestForbidden.WithHint("The CSRF value from the token does not match the CSRF value from the data store."))
	}

	return nil
}

func getCsrfSession(r *http.Request, store sessions.Store, name string, sameSiteLegacyWorkaround, secure bool) (*sessions.Session, error) {
	cookie, err := store.Get(r, CookieName(secure, name))
	if sameSiteLegacyWorkaround && (err != nil || len(cookie.Values) == 0) {
		return store.Get(r, legacyCsrfSessionName(name))
	}
	return cookie, err
}

func legacyCsrfSessionName(name string) string {
	return name + "_legacy"
}

func CookieName(secure bool, name string) string {
	if !secure {
		return name + "_insecure"
	}
	return name
}
