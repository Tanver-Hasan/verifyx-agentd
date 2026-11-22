// Package bridge is the verifyx-agentd directory bridge: a small loopback
// HTTP server that cloudflared forwards first-party directory requests to.
// It authenticates every request from the tenant auth Worker (package
// reqauth) and translates a narrow JSON API into LDAP operations against the
// customer's directory over LDAPS or StartTLS (package ldapconn).
//
// Routes: GET /v1/health, POST /v1/search and POST /v1/verify-credentials.
// Everything else is 404. Every route requires the request token described
// in package reqauth (it binds the method, the path and the SHA-256 of the
// exact body).
//
// # POST /v1/verify-credentials (contract shared with the VerifyX service)
//
// Delegated authentication: the Worker sends the identifier the user typed
// and the user's password, encrypted to the bridge's HPKE key (package
// credkey: suite, key id, info and AAD byte layout, worked vector). The
// bridge finds the user with its service account, binds as the found entry
// on a separate connection, and returns a normalised result.
//
// Request body (JSON, unknown members rejected, at most 1 MiB):
//
//		{
//		  "login": "<identifier the user typed>",
//		  "login_attributes": ["userPrincipalName", "sAMAccountName", "mail"],
//		  "password": {"kid": "...", "enc": "<base64url>", "ct": "<base64url>",
//		               "kem": 32, "kdf": 1, "aead": 3},
//		  "attributes": ["mail", "givenName"],
//		  "groups": "none" | "direct" | "nested"
//		}
//
//	  - login: required. Leading and trailing white space is ignored for the
//	    lookup; 1 to 256 characters remain; control characters are refused.
//	    The HPKE associated data uses the member exactly as sent (untrimmed).
//	  - login_attributes: optional subset of the configured login_attributes
//	    (default: all of them). The user is looked up under the base DN with
//	    (&<user_filter>(|(<attr1>=<login>)(<attr2>=<login>)...)), the login
//	    escaped per RFC 4515. Any attribute may match; two or more distinct
//	    entries are "ambiguous" and nobody is bound.
//	  - password: required. kid names the bridge key (current, or the previous
//	    one during its grace period); enc is the 32-byte HPKE encapsulated key
//	    and ct the ciphertext (password plus 16-byte tag), both base64url
//	    without padding. kem/kdf/aead are optional; when present they must be
//	    32, 1 and 3. The plaintext is the password's UTF-8 bytes (1 to 1024).
//	  - attributes: optional subset of ldap.allowed_attributes returned for the
//	    user (default: the config's default_attributes).
//	  - groups: optional, default "direct".
//
// Response 200 for every completed check (the Worker tells transport and
// input errors, which are non-200, from authentication outcomes):
//
//	{
//	  "result": "ok" | "invalid_credentials" | "not_found" | "ambiguous" |
//	            "account_disabled" | "account_locked" | "password_expired" |
//	            "must_change_password" | "account_expired" |
//	            "logon_not_permitted" | "directory_unavailable" | "throttled",
//	  "password_verified": true | false,
//	  "user": {"dn": "...", "object_guid": "<uuid>", "attributes": {...}},  // only for "ok"
//	  "groups": [{"dn": "...", "object_guid": "<uuid>", "name": "..."}],   // only for "ok" when groups != "none"
//	  "groups_truncated": true,          // only when nested_group_limit was reached
//	  "groups_fallback": "direct",       // only when "nested" was asked of a non-AD directory
//	  "retry_after_seconds": 900,        // only for "throttled"
//	  "directory": {"kind": "active_directory" | "ldap" | "unknown"}
//	}
//
// attributes use the /v1/search form ({"values": [...], "encoding":
// "base64"?, "uuid": "..."?}). object_guid is objectGUID as a UUID on
// Active Directory, entryUUID elsewhere, "" when neither is readable.
// Group names come from group_name_attribute; a memberOf value outside the
// base DN is returned with its DN and its first RDN's value as name. On
// Active Directory the user's memberOf is read in full through range
// retrieval (past MaxValRange, 1500 values), up to nested_group_limit;
// groups_truncated is set when the limit stops it.
//
// Result codes. On Active Directory a refused bind's diagnostic sub-code
// decides: 525 not_found, 52e invalid_credentials, 530 and 531
// logon_not_permitted, 532 password_expired, 533 account_disabled, 701
// account_expired, 773 must_change_password, 775 account_locked. Otherwise
// LDAP result 49 or 48 is invalid_credentials, 50, 53 and 19 are
// logon_not_permitted, 32 is not_found, and anything else, including a
// connection failure, is directory_unavailable. "throttled" means the bridge
// refused without contacting the directory because the user reached
// auth.max_failures wrong passwords within auth.failure_window; it lasts
// auth.cooldown. The precise code is returned to the Worker so it can pick
// the right screen; the Worker must not reveal account state (locked,
// disabled, expired, not found) to a user who has not proved the password.
//
// password_verified (always present) is true only when the directory's
// answer establishes that the supplied password was correct: always for
// "ok"; for "password_expired" and "must_change_password" when a non-AD
// directory says so with a draft-behera password policy control
// (passwordExpired, changeAfterReset), which that draft sends only after
// the password validated. It is false for every Active Directory sub-code:
// Microsoft does not document that any of them is returned only after the
// password was checked (see mapBindResult for the sources), and for
// not_found, ambiguous, throttled and directory_unavailable. The Worker may
// show account state only when password_verified is true.
//
// Errors (non-200, body {"error": "<code>", "request_id": "..."}): 400
// invalid_request (bad input, unknown kid, decryption failure; the specific
// reason is logged only), 401 unauthorized, 429 rate_limited
// (auth.rate_per_minute), 503 busy (auth.max_concurrent), 503
// not_configured (no HPKE key or no login attributes).
//
// A login that matches no user performs a bind with a non-existent DN and a
// random password before answering, so it costs the same connect, TLS and
// bind round trip as a wrong password.
package bridge
