# Review: AI-generated signup/login module

**Verdict: do not merge as-is.** The tests pass, but they only cover the happy path. The code has a
critical security hole, stores passwords weakly, and would break login for some of the 40,000
existing accounts.

## Findings by severity

### Critical
1. **SQL injection in `findByEmail`.** The email was pasted into the SQL string
   (`WHERE email = '${email}'`), and login doesn't validate it, so `' OR '1'='1` reaches the
   production table. **Fixed:** the email is passed as a bound parameter (`$1`).
2. **Unsalted, fast SHA-256 password hashes.** A leaked table is cheap to crack, and identical
   passwords produce identical hashes. **Fixed:** salted `scrypt` from Node's built-in crypto
   (async, so it doesn't block the event loop), compared with `timingSafeEqual`.

### High
3. **Existing users would be locked out.** All 40k rows hold legacy SHA-256 hashes, so swapping
   the hash alone breaks every login. **Fixed:** verification accepts both formats, and a
   successful legacy login re-hashes the password with scrypt. Follow-up: once most users have
   migrated, wrap the remaining legacy hashes as `scrypt(sha256)` so no SHA-256 hash stays at rest.
4. **Case-sensitive email matching against mixed-case data** (`Marta.Lopez@Example.com`,
   `OLGA.IVANOVA@EXAMPLE.COM`). Those users couldn't log in with a different casing, and a case
   variant could sign up as a second account. **Fixed:** lookup uses `LOWER(email) = LOWER($1)`,
   and new emails are trimmed and lowercased before storing. Existing rows are left unchanged.

### Medium
5. **Account enumeration.** "No account found" versus "Incorrect password" told attackers which
   emails are registered. **Fixed:** both cases return the same message, and unknown emails
   still hash against a dummy hash so timing matches. Signup still reveals "already exists";
   fixing that needs an email-verification flow, which is out of scope.
6. **No password policy.** A one-character password was accepted. **Fixed:** 8 to 1024
   characters; the upper limit caps the hashing cost per request.
7. **Duplicate-signup race.** Two concurrent signups can both pass the check before either
   inserts. **Not fixed in code:** add a unique index on `LOWER(email)`, after checking the
   existing 40k rows for case duplicates.

### Low / out of scope for this module
- No rate limiting or lockout on login. This belongs in the HTTP layer or a gateway.
- No session handling yet. When it's added: regenerate the session on login and use
  HttpOnly/Secure/SameSite cookies.
- The fake DB matched SQL text, which is why the tests missed the injection. It now also
  handles `LOWER(...)` and the hash-upgrade `UPDATE`.

## Tests added
- SQL injection: user input never appears in the SQL text, and the `' OR '1'='1` login fails.
- The same password produces different hashes (salted), and neither is plain SHA-256.
- A legacy SHA-256 user can log in, is upgraded to scrypt, and can log in again.
- A wrong password does not upgrade the legacy hash.
- A mixed-case existing email logs in, and a case-variant duplicate signup is rejected.
- New emails are stored lowercased.
- Unknown email and wrong password return the same error.
- Short passwords are rejected on signup.
