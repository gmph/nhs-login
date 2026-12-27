// Logs in to NHS with plain HTTPS requests: the password and security code sign-in, access to
// the GP record, and adding a passkey. It uses only what comes with Node.js.
//
// Privacy: the email, password and code live only as long as the request that uses them (the
// password a little longer when keepPassword is set, as NHS asks for it again before adding a
// passkey). Nothing is written to disk and nothing is logged. Errors carry a fixed `code`,
// never a login or what NHS answered.
//
// No User-Agent is sent, as this doesn't pose as a browser. If NHS shows its check that you are
// a person, this stops with `human_check` and never tries to get round it.

import { createHash, randomBytes, randomUUID } from 'node:crypto';

const APP = 'https://www.nhsapp.service.nhs.uk';
const API = 'https://api.nhsapp.service.nhs.uk';
const LOGIN = 'https://api.login.nhs.uk';
const ACCESS = 'https://access.login.nhs.uk';
const AUTHORIZE = 'https://auth.login.nhs.uk/authorize';
const CALLBACK = `${APP}/auth-return`;
const GP_CALLBACK = `${APP}/on-demand-gp-return`;
// The web origin of NHS's passkey settings page, used only inside the
// registration clientDataJSON (not as a request URL).
const SETTINGS_ORIGIN = 'https://settings.login.nhs.uk';
const TRUST = JSON.stringify(['P5.Cp.Cd', 'P5.Cp.Ck', 'P5.Cm', 'P9.Cp.Cd', 'P9.Cp.Ck', 'P9.Cm']);
const WEB_VERSION = 'v4.88.11 (commit:c036012152)';

/** A failure with a fixed, loggable code and no sensitive content. */
export class LoginError extends Error {
  /** @param {string} code @param {string} message @param {{status?: number}} [meta] */
  constructor(code, message, meta = {}) {
    super(message);
    this.name = 'LoginError';
    this.code = code;
    if (typeof meta.status === 'number') this.status = meta.status;
  }
}

const sha256 = input => createHash('sha256').update(input).digest();
const token = () => randomBytes(32).toString('base64url');
const b64url = buf => Buffer.from(buf).toString('base64url');

/**
 * A small cookie jar: an array of cookies with
 * domain-suffix matching. No path/secure handling is needed for this flow.
 */
class Jar {
  /** @param {{fetchImpl?: typeof fetch, timeoutMs?: number}} [cfg] */
  constructor(cfg = {}) {
    this.cookies = [];
    this.fetchImpl = cfg.fetchImpl ?? fetch;
    this.timeoutMs = cfg.timeoutMs ?? 30000;
  }

  cookie(name) { return this.cookies.find(c => c.name === name)?.value; }

  /** One request. Applies and records cookies, follows no redirects, and stops at NHS's human check. */
  async send(stage, address, init = {}) {
    const url = new URL(address);
    if (url.protocol !== 'https:' || !url.hostname.endsWith('.nhs.uk') || url.username || url.password) {
      throw new LoginError('untrusted_redirect', `${stage}: request left the NHS origins.`);
    }
    const cookie = this.cookies
      .filter(c => url.hostname === c.domain || (!c.hostOnly && url.hostname.endsWith(`.${c.domain}`)))
      .map(c => `${c.name}=${c.value}`).join('; ');
    let res;
    try {
      res = await this.fetchImpl(url.href, {
        ...init, redirect: 'manual', signal: AbortSignal.timeout(this.timeoutMs),
        headers: { ...(init.headers || {}), ...(cookie ? { Cookie: cookie } : {}) },
      });
    } catch {
      throw new LoginError('network_error', `${stage}: NHS could not be reached within the request deadline.`);
    }
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';').map(part => part.trim());
      const set = attributes.find(a => /^domain=/i.test(a))?.slice(7).replace(/^\./, '').toLowerCase();
      const name = pair.slice(0, pair.indexOf('='));
      const domain = set ?? url.hostname;
      this.cookies = this.cookies.filter(c => c.name !== name || c.domain !== domain);
      this.cookies.push({ name, value: pair.slice(name.length + 1), domain, hostOnly: !set });
    }
    // NHS's human check. Never solved or worked around: stop here.
    if (res.headers.get('x-amzn-waf-action')) {
      res.body?.cancel?.().catch(() => {});
      throw new LoginError('human_check', `${stage}: NHS showed a human-verification challenge this client must not bypass.`, { status: res.status });
    }
    return res;
  }

  /** A request whose JSON body is expected; throws a coded error on a non-OK status. */
  async json(stage, address, init = {}) {
    const res = await this.send(stage, address, init);
    if (!res.ok) { await res.body?.cancel(); throw errorFor(stage, res.status); }
    try { return await res.json(); } catch { throw new LoginError('invalid_response', `${stage}: NHS returned invalid JSON.`); }
  }

  /** Follows redirects until NHS hands back a code at the given app page. */
  async codeFrom(stage, address, page, state) {
    let url = new URL(address);
    for (let hop = 0; hop < 10; hop++) {
      if (url.origin === APP && url.pathname === page) {
        const code = url.searchParams.get('code');
        if (!code || url.searchParams.get('state') !== state) throw new LoginError('oauth_validation_failed', `${stage}: bad callback.`);
        return code;
      }
      const res = await this.send(stage, url.href);
      const next = res.headers.get('location');
      await res.body?.cancel();
      if (res.status < 300 || res.status > 399 || !next) throw new LoginError('auth_flow_changed', `${stage}: stopped at ${url.origin}${url.pathname}.`);
      url = new URL(next, url);
    }
    throw new LoginError('redirect_limit', `${stage}: too many redirects.`);
  }
}

function errorFor(stage, status) {
  if (status === 400 || status === 401) return new LoginError('rejected', `${stage}: NHS rejected the request.`, { status });
  if (status === 403) return new LoginError('access_denied', `${stage}: NHS denied access.`, { status });
  if (status === 404 || status === 501) return new LoginError('unsupported', `${stage}: unavailable for this account or client.`, { status });
  if (status === 429) return new LoginError('rate_limited', `${stage}: NHS is limiting requests.`, { status });
  if (status >= 500) return new LoginError('upstream_unavailable', `${stage}: NHS is temporarily unavailable.`, { status });
  return new LoginError('request_failed', `${stage}: NHS request failed.`, { status });
}

/** NHS's own fixed reasons for refusing a security code, as its login page reads them. */
const CODE_REFUSALS = {
  'Invalid OTP': 'otp_invalid', 'OTP attempts exceeded': 'otp_attempts_exceeded', 'OTP requests exceeded': 'otp_requests_exceeded',
  'OTP has expired': 'challenge_expired', 'Invalid OTP Session': 'challenge_expired',
};

/** The error for a refused security-code request. NHS's text is only matched, never passed on. */
async function codeErrorFor(stage, res) {
  let reason;
  try { reason = (await res.json())?.error; } catch { /* no reason given */ }
  const code = typeof reason === 'string' && Object.hasOwn(CODE_REFUSALS, reason) ? CODE_REFUSALS[reason] : null;
  if (code) return new LoginError(code, `${stage}: NHS refused the security code.`, { status: res.status });
  // Tells a refusal by NHS login apart from one in front of it, without passing on what was said.
  return errorFor(`${stage}, ${typeof reason === 'string' ? 'unfamiliar reason' : 'no reason given'}`, res.status);
}

function authorizeUrl(params) {
  const url = new URL(AUTHORIZE);
  for (const [key, value] of Object.entries({ response_type: 'code', client_id: 'nhs-online', vtr: TRUST, code_challenge_method: 'S256', ...params })) {
    url.searchParams.set(key, value);
  }
  return url.href;
}

const loginHeaders = sessionId => ({ Accept: 'application/json', 'Content-Type': 'application/json', Origin: ACCESS, Referer: `${ACCESS}/`, session_id: sessionId });

function appHeaders(state) {
  const headers = {
    Accept: 'application/json', 'Content-Type': 'application/json', Origin: APP, Referer: `${APP}/`,
    'NHSO-Request-ID': randomUUID(), 'NHSO-Web-Version-Tag': WEB_VERSION, 'NHSO-Native-Version-Tag': 'web',
  };
  if (state.csrfToken) headers['X-CSRF-TOKEN'] = state.csrfToken;
  if (state.patientId) headers['NHSO-Patient-Id'] = state.patientId;
  return headers;
}

/**
 * Builds the WebAuthn attestation for a key pair whose private half lives
 * elsewhere, given only the public key. Follows the
 * WebAuthn standard. `publicKey` is the uncompressed P-256 point
 * (65 bytes, base64url); `credentialId` is 32 bytes base64url. The clientData
 * origin is the NHS settings page, where the browser ceremony would run.
 */
export function buildRegistrationCredential({ credentialId, publicKey, rpId, challenge, origin = SETTINGS_ORIGIN }) {
  const id = Buffer.from(credentialId, 'base64url');
  const point = Buffer.from(publicKey, 'base64url');
  if (point.length !== 65 || point[0] !== 4) throw new LoginError('invalid_passkey', 'The passkey public key is not an uncompressed P-256 point.');
  // COSE key map: kty EC2, alg ES256, crv P-256, x, y.
  const cose = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    point.subarray(1, 33), Buffer.from([0x22, 0x58, 0x20]), point.subarray(33),
  ]);
  const authData = Buffer.concat([
    sha256(rpId), Buffer.from([0x45, 0, 0, 0, 0]), Buffer.alloc(16),
    Buffer.from([(id.length >> 8) & 0xff, id.length & 0xff]), id, cose,
  ]);
  const attestationObject = Buffer.concat([
    Buffer.from([0xa3, 0x63]), Buffer.from('fmt'), Buffer.from([0x64]), Buffer.from('none'),
    Buffer.from([0x67]), Buffer.from('attStmt'), Buffer.from([0xa0, 0x68]), Buffer.from('authData'),
    Buffer.from([0x58, authData.length]), authData,
  ]);
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: b64url(Buffer.from(challenge, 'base64url')), origin, crossOrigin: false }));
  return {
    id: credentialId, rawId: credentialId, type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
    response: {
      attestationObject: b64url(attestationObject), clientDataJSON: b64url(clientDataJSON),
      transports: ['internal'], publicKeyAlgorithm: -7, publicKey: null, authenticatorData: b64url(authData),
    },
  };
}

/**
 * A single NHS sign-in attempt. Create one with `beginLogin`, then call
 * `submitCode` once if `needsCode` is true. Hold nothing from it longer than
 * the session you need.
 */
class NhsLogin {
  /**
   * @param {{email: string, password: string}} credentials
   * @param {{keepPassword?: boolean, fetchImpl?: typeof fetch, timeoutMs?: number}} [opts]
   */
  static async begin({ email, password }, opts = {}) {
    if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) {
      throw new LoginError('invalid_credentials', 'An email and password are required.');
    }
    const login = new NhsLogin(opts);
    await login.#begin(email, password);
    return login;
  }

  constructor(opts = {}) {
    this.cfg = { fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs };
    this.keepPassword = !!opts.keepPassword;
    this.web = new Jar(this.cfg);
    /** Login context (session_id, PKCE), memory only, dropped on close. */
    this.pending = null;
    /** The NHS App session state, once signed in. */
    this.state = null;
    this.needsCode = false;
  }

  /** Mints PKCE material and binds it to a fresh NHS authorization session. */
  async #startAuthorization() {
    const verifier = token(), state = token(), nonce = token();
    let url = authorizeUrl({
      scope: 'openid profile email profile_extended gp_registration_details', redirect_uri: CALLBACK,
      code_challenge: sha256(verifier).toString('base64url'), state, nonce,
    });
    for (let hop = 0; hop < 10 && !this.web.cookie('nhs-authorization-cookie'); hop++) {
      const res = await this.web.send('start', url);
      const next = res.headers.get('location');
      await res.body?.cancel();
      if (!next) break;
      url = new URL(next, url).href;
    }
    let params;
    try { params = JSON.parse(decodeURIComponent(this.web.cookie('nhs-authorization-cookie') ?? '{}')); } catch { throw new LoginError('auth_flow_changed', 'NHS authorization cookie is missing or invalid.'); }
    if (params.state !== state || params.nonce !== nonce || params.code_challenge !== sha256(verifier).toString('base64url')
      || params.redirect_uri !== CALLBACK || params.client_id !== 'nhs-online'
      || params.code_challenge_method !== 'S256' || typeof params.session_id !== 'string') {
      throw new LoginError('oauth_validation_failed', 'NHS authorization parameters did not match this login request.');
    }
    return { verifier, state, nonce, params };
  }

  async #begin(email, password) {
    const { verifier, state, nonce, params } = await this.#startAuthorization();
    const headers = loginHeaders(params.session_id);
    const res = await this.web.send('sign-in', `${LOGIN}/login/user-sign-in`, { method: 'POST', headers, body: JSON.stringify({ email, password, rmd_token: null }) });
    const credentials = this.keepPassword ? { email, password } : null;
    email = ''; password = ''; // drop credentials unless kept for passkey registration
    if (res.status === 400 || res.status === 401) { await res.body?.cancel(); throw new LoginError('invalid_credentials', 'NHS login rejected the email or password.'); }
    if (!res.ok) { await res.body?.cancel(); throw errorFor('sign-in', res.status); }
    let data;
    try { data = await res.json(); } catch { throw new LoginError('invalid_response', 'NHS returned invalid JSON for sign-in.'); }

    this.pending = { params, verifier, state, nonce, credentials, idToken: '' };

    if (data.authentication_state === 'AUTHENTICATED') {
      if (typeof data.redirect_uri !== 'string') throw new LoginError('auth_flow_changed', 'NHS skipped the security code without a redirect.');
      const code = await this.web.codeFrom('return', data.redirect_uri, '/auth-return', state);
      await this.#createSession(code, verifier, nonce);
      this.needsCode = false;
      return;
    }
    if (data.authentication_state === 'UNREGISTERED' || data.authentication_methods?.totp || data.authentication_methods?.mobile === false) {
      throw new LoginError('auth_required', 'NHS requires an authentication method this client does not support.');
    }
    if (data.authentication_state !== 'VERIFIED') throw new LoginError('auth_flow_changed', 'NHS requires an unsupported authentication step.');

    const trigger = await this.web.send('trigger-otp', `${LOGIN}/login/trigger-otp`, { method: 'POST', headers, body: JSON.stringify({ is_login: true, otp_type: 'mobile' }) });
    if (!trigger.ok) throw await codeErrorFor('trigger-otp', trigger);
    await trigger.body?.cancel();
    this.needsCode = true;
  }

  /** Verifies the six-digit code and finishes the session. One attempt only. */
  async submitCode(code) {
    const pending = this.pending;
    if (!pending || !this.needsCode) throw new LoginError('auth_required', 'No NHS login is waiting for a security code.');
    this.needsCode = false;
    const otp = String(code ?? '').trim();
    if (!/^\d{6}$/.test(otp)) throw new LoginError('otp_invalid', 'The NHS security code must contain six digits.');
    const headers = loginHeaders(pending.params.session_id);
    const verified = await this.web.send('verify', `${LOGIN}/login/otp`, { method: 'POST', headers, body: JSON.stringify({ client_id: 'nhs-online', session_id: pending.params.session_id, otp_code: otp, otp_type: 'mobile' }) });
    if (!verified.ok) {
      const error = await codeErrorFor('verify', verified);
      throw error.code === 'rejected' ? new LoginError('otp_invalid', 'verify: NHS rejected the security code.', { status: verified.status }) : error;
    }
    let idToken;
    try { ({ id_token: idToken } = await verified.json()); } catch { throw new LoginError('invalid_response', 'NHS returned invalid JSON for the security code.'); }
    if (typeof idToken !== 'string' || !idToken) throw new LoginError('invalid_response', 'NHS did not return an identity token.');
    pending.idToken = idToken;
    // NHS's web client stores id_token as a cookie after the code step; later
    // calls (incl. passkey registration) carry it as well as the Authorization header.
    this.web.cookies = this.web.cookies.filter(c => c.name !== 'id_token');
    this.web.cookies.push({ name: 'id_token', value: idToken, domain: 'login.nhs.uk', hostOnly: false });

    const exchanged = await this.web.send('authcode', `${AUTHORIZE.replace('/authorize', '')}/authcode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: idToken, Origin: ACCESS, Referer: `${ACCESS}/` },
      body: JSON.stringify(Object.fromEntries(['scope', 'response_type', 'client_id', 'redirect_uri', 'session_id', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'vtr'].map(k => [k, pending.params[k]]))),
    });
    if (!exchanged.ok) { await exchanged.body?.cancel(); throw errorFor('authcode', exchanged.status); }
    let data;
    try { data = await exchanged.json(); } catch { throw new LoginError('invalid_response', 'NHS returned invalid JSON for the code exchange.'); }
    if (data.consent_required || data.terms_update_required) throw new LoginError('auth_required', 'NHS requires consent or updated terms in its official login.');
    const code2 = await this.web.codeFrom('return', data.Location, '/auth-return', pending.state);
    await this.#createSession(code2, pending.verifier, pending.nonce);
    return { ok: true };
  }

  /** Redeems the authorization code for the NHS App session (same jar throughout). */
  async #createSession(code, verifier, nonce) {
    const data = await this.web.json('session', `${API}/v1/session`, {
      method: 'POST', headers: appHeaders({}),
      body: JSON.stringify({ authCode: code, codeVerifier: verifier, redirectUrl: CALLBACK, referrer: '', integrationReferrer: '', nonce }),
    });
    if (typeof data.token !== 'string' || !data.token || typeof data.patientSessionId !== 'string' || !data.patientSessionId) {
      throw new LoginError('invalid_response', 'NHS session creation did not return the expected tokens.');
    }
    this.state = {
      csrfToken: data.token, patientId: data.patientSessionId,
      nhsNumber: typeof data.nhsNumber === 'string' ? data.nhsNumber.replace(/\s/g, '') : undefined,
      sessionTimeout: typeof data.sessionTimeout === 'number' ? data.sessionTimeout : undefined,
      hasGpSession: false,
    };
  }

  /** Uplifts the session to include the GP record (needed for GP-record reads). Reuses the login cookies. */
  async gpUplift() {
    if (!this.state) throw new LoginError('auth_required', 'Sign in before a GP uplift.');
    const identity = await this.web.json('gp identity', `${API}/v1/patient/asserted-login-identity`, { method: 'POST', headers: appHeaders(this.state), body: JSON.stringify({ IntendedRelyingPartyUrl: 'www.nhsapp.service.nhs.uk' }) });
    if (typeof identity.token !== 'string' || !identity.token) throw new LoginError('invalid_response', 'NHS did not return a GP identity token.');
    const gpVerifier = token(), gpState = token();
    const gpCode = await this.web.codeFrom('gp return', authorizeUrl({
      asserted_login_identity: identity.token, prompt: 'none', redirect_uri: GP_CALLBACK, state: gpState,
      scope: 'openid profile email nhs_app_credentials gp_registration_details profile_extended',
      code_challenge: sha256(gpVerifier).toString('base64url'),
    }), '/on-demand-gp-return', gpState);
    const data = await this.web.json('gp session', `${API}/v1/session/gp-session-on-demand`, {
      method: 'PUT', headers: appHeaders(this.state),
      body: JSON.stringify({ authCode: gpCode, redirectUrl: GP_CALLBACK, integrationReferrer: null, referrerOrigin: null, codeVerifier: gpVerifier }),
    });
    if (typeof data.token === 'string' && data.token) this.state.csrfToken = data.token;
    if (typeof data.patientSessionId === 'string' && data.patientSessionId) this.state.patientId = data.patientSessionId;
    this.state.hasGpSession = true;
    return { ok: true, hasGpSession: true };
  }

  /**
   * Registers a passkey whose private key is held by the caller, sending only
   * the public key. Returns { rpId, userHandle } to store alongside it.
   * Needs beginLogin({ keepPassword: true }). Request bodies, journey_type and
   * headers match what NHS's own settings page sends.
   * @param {{credentialId: string, publicKey: string, name: string, journeyType?: string}} input
   *   NHS lists the passkey as "<name> on Web".
   */
  async addPasskey({ credentialId, publicKey, name, journeyType = 'passkey-auth-add' }) {
    const pending = this.pending;
    if (!pending?.params?.session_id || !pending.idToken) throw new LoginError('auth_required', 'A passkey can only be added during a fresh sign-in that used a security code.');
    if (!pending.credentials) throw new LoginError('auth_required', 'Pass keepPassword: true to beginLogin to add a passkey.');
    if (!/^[A-Za-z0-9_-]{43}$/.test(String(credentialId)) || !/^[A-Za-z0-9_-]{86,87}$/.test(String(publicKey))) {
      throw new LoginError('invalid_passkey', 'The passkey id or public key is malformed.');
    }
    if (!name || typeof name !== 'string') throw new LoginError('invalid_passkey', 'The passkey needs a name.');
    const sessionId = pending.params.session_id;
    // These calls carry an Authorization header of the id_token,
    // which NHS's web client adds via an HTTP interceptor on top of getHeaders(). The
    // id_token cookie is set too. session_id goes in the body, not a header.
    // Origin/Referer match the settings page the calls were seen from.
    const headers = { 'Content-Type': 'application/json; charset=utf-8', Authorization: pending.idToken, Origin: SETTINGS_ORIGIN, Referer: `${SETTINGS_ORIGIN}/` };
    // NHS asks for the password again before registering a passkey.
    const validate = await this.web.send('validate password', `${LOGIN}/profile/validate-user-credentials`, { method: 'POST', headers, body: JSON.stringify({ password: pending.credentials.password, session_id: sessionId, journey_type: journeyType }) });
    pending.credentials.password = ''; // drop it the moment it has been used
    if (!validate.ok) { await validate.body?.cancel(); throw errorFor('validate password', validate.status); }
    await validate.body?.cancel();
    const optionsData = await this.web.json('passkey options', `${LOGIN}/fido2/registration/options`, { method: 'POST', headers, body: JSON.stringify({ username: pending.credentials.email, display_name: pending.credentials.email, session_id: sessionId }) });
    const regOptions = optionsData.registration_options ?? optionsData;
    const transactionId = optionsData.transaction_id;
    const rpId = regOptions?.rp?.id;
    const challenge = regOptions?.challenge;
    if (typeof rpId !== 'string' || typeof challenge !== 'string' || !transactionId) throw new LoginError('auth_flow_changed', 'NHS passkey registration options were not in the expected shape.');
    const registrationCredential = buildRegistrationCredential({ credentialId, publicKey, rpId, challenge });
    const verifyData = await this.web.json('passkey register', `${LOGIN}/fido2/registration/verify`, {
      method: 'POST', headers,
      body: JSON.stringify({ transaction_id: transactionId, registration_credential: registrationCredential, device_metadata: { os: 'web', browser: name, device: 'Web', deviceType: 'web' }, session_id: sessionId }),
    });
    if (verifyData.verified !== true) throw new LoginError('passkey_rejected', 'NHS did not confirm the new passkey.');
    const userHandle = regOptions?.user?.id;
    return { rpId, userHandle: typeof userHandle === 'string' ? userHandle : null };
  }

  /**
   * Removes a passkey added in this same sign-in (for the unsaved-passkey
   * cleanup). NHS's code: DELETE /fido2/passkey with credential_id and
   * session_id as query params, session_id header, id_token Authorization.
   * @param {string} credentialId @returns {Promise<'removed'|'failed'>}
   */
  async removePasskey(credentialId) {
    const pending = this.pending;
    if (!pending?.params?.session_id || !pending.idToken) return 'failed';
    const sessionId = pending.params.session_id;
    const headers = { 'Content-Type': 'application/json; charset=utf-8', session_id: sessionId, Authorization: pending.idToken, Origin: SETTINGS_ORIGIN, Referer: `${SETTINGS_ORIGIN}/` };
    const url = `${LOGIN}/fido2/passkey?${new URLSearchParams({ credential_id: String(credentialId), session_id: sessionId })}`;
    try {
      const res = await this.web.send('remove passkey', url, { method: 'DELETE', headers });
      await res.body?.cancel();
      return res.ok ? 'removed' : 'failed';
    } catch { return 'failed'; }
  }

  /** What later NHS App requests need. Call after a successful sign-in. */
  session() {
    if (!this.state) throw new LoginError('auth_required', 'Not signed in.');
    const cookie = this.web.cookies.filter(c => new URL(API).hostname === c.domain || (!c.hostOnly && new URL(API).hostname.endsWith(`.${c.domain}`))).map(c => `${c.name}=${c.value}`).join('; ');
    return {
      cookie, csrfToken: this.state.csrfToken, patientId: this.state.patientId,
      nhsNumber: this.state.nhsNumber, hasGpSession: this.state.hasGpSession, sessionTimeout: this.state.sessionTimeout,
    };
  }

  /** Drops the login context and, unless asked, leaves the NHS session signed in. */
  async close({ signOut = false } = {}) {
    let revoked = false;
    if (signOut && this.state) {
      try {
        const res = await this.web.send('sign out', `${API}/v1/session`, { method: 'DELETE', headers: appHeaders(this.state) });
        revoked = res.ok || res.status === 401;
        await res.body?.cancel();
      } catch { /* a local drop must still happen */ }
      this.state = null;
      this.web = new Jar(this.cfg);
    }
    if (this.pending?.credentials) { this.pending.credentials.email = ''; this.pending.credentials.password = ''; }
    this.pending = null;
    this.needsCode = false;
    return { ok: true, serverSessionRevoked: revoked };
  }
}

/**
 * Starts an NHS sign-in with an email and password. Returns the login object;
 * check `login.needsCode` and, if true, call `login.submitCode(code)` once.
 * Pass { keepPassword: true } only when you will call addPasskey.
 * @param {{email: string, password: string}} credentials
 * @param {{keepPassword?: boolean, fetchImpl?: typeof fetch, timeoutMs?: number}} [opts]
 */
export function beginLogin(credentials, opts = {}) {
  return NhsLogin.begin(credentials, opts);
}

export { NhsLogin };
