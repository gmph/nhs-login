// Offline test: drives the login against a stand-in fetch. Never contacts NHS.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { beginLogin, NhsLogin, LoginError, buildRegistrationCredential } from '../src/nhs-login.mjs';

const CALLBACK = 'https://www.nhsapp.service.nhs.uk/auth-return';

/** Builds a Response with set-cookie headers that tough-cookie can read. */
function reply(status, json, setCookies = []) {
  const headers = new Headers({ 'content-type': 'application/json' });
  for (const c of setCookies) headers.append('set-cookie', c);
  return new Response(json === undefined ? '' : JSON.stringify(json), { status, headers });
}

/** A stand-in NHS that walks the whole sign-in happy path. */
function fakeNhs({ humanCheckOn } = {}) {
  const seen = [];
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    seen.push(`${init.method || 'GET'} ${u.origin}${u.pathname}`);
    if (humanCheckOn && u.pathname === humanCheckOn) {
      return new Response('challenge', { status: 405, headers: { 'x-amzn-waf-action': 'captcha' } });
    }
    if (u.origin === 'https://auth.login.nhs.uk' && u.pathname === '/authorize') {
      // GP uplift authorize (prompt=none): redirect straight to the GP return page.
      if (u.searchParams.get('asserted_login_identity')) {
        const headers = new Headers({ location: `https://www.nhsapp.service.nhs.uk/on-demand-gp-return?code=gp-code&state=${u.searchParams.get('state')}` });
        return new Response('', { status: 302, headers });
      }
      const params = {
        state: u.searchParams.get('state'), nonce: u.searchParams.get('nonce'),
        code_challenge: u.searchParams.get('code_challenge'), code_challenge_method: 'S256',
        redirect_uri: CALLBACK, client_id: 'nhs-online', session_id: 'sess-1',
        scope: u.searchParams.get('scope'), response_type: 'code', vtr: u.searchParams.get('vtr'),
      };
      return reply(200, { ok: true }, [`nhs-authorization-cookie=${encodeURIComponent(JSON.stringify(params))}; Domain=login.nhs.uk; Secure; Path=/`]);
    }
    if (u.pathname === '/v1/patient/asserted-login-identity') return reply(200, { token: 'gp-identity' });
    if (u.pathname === '/v1/session/gp-session-on-demand') return reply(200, { token: 'csrf-gp', patientSessionId: 'patient-1' });
    if (u.pathname === '/profile/validate-user-credentials') return reply(200, {});
    if (u.pathname === '/fido2/registration/options') return reply(200, { transaction_id: 'tx-1', registration_options: { rp: { id: 'login.nhs.uk' }, challenge: Buffer.alloc(16, 3).toString('base64url'), user: { id: 'user-handle-1' } } });
    if (u.pathname === '/fido2/registration/verify') return reply(200, { verified: true });
    if (u.pathname === '/fido2/passkey' && init.method === 'DELETE') return reply(200, {});
    if (u.pathname === '/login/user-sign-in') return reply(200, { authentication_state: 'VERIFIED' });
    if (u.pathname === '/login/trigger-otp') return reply(200, {});
    if (u.pathname === '/login/otp') return reply(200, { id_token: 'id-token-xyz' });
    if (u.pathname === '/authcode') {
      const body = JSON.parse(init.body);
      return reply(200, { Location: `${CALLBACK}?code=auth-code-1&state=${body.state}` });
    }
    if (u.pathname === '/v1/session' && init.method === 'POST') {
      return reply(200, { token: 'csrf-1', patientSessionId: 'patient-1', nhsNumber: '123 456 7890', sessionTimeout: 600 }, ['NHSO-Session-Id=sid-1; Secure; Path=/']);
    }
    if (u.pathname === '/v1/session' && init.method === 'DELETE') return reply(200, {});
    throw new Error(`unexpected request: ${init.method} ${u.pathname}`);
  };
  return { fetchImpl, seen };
}

test('signs in with password then security code', async () => {
  const { fetchImpl, seen } = fakeNhs();
  const login = await beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl });
  assert.equal(login.needsCode, true);
  const r = await login.submitCode('123456');
  assert.equal(r.ok, true);
  const state = login.session();
  assert.equal(state.csrfToken, 'csrf-1');
  assert.equal(state.patientId, 'patient-1');
  assert.equal(state.nhsNumber, '1234567890');
  assert.match(state.cookie, /NHSO-Session-Id=sid-1/);
  assert.ok(seen.includes('POST https://api.nhsapp.service.nhs.uk/v1/session'));
  await login.close();
});

test('GP uplift reuses the login session and marks the session GP-enabled', async () => {
  const { fetchImpl } = fakeNhs();
  const login = await beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl });
  await login.submitCode('123456');
  const r = await login.gpUplift();
  assert.equal(r.hasGpSession, true);
  assert.equal(login.session().hasGpSession, true);
});

test('registers a passkey with the NHS-confirmed shapes (journey_type, cookie auth)', async () => {
  const base = fakeNhs();
  const captured = {};
  const fetchImpl = async (url, init) => {
    const p = new URL(url).pathname;
    if (p === '/profile/validate-user-credentials') captured.validate = { body: JSON.parse(init.body), headers: new Headers(init.headers) };
    if (p === '/fido2/registration/verify') captured.verify = { body: JSON.parse(init.body), headers: new Headers(init.headers) };
    return base.fetchImpl(url, init);
  };
  const login = await beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl, keepPassword: true });
  await login.submitCode('123456');
  const point = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]);
  const out = await login.addPasskey({ credentialId: Buffer.alloc(32, 1).toString('base64url'), publicKey: point.toString('base64url'), name: 'Example App' });
  assert.equal(captured.verify.body.device_metadata.browser, 'Example App');
  assert.equal(out.rpId, 'login.nhs.uk');
  assert.equal(out.userHandle, 'user-handle-1');
  // Taken from NHS's settings-page code, not guessed.
  assert.equal(captured.validate.body.journey_type, 'passkey-auth-add');
  assert.equal(captured.validate.body.session_id, 'sess-1');
  // Seen live: these calls carry the id_token as the Authorization header.
  assert.equal(captured.validate.headers.get('authorization'), 'id-token-xyz');
  assert.equal(captured.verify.headers.get('authorization'), 'id-token-xyz');
  assert.match(base.seen.join(' '), /POST https:\/\/api\.login\.nhs\.uk\/fido2\/registration\/verify/);
});

test('removePasskey deletes via the fido2 endpoint', async () => {
  const { fetchImpl, seen } = fakeNhs();
  const login = await beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl, keepPassword: true });
  await login.submitCode('123456');
  const r = await login.removePasskey(Buffer.alloc(32, 1).toString('base64url'));
  assert.equal(r, 'removed');
  assert.ok(seen.some(s => s === 'DELETE https://api.login.nhs.uk/fido2/passkey'));
});

test('addPasskey without keepPassword is refused', async () => {
  const { fetchImpl } = fakeNhs();
  const login = await beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl });
  await login.submitCode('123456');
  await assert.rejects(() => login.addPasskey({ credentialId: Buffer.alloc(32, 1).toString('base64url'), publicKey: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]).toString('base64url') }), e => e instanceof LoginError && e.code === 'auth_required');
});

test('rejects a wrong-shaped security code without calling NHS', async () => {
  const { fetchImpl } = fakeNhs();
  const login = await beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl });
  await assert.rejects(() => login.submitCode('12'), e => e instanceof LoginError && e.code === 'otp_invalid');
});

test('reports a human check and does not try to solve it', async () => {
  const { fetchImpl } = fakeNhs({ humanCheckOn: '/login/user-sign-in' });
  await assert.rejects(() => beginLogin({ email: 'a@b.com', password: 'secret' }, { fetchImpl }), e => e instanceof LoginError && e.code === 'human_check');
});

test('rejects bad credentials', async () => {
  const base = fakeNhs();
  const fetchImpl = async (url, init) => {
    if (new URL(url).pathname === '/login/user-sign-in') return reply(401, { error: 'bad' });
    return base.fetchImpl(url, init);
  };
  await assert.rejects(() => beginLogin({ email: 'a@b.com', password: 'wrong' }, { fetchImpl }), e => e instanceof LoginError && e.code === 'invalid_credentials');
});

test('builds a well-formed registration credential from a public key', () => {
  // A valid uncompressed P-256 point: 0x04 then 64 bytes.
  const point = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]);
  const cred = buildRegistrationCredential({
    credentialId: Buffer.alloc(32, 1).toString('base64url'),
    publicKey: point.toString('base64url'),
    rpId: 'login.nhs.uk',
    challenge: Buffer.alloc(16, 9).toString('base64url'),
  });
  assert.equal(cred.type, 'public-key');
  const clientData = JSON.parse(Buffer.from(cred.response.clientDataJSON, 'base64url').toString('utf8'));
  assert.equal(clientData.type, 'webauthn.create');
  assert.equal(clientData.origin, 'https://settings.login.nhs.uk');
  // authData starts with SHA-256(rpId).
  const authData = Buffer.from(cred.response.authenticatorData, 'base64url');
  assert.equal(authData.length >= 37, true);
});

test('invalid public key is refused', () => {
  assert.throws(() => buildRegistrationCredential({ credentialId: Buffer.alloc(32).toString('base64url'), publicKey: Buffer.alloc(10).toString('base64url'), rpId: 'login.nhs.uk', challenge: 'x' }), e => e instanceof LoginError && e.code === 'invalid_passkey');
});

test('names why NHS refused a security code, whatever the status', async () => {
  for (const [reason, code] of [['Invalid OTP', 'otp_invalid'], ['OTP has expired', 'challenge_expired'], ['OTP attempts exceeded', 'otp_attempts_exceeded'], ['something private', 'access_denied']]) {
    const nhs = fakeNhs();
    const fetchImpl = async (url, init) => new URL(url).pathname === '/login/otp' ? reply(403, { error: reason }) : nhs.fetchImpl(url, init);
    const login = await beginLogin({ email: 'a@example.test', password: 'pw' }, { fetchImpl });
    await assert.rejects(login.submitCode('123456'), error => error.code === code && error.status === 403 && !error.message.includes(reason));
  }
});
