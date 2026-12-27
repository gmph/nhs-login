// Loaded before the program in tests: answers as NHS would, so nothing reaches the real one.
const real = globalThis.fetch;
const answer = (body, headers = {}) => new Response(JSON.stringify(body), { headers });

globalThis.fetch = async (address, options = {}) => {
	const url = new URL(address);
	if (url.hostname === '127.0.0.1') return real(address, options);
	if (!url.hostname.endsWith('.nhs.uk')) throw new Error(`Unexpected address: ${url.hostname}`);
	const body = options.body ? JSON.parse(options.body) : {};
	switch (url.pathname) {
		case '/authorize': return answer({}, { 'set-cookie': `nhs-authorization-cookie=${encodeURIComponent(JSON.stringify({ ...Object.fromEntries(url.searchParams), session_id: 's' }))}; Domain=login.nhs.uk` });
		case '/login/user-sign-in':
			if (body.email !== 'a@example.com' || body.password !== 'hunter2 secret') return new Response('{}', { status: 401 });
			return answer({ authentication_state: 'VERIFIED' });
		case '/login/otp': return body.otp_code === '123456' ? answer({ id_token: 'i' }) : new Response('{"error":"Invalid OTP"}', { status: 403 });
		case '/authcode': return answer({ Location: `https://www.nhsapp.service.nhs.uk/auth-return?code=c&state=${body.state}` });
		case '/v1/session': return answer({ token: 't', patientSessionId: 'p' });
		case '/fido2/registration/options': return answer({ transaction_id: 't', registration_options: { challenge: 'Y2g', rp: { id: 'login.nhs.uk' }, user: { id: 'dXNlcg' } } });
		case '/fido2/registration/verify': return answer({ verified: true });
		default: return answer({});
	}
};
