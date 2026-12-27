import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { codeFor, messageFor, readLink, runCommand } from '../src/command.mjs';

const KEY = { credentialId: 'c'.repeat(43), publicKey: 'p'.repeat(87), name: 'Example App' };
const CODE = codeFor(KEY.credentialId, KEY.publicKey);
let said, asked, toApp, nhs;
beforeEach(() => { said = []; asked = []; toApp = []; nhs = []; });

function run({ code = CODE.match(/.{4}/g).join('-').toLowerCase(), key = KEY, finish = async () => ({ ok: true }), login = {}, begin } = {}) {
	return runCommand({
		code, say: (text) => said.push(text),
		ask: async (question, { hidden = false } = {}) => { asked.push({ question, hidden }); return /email/.test(question) ? ' a@example.com ' : /password/.test(question) ? 'secret pass ' : '123456'; },
		host: 'app.example', app: async (body) => { toApp.push(body); return body.action === 'start' ? { ok: true, ...key } : finish(toApp.length); },
		begin: begin ?? (async (credentials, options) => {
			nhs.push(['begin', credentials, options]);
			return {
				needsCode: true,
				submitCode: async (value) => { nhs.push(['code', value]); },
				addPasskey: async (value) => { nhs.push(['add', value]); return { rpId: 'login.nhs.uk', userHandle: 'dXNlcg' }; },
				removePasskey: async (id) => { nhs.push(['remove', id]); return 'removed'; },
				close: async (value) => { nhs.push(['close', value]); },
				...login,
			};
		}),
	});
}

test('logs in, adds the public key, and tells the app nothing about the login', async () => {
	await run();
	assert.deepEqual(nhs, [
		['begin', { email: 'a@example.com', password: 'secret pass ' }, { keepPassword: true }],
		['code', '123456'], ['add', KEY], ['close', { signOut: true }],
	]);
	assert.deepEqual(toApp, [{ action: 'start', code: CODE }, { action: 'finish', code: CODE, userHandle: 'dXNlcg' }]);
	assert.deepEqual(asked.map((a) => a.hidden), [false, true, false]);
	assert.ok(!/secret|a@example|123456/.test(said.join()));
	assert.match(said[0], /^This lets Example App \(app\.example\) sign in/);
});

test('stops before asking for a login if the key was swapped or the code is wrong', async () => {
	await assert.rejects(run({ key: { ...KEY, publicKey: 'q'.repeat(87) } }), /doesn't match your code/);
	for (const code of [undefined, '', 'ABCD', `${CODE}0`, '../../../../etc/pw']) await assert.rejects(run({ code: code ?? '' }), /whole command/);
	await assert.rejects(run({ key: { ...KEY, name: 'Bank\x1b[2K' } }), /usable name/);
	assert.deepEqual([asked, nhs], [[], []]);
});

test('reads the link, and only talks to secure addresses', () => {
	assert.deepEqual(readLink('https://app.example/nhs/ABCD'), { address: 'https://app.example/nhs', host: 'app.example', code: 'ABCD' });
	for (const bad of [undefined, '', 'ABCD', 'http://app.example/nhs/ABCD', 'file:///nhs/ABCD']) assert.throws(() => readLink(bad), /whole command/);
});

test('removes the passkey if the app could not save the connection', async () => {
	await assert.rejects(run({ finish: async () => { throw Object.assign(new Error(), { code: 'link_not_found' }); } }), (error) => /It was undone/.test(messageFor(error)));
	assert.deepEqual(nhs.slice(-2), [['remove', KEY.credentialId], ['close', { signOut: true }]]);
});

test('removes the passkey if NHS stopped answering while adding it, but not after a human check', async () => {
	for (const [code, steps] of [['unavailable', ['remove', 'close']], ['human_check', ['close']]]) {
		nhs = [];
		const failure = Object.assign(new Error(), { code });
		await assert.rejects(run({ login: { addPasskey: async () => { throw failure; } } }), failure);
		assert.deepEqual(nhs.map(([step]) => step).slice(2), steps);
	}
});

test('tries again if the connection drops while finishing', async () => {
	await run({ finish: async (count) => { if (count === 2) throw Object.assign(new Error(), { code: 'app_unreachable' }); return { ok: true }; } });
	assert.deepEqual(toApp.map((b) => b.action), ['start', 'finish', 'finish']);
	assert.ok(!nhs.some(([step]) => step === 'remove'));
});

test('signs out after a wrong code, and explains problems without passing on their text', async () => {
	const wrong = Object.assign(new Error('secret pass'), { code: 'otp_invalid' });
	await assert.rejects(run({ login: { submitCode: async () => { throw wrong; } } }), wrong);
	assert.deepEqual(nhs.at(-1), ['close', { signOut: true }]);
	assert.match(messageFor(wrong), /didn't accept that code/);
	assert.match(messageFor(new Error('secret pass')), /^NHS didn't finish/);
});
