// Runs the commands people paste, as they'd run them, on a Mac or Windows computer. This computer
// stands in for GitHub and the app, and fakes/nhs.mjs for NHS.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { codeFor } from '../src/command.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const windows = process.platform === 'win32';
const supported = windows || process.platform === 'darwin';
const key = { credentialId: 'c'.repeat(43), publicKey: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]).toString('base64url'), name: 'Example App' };
const code = codeFor(key.credentialId, key.publicKey).match(/.{4}/g).join('-');

let server, base, received;
before(async () => {
	if (!supported) return;
	const archive = (format) => execFileSync('git', ['archive', `--format=${format}`, '--prefix=nhs-login-main/', 'HEAD'], { cwd: root, maxBuffer: 1e8 });
	const files = { '/main.tar.gz': archive('tar.gz'), '/main.zip': archive('zip') };
	for (const name of ['run-macos.sh', 'run-windows.ps1']) files[`/${name}`] = readFileSync(join(root, name));
	server = createServer(async (req, res) => {
		if (req.method === 'GET') return res.writeHead(files[req.url] ? 200 : 404, { 'Content-Type': 'text/plain' }).end(files[req.url]);
		let body = '';
		for await (const chunk of req) body += chunk;
		received.push(JSON.parse(body));
		res.end(JSON.stringify({ ok: true, ...key }));
	});
	server.listen(0, '127.0.0.1');
	await once(server, 'listening');
	base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server?.close(); server?.closeAllConnections(); });

/** Runs the pasted command and answers each question as it appears. */
async function run({ withNode = true, password = 'hunter2 secret' } = {}) {
	received = [];
	const hasNode = (folder) => ['node', 'node.exe'].some((name) => existsSync(join(folder, name)));
	const pathName = Object.keys(process.env).find((name) => name.toUpperCase() === 'PATH');
	const env = {
		...process.env, NHS_LOGIN_SOURCE: `${base}/main.${windows ? 'zip' : 'tar.gz'}`,
		NODE_OPTIONS: `--import=${new URL('../fakes/nhs.mjs', import.meta.url)}`,
		[pathName]: process.env[pathName].split(delimiter).filter((folder) => withNode || !hasNode(folder)).join(delimiter),
	};
	delete env.NODE_TEST_CONTEXT;
	const command = windows
		? `& ([scriptblock]::Create((irm ${base}/run-windows.ps1))) ${base}/link/${code}`
		: `curl -fsSL ${base}/run-macos.sh | sh -s -- ${base}/link/${code}`;
	// On a Mac, `expect` gives it a real terminal, as the command's own input is the download.
	const child = windows
		? spawn('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', command], { env })
		: spawn('/usr/bin/expect', ['-c', `set timeout 90; spawn sh -c "${command}"
			expect "address: " { send "a@example.com\\r" }
			expect "type): " { send "${password}\\r" }
			expect "sent you: " { send "123456\\r"; expect eof } eof {} timeout { exit 99 }
			exit [lindex [wait] 3]`], { env });
	let output = '';
	const answers = [['address: ', 'a@example.com'], ['type): ', password], ['sent you: ', '123456']];
	const read = (chunk) => {
		output += chunk;
		if (windows && answers.length && output.includes(answers[0][0])) child.stdin.write(`${answers.shift()[1]}\n`);
	};
	child.stdout.on('data', read);
	child.stderr.on('data', read);
	const [exitCode] = await once(child, 'close');
	return { output, exitCode };
}

for (const withNode of [true, false]) {
	test(`the pasted command connects, ${withNode ? 'with' : 'without'} Node.js installed`, { skip: !supported, timeout: 180_000 }, async () => {
		const { output, exitCode } = await run({ withNode });
		assert.match(output, /Connected\. Go back to the app/, output);
		assert.equal(exitCode, 0);
		assert.equal(output.includes('Getting ready'), !withNode);
		assert.ok(!output.includes('hunter2'), 'the password is never shown');
		assert.deepEqual(received.map((body) => body.action), ['start', 'finish']);
		assert.ok(!/hunter2|a@example|123456/.test(JSON.stringify(received)));
	});
}

test('a wrong password is explained, and nothing is connected', { skip: !supported, timeout: 90_000 }, async () => {
	const { output } = await run({ password: 'hunter2 wrong' });
	assert.match(output, /didn't accept that email address and password/, output);
	assert.deepEqual(received.map((body) => body.action), ['start']);
});
