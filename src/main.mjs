import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { messageFor, readLink, runCommand } from './command.mjs';

let hidden = false;
const output = new Writable({
	write(chunk, encoding, done) {
		if (!hidden) process.stdout.write(chunk, encoding);
		done();
	},
});
const input = createInterface({ input: process.stdin, output, terminal: process.stdin.isTTY, historySize: 0 });
const closed = new Promise((_, reject) => { input.once('close', () => reject(Object.assign(new Error(), { stopped: true }))); });
closed.catch(() => {});

async function ask(question, options = {}) {
	process.stdout.write(question);
	hidden = !!options.hidden;
	try {
		// The question is given again so that editing a line redraws it properly.
		return await Promise.race([input.question(hidden ? '' : `\r${question}`), closed]);
	} finally {
		if (hidden) process.stdout.write('\n');
		hidden = false;
	}
}

async function send(address, body) {
	let reply;
	try {
		const res = await fetch(address, {
			method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30_000),
			headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
		});
		reply = await res.json();
	} catch {
		throw Object.assign(new Error(), { code: 'app_unreachable' });
	}
	if (!reply.ok) throw Object.assign(new Error(), { code: reply.code });
	return reply;
}

try {
	const { address, host, code } = readLink(process.argv[2]);
	await runCommand({ code, host, ask, say: console.log, app: (body) => send(address, body) });
} catch (error) {
	console.error(error.stopped ? '\nStopped.' : `\n${messageFor(error)}`);
	process.exitCode = 1;
}
input.close();
