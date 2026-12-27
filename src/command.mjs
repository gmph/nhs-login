// What the command does: checks the code, asks for the NHS login, and connects.
import { createHash } from 'node:crypto';
import { connect } from './connect.mjs';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** A fixed problem, with something the person can do about it. */
class CommandError extends Error {}

const MESSAGES = {
	invalid_credentials: "NHS didn't accept that email address and password. Run the command again to retry.",
	otp_invalid: "NHS didn't accept that code. Run the command again to get a new one.",
	challenge_expired: 'That code has expired. Run the command again to get a new one.',
	otp_attempts_exceeded: 'NHS has had too many codes. Wait 15 minutes, then run the command again.',
	otp_requests_exceeded: 'NHS has sent too many codes. Wait 15 minutes, then run the command again.',
	human_check: 'NHS wants to check you are a person, so this stopped. Log in on the NHS website, then try again later.',
	auth_required: "Your NHS login needs a step this can't do. Log in on the NHS website to check, and make sure text message codes are on.",
	network_error: "NHS can't be reached. Check your internet connection, then run the command again.",
	link_not_found: 'That command has expired or was already used. Get a new one in the app.',
	app_unreachable: "The app can't be reached. Check your internet connection, then run the command again.",
};

/** What to tell the person. Never includes an unexpected error's own text. */
export function messageFor(error) {
	if (error instanceof CommandError) return error.message;
	if (error?.code === 'passkey_not_saved') {
		return `The app couldn't save the connection. ${error.removed ? 'It was undone.' : 'Remove the new passkey in your NHS login settings.'} Get a new command there to try again.`;
	}
	return Object.hasOwn(MESSAGES, error?.code) ? MESSAGES[error.code] : "NHS didn't finish connecting. Run the command again to retry.";
}

/** The code for a key: 80 bits of its hash, so nobody can put another key behind the same code. */
export function codeFor(credentialId, publicKey) {
	const hash = createHash('sha256').update(`${credentialId}.${publicKey}`).digest().subarray(0, 10);
	const bits = [...hash].map((byte) => byte.toString(2).padStart(8, '0')).join('');
	return bits.match(/.{5}/g).map((five) => ALPHABET[parseInt(five, 2)]).join('');
}

/** Splits the link in the command into the app's address and the code at its end. */
export function readLink(link = '') {
	const [, address, code] = /^(.+)\/([^/]+)$/.exec(link) ?? [];
	const url = URL.canParse(address) ? new URL(address) : null;
	if (url?.protocol !== 'https:' && url?.hostname !== '127.0.0.1') throw new CommandError('Copy the whole command from the app, including the link at the end.');
	return { address, host: url.host, code };
}

/**
 * @param {{code?: string, ask: (question: string, options?: {hidden?: boolean}) => Promise<string>,
 *   say: (text: string) => void, app: (body: object) => Promise<any>, host?: string, begin?: Function}} input
 *   `app` sends a request to the app, at `host`. It is never sent the NHS login.
 */
export async function runCommand({ code: typed = '', ask, say, app, host, begin }) {
	const code = typed.toUpperCase().replaceAll('-', '');
	if (!/^[0-9A-Z]{16}$/.test(code)) throw new CommandError('Copy the whole command from the app, including the code at the end.');
	const { credentialId, publicKey, name } = await app({ action: 'start', code });
	if (codeFor(String(credentialId), String(publicKey)) !== code) {
		throw new CommandError("The app sent a key that doesn't match your code, so this stopped. Your NHS login wasn't asked for.");
	}

	// Shown in the terminal and in NHS login settings, so only plain names are allowed.
	if (!/^[\p{L}\p{N}][\p{L}\p{N} .&'-]{0,39}$/u.test(name)) throw new CommandError("The app didn't give a usable name, so this stopped. Your NHS login wasn't asked for.");

	say(`This lets ${name} (${host}) sign in to your NHS account.`);
	say('Only carry on if you just got this command from your own account there.');
	say('Your NHS login goes straight to NHS and is not saved.\n');
	const email = (await ask('NHS email address: ')).trim();
	const password = await ask('NHS password (hidden as you type): ', { hidden: true });
	say('Logging in...');
	await connect({
		email, password, passkey: { credentialId, publicKey, name }, begin,
		askCode: async () => (await ask('Security code NHS sent you: ')).trim(),
		save: ({ userHandle }) => finish(app, { action: 'finish', code, userHandle }),
	});
	say('\nConnected. Go back to the app to carry on.');
}

/** Asking twice is safe, so a dropped connection is tried again. */
async function finish(app, body) {
	for (let attempt = 1; ; attempt++) {
		try {
			return await app(body);
		} catch (error) {
			if (error.code !== 'app_unreachable' || attempt === 3) throw error;
			await new Promise((resolve) => setTimeout(resolve, attempt * 1000));
		}
	}
}
