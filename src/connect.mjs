// Connects an app to an NHS account: logs in, adds the app's passkey, and logs out. Every way of
// running this uses these same steps, whether the login is typed in a terminal or comes from
// somewhere else.
import { beginLogin } from './nhs-login.mjs';

export { beginLogin, LoginError } from './nhs-login.mjs';

/** The passkey was added, but couldn't be saved. `removed` says if NHS has deleted it again. */
export class NotSavedError extends Error {
	constructor(removed, cause) {
		super('The passkey could not be saved.', { cause });
		this.code = 'passkey_not_saved';
		this.removed = removed;
	}
}

/**
 * @param {{
 *   email: string, password: string,
 *   passkey: {credentialId: string, publicKey: string, name: string},
 *   askCode: () => Promise<string>,
 *   save: (added: {credentialId: string, rpId: string, userHandle: string | null}) => Promise<unknown>,
 *   begin?: typeof beginLogin,
 * }} input `passkey.name` is the app's name, shown in the person's NHS login settings. `askCode`
 * gets the code NHS sent. `save` must fail if the passkey wasn't saved, so that NHS isn't left with
 * one nobody can use.
 */
export async function connect({ email, password, passkey, askCode, save, begin = beginLogin }) {
	const login = await begin({ email, password }, { keepPassword: true });
	try {
		if (login.needsCode) await login.submitCode(await askCode());
		const { rpId, userHandle } = await login.addPasskey(passkey).catch(async (error) => {
			// NHS may have added it, even if its answer was lost. After a human check, only sign out.
			if (error.code !== 'human_check') await login.removePasskey(passkey.credentialId);
			throw error;
		});
		const added = { credentialId: passkey.credentialId, rpId, userHandle };
		try {
			await save(added);
		} catch (error) {
			throw new NotSavedError(await login.removePasskey(passkey.credentialId) === 'removed', error);
		}
		return added;
	} finally {
		await login.close({ signOut: true });
	}
}
