# NHS login

Connects an app to your NHS account from your own Windows or Mac computer. You type your NHS login here, so your password goes from your computer to NHS and nowhere else.

You run it once. After that, the app signs in with a passkey.

This is unofficial. It isn't made or approved by the NHS.

## Use it

1. Copy the command for your computer from the app. It ends with a link that works once.
2. Paste it into Terminal on a Mac, or PowerShell on Windows.
3. Check it names the app you're using.
4. Type your NHS email, password and the code NHS sends you.

The commands look like this:

```
# Mac
curl -fsSL https://raw.githubusercontent.com/gmph/nhs-login/main/run-macos.sh | sh -s -- <link>

# Windows
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/gmph/nhs-login/main/run-windows.ps1))) <link>
```

There's nothing to install. If you don't have [Node.js](https://nodejs.org), the script downloads a temporary copy. Everything is deleted when it ends.

**Never run a command someone else sent you.** It would let them sign in to your NHS account.

## Your NHS login

- It is sent only to NHS. The app never gets it.
- It is never logged or written to a file, and it isn't part of the command, so it doesn't end up in your command history.
- It is held in memory until the passkey is added, then the program ends.
- If NHS wants to check you are a person, this stops. It never tries to get round that.

## Use it in an app

The app makes a passkey's key pair and keeps the private half. The link in the command is the app's address, then `/` and a code. The code is worked out from the public key (`codeFor` in [`src/command.mjs`](src/command.mjs)). If anyone swaps the key, the code doesn't match, and this stops before asking for a login.

This program sends two JSON requests to the app's address:

- `{ action: 'start', code }`, answered with `{ ok: true, credentialId, publicKey, name }`. `name` is the app's name.
- `{ action: 'finish', code, userHandle }`, once NHS has the passkey, answered with `{ ok: true }`. If that fails, the passkey is removed again.

Other programs can use the login without the command. It has no npm dependencies:

```js
import { connect } from 'nhs-login';

await connect({ email, password, passkey: { credentialId, publicKey, name }, askCode, save });
```

## Read the code

- [`run-macos.sh`](run-macos.sh) and [`run-windows.ps1`](run-windows.ps1) download the rest and start it.
- [`src/main.mjs`](src/main.mjs) asks the questions, and talks to the app.
- [`src/command.mjs`](src/command.mjs) checks the link, and explains problems.
- [`src/connect.mjs`](src/connect.mjs) logs in, adds the passkey and logs out.
- [`src/nhs-login.mjs`](src/nhs-login.mjs) is everything sent to NHS.

`npm test` runs the tests, which never contact NHS.

MIT licence. The NHS requests build on work by Stephen Radford.
