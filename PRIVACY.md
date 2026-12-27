# Cryptarch browser extension privacy policy

Cryptarch is an independent password manager. Its browser extension works with the Cryptarch desktop app and the Bitwarden-compatible server you choose.

## What the extension reads and why

- On HTTP and HTTPS pages, Cryptarch reads website and frame URLs, form structure, labels and relevant field values to match vault items, identify fields and fill forms. It detects interactions such as focusing a field, pressing Enter, clicking a sign-in button and submitting a form to provide suggestions and save prompts.
- When it detects a login submission, the extension can send the URL, username, password and related fields to the paired desktop app on your device to check for a new or changed login. This check happens before you decide whether to save. You can exclude sites from save prompts.
- Depending on the features you use, Cryptarch handles account identifiers, names, addresses, email aliases, phone numbers, payment card details, passwords, one-time codes, passkey requests, vault searches, notes and other vault items. It uses these to unlock, search, organize, generate, save, share and fill vault data.
- If you grant the optional privacy permission, Cryptarch can read and change Chrome's password-saving setting to prevent duplicate prompts.

## Where information goes

The extension exchanges data with the paired desktop app through the browser's native messaging interface. The app handles vault access and syncs encrypted vault items with your chosen server. That service handles account and authentication data under its own privacy practices. Data filled into a webpage becomes accessible to that page. Copied values go to your system clipboard. If you create a share link, people with the link and any required access credentials can view the shared information.

When website icons are enabled, the desktop app may send site domains to your server or Bitwarden's icon service and may contact the website directly if an icon is missing. These services can see your IP address when contacted. Turn off **Show website icons** in desktop settings to disable these lookups.

Cryptarch does not sell user data or use it for advertising, credit decisions or unrelated analytics. Its use and transfer of information from Chrome APIs follows the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data), including the Limited Use requirements.

## Storage and deletion

The browser profile stores a pairing token, preferences, site rules, preferred item identifiers, field mappings, alias settings and saved searches until changed or cleared. Session storage can hold recent searches, list positions and undo references. Pending login suggestions are held temporarily in memory. Removing the extension clears its browser storage.

Removing the extension does not delete your desktop or server vault. Manage items, generated password history and share links in Cryptarch. Empty Trash to permanently remove deleted items from the active vault. Your server provider controls server backup and retention practices.

For privacy questions, use the [Cryptarch issue tracker](https://github.com/gwimbly03/Cryptarch/issues). Issues are public. Never post credentials, vault contents or other private information.
