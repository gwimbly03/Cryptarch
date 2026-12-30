# Cryptarch

A fast, native desktop client for Bitwarden accounts and self-hosted
Bitwarden-compatible servers, written in Rust. One small program, no browser engine.
Runs on Windows and Linux.

- Shows passwords saved on other devices right away
- Fuzzy search over names, usernames, websites, folders and visible custom fields
- Several accounts, on the same or different servers, with a switcher
- Browser extension that fills in logins and saves new ones
- Website icons on every login
- Passkeys: save them and sign in with them in the browser
- Folders and organizations' shared folders in one tree
- Password generator, revisions, and a check for weak, reused and leaked passwords
- Secure links for sharing with people outside your vault
- SSH agent, tray icon and a quick search shortcut
- Dark and light themes, or the colors of your Linux desktop shell, GTK or Qt

This is an unofficial client. It is not made or endorsed by Bitwarden.

## Run it

**Windows (64-bit)** — Run `Cryptarch-Setup.exe` and approve the administrator
prompt. Setup installs to `C:\Program Files\Cryptarch` for all users, adds a Start
menu entry and offers a desktop shortcut. Quit Cryptarch before upgrading or
removing it through **Settings → Apps → Installed apps**. Removal leaves each
user's vault and settings intact. If switching from the portable version, repeat
browser setup and re-enable startup if needed.

For portable use, run `Cryptarch.exe` directly. Windows may show a SmartScreen
warning because the executables do not have an Authenticode signature.

**Linux:** unpack `cryptarch-linux-x86_64.tar.gz` and run `./install.sh`, or just run
`./cryptarch`. No root needed. It works with glibc 2.31 or newer (Ubuntu 20.04, Debian 11
and later). `./install.sh --remove` takes it out again.

Closing the window leaves the app running for the browser, the shortcut and SSH keys.
Choose **Quit Cryptarch** in Settings or quit from the tray. Settings can also start it when
you sign in. Starting it again opens the copy that is already running.

### Install on NixOS with flakes

Use the flake on x86_64 or aarch64 Linux. To try Cryptarch without installing it,
run `nix run github:gwimbly03/Cryptarch` or, from a local checkout, `nix run path:.`.

For a system-wide install, edit your existing NixOS `flake.nix`. Add the
`cryptarch` input, include it in the arguments to `outputs`, and add the
inline module below to your host's `modules` list. Keep your existing inputs,
host name, system, and modules. This example uses a host named `my-host`.

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.cryptarch.url = "github:gwimbly03/Cryptarch";

  outputs = { nixpkgs, cryptarch, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        ({ pkgs, ... }: {
          environment.systemPackages = [
            cryptarch.packages.${pkgs.stdenv.hostPlatform.system}.default
          ];
        })
      ];
    };
  };
}
```

From the directory containing your NixOS flake, replace `my-host` with your
configuration name and rebuild.

```sh
sudo nixos-rebuild switch --flake .#my-host
```

Open **Cryptarch** from the application menu or run `cryptarch`. To find the
bundled browser extension, print its directory with the following command.

```sh
dirname "$(readlink -f /run/current-system/sw/bin/cryptarch)" | sed 's|/bin$|/share/cryptarch/extension|'
```

To update, run `nix flake update cryptarch` in the same directory and repeat
the rebuild. Choose **Quit Cryptarch** in Settings and reopen it to start the
new version.

For a local checkout, set `inputs.cryptarch.url = "path:/absolute/path/to/Cryptarch";`.
For Home Manager, use the same package expression in `home.packages` with
`cryptarch` in scope. Without flakes, run `nix-build` from the checkout or use
`pkgs.callPackage /path/to/Cryptarch/nix/package.nix { }` in your configuration.
Run `nix develop` from the checkout for a development shell.

## How changes show up right away

- The app keeps a connection open to the server's notification service. When any
  device saves an item, the server says which one, and the app fetches and shows it.
- After any dropped connection it reconnects and syncs, so nothing is missed.
- If a server has live updates switched off, it checks every 20 seconds and
  whenever you switch back to the window.

## Updates

Open **Settings → General → Check for updates** to check GitHub once.
On Nix and development builds, checks are manual. Use your package manager
or rebuild Cryptarch to install a newer version.

On Windows, and on Linux after `install.sh`, Cryptarch asks GitHub every few hours whether
there is a new version. If so, an update button appears above the icons at the bottom left.
For a Program Files installation, choose **Update & restart**. Cryptarch verifies
the installer against the signed release manifest, then asks Windows for administrator
approval. Setup runs silently. Cryptarch checks the installed executable and restarts
under your normal account. If you decline, you can retry later. For installations
of 0.12.3, quit the app and run the new installer manually once.

For a portable copy or Linux,
click the button to download, and again to restart into the new version. You can also check, or turn
this off, in Settings. Nothing about your vault is sent.

Updates are signed, and Cryptarch refuses one that isn't signed with its maker's key. On
Windows the browser extension's folder is not updated; replace its files from
`cryptarch-chrome.zip` yourself.

## Keys

| Key | Action |
| --- | --- |
| Type | Search |
| Up, Down | Move through the list |
| Enter, Ctrl+P | Copy password |
| Ctrl+U | Copy username |
| Ctrl+T | Copy one-time code |
| Ctrl+N | New login |
| Ctrl+S | Save |
| Ctrl+F | Go to search |
| Ctrl+L | Lock |
| Esc | Clear search or close |

## Several accounts

The box below the row of icons at the bottom left shows the account you are in. Open it to
switch or to add another one. The lock screen lists the other accounts too.

- An account you have unlocked stays unlocked when you switch, so going back needs no
  password. Locking, by hand or after a while without input, locks all of them.
- The browser extension, quick search and SSH keys use the account on screen.
- Accounts in the background don't get live updates. They catch up when you return.
- **Sign out** removes only the account on screen from this computer.

## Keeping it tidy

Ctrl+click items in the list to choose several, or Shift+click for everything in between.
Then move them to one of your folders or to the trash together.

Right-click one of your own folders to rename it, move it into another, or delete it.
Folders inside it come along when it moves. Deleting a folder keeps its items.

## Files

Open an item in the app and choose **Add a file** (up to 100 MB). **Save** decrypts a file
and puts it where you choose. Files are encrypted on your computer, names included. On
bitwarden.com they need a paid plan. The extension lists them but opens the app for them.

## Backup

**Back up vault** in **Settings → Security** writes one file, encrypted with a password you choose. It is
Bitwarden's password-protected export, so you can import it in Bitwarden's web vault or apps,
on any server. Cryptarch reads it back after writing to be sure that it opens.

- It holds your items and folders, and shared items if you ask for them. The trash and files
  on items aren't in it.
- Without its password nobody can open it, so don't keep that only in the vault.
- An organization can turn exports off for its members. Cryptarch follows that.

## Organizations' folders

Shared folders (Bitwarden also calls them collections) change for everyone who uses them, so
only what you're allowed to do is offered, and the server has the last word.

- **New shared folder**: right-click the organization, or choose it under **Belongs to** in a
  new folder. It is for you alone at first, or for the same people as the folder it is in.
  Give others access in Bitwarden's web vault.
- **Rename or move**: right-click the folder. Folders inside it move along. Who can use it
  stays the same: Cryptarch reads the full list first and changes nothing if it can't.
- **Delete folder**: you type its name to confirm. Items that are in no other folder aren't
  deleted, but only the organization's owners and admins can reach them afterwards.
- **Change shared folders** on an item picks which of the organization's folders it is in.

To give one of your own items to an organization, edit it and pick the organization under **Vault**,
then a folder. Bitwarden can't move it back out afterwards.

Not here: giving people access, and changing the shared folders of several items at once.

## Adding things

**New** adds a login, card, identity, secure note, SSH key or folder. It goes into the folder
you clicked last in the tree; the menu says which. Right-clicking a folder opens the same menu
for that folder. The **+** in the extension does the same.

- Organizations' shared folders work too, if you may add items there. An item in an
  organization can't be moved out of it afterwards.
- **Vault** picks your own vault or an organization, and **Folder** where in it. An item in an
  organization is always in one of its folders.
- A folder can go inside another one.
- For an SSH key, leave the key empty to make a new Ed25519 one, or paste a private key
  without a passphrase.

## Browser extension

In **More**, choose **Make Cryptarch the default password manager** to turn off
the browser’s built-in password save prompts for this profile. Allow the requested
privacy permission. Uncheck it to restore the browser’s preference. Existing
passwords stay in the browser. Automatic filling has its own switch.

Hover over a login to copy its username (person icon) or password (key icon).
When editing a login, use **Add website** for each additional address.

Works in Chrome, Brave, Edge and other Chromium browsers, and in Firefox 140 or newer.

1. In Cryptarch, open **Settings → Connections** and choose **Set up** under Browser extension.
2. In the browser, open the extensions page (`brave://extensions`,
   `chrome://extensions` or `edge://extensions`) and turn on **Developer mode**.
3. Choose **Load unpacked** and pick the `extension` folder. On Windows, unzip
   `cryptarch-chrome.zip` from the release somewhere it can stay, and pick the folder
   that has `manifest.json` in it. After `install.sh` on Linux it is
   `~/.local/share/cryptarch-extension`.
4. Click the Cryptarch icon, choose **Connect**, and choose **Allow** in the app if
   both show the same code.

On Linux, start each Chromium browser once before choosing **Set up**. Cryptarch
looks for profiles in browser or vendor/browser folders under `$XDG_CONFIG_HOME`
(default `~/.config`). Repeat setup after adding a browser, then restart it.
Custom data directories outside this location and sandboxed browsers may need
manual configuration. The browser must support native messaging.

In Firefox, do step 1 and then add `cryptarch-firefox.xpi`, made by
`python tools/firefox.py` or by the build on GitHub:

- To try it: open `about:debugging`, choose **This Firefox**, then **Load Temporary Add-on**.
  It is gone after Firefox restarts.
- To keep it: Firefox only keeps add-ons signed by Mozilla. Upload the file at
  [addons.mozilla.org](https://addons.mozilla.org/developers/) as an unlisted add-on, which
  is free, and install the signed file you get back.

The browser starts a second copy of `cryptarch`, without a window, to reach the app; it is
normal to see it running. If you move the folder, start Cryptarch once so browsers find it
again, and repeat step 3. After an update, the extension restarts
itself the first time you open it. Pages that are already open get the new version too.

The extension's window (Alt+Shift+F) can search, show, copy, add, edit, delete and
fill in anything in the vault, generate passwords and check vault health.
It can also unlock Cryptarch and switch accounts, and it
starts the app in the background when it isn't running. Site preferences stay in the browser.

### Organizing a vault in the extension

- Choose **Duplicate logins** in the vault list to find candidates with the same
  username and host. **Compare** lets you choose which name and folder to keep.
  Merging personal logins requires identical website rules, usernames, passwords
  and one-time codes. It combines notes and favorites. It skips merging when
  the second entry has files, history, passkeys or custom fields. The second
  entry goes to Trash after the first has been saved.
- **More → Smart folders** saves a named search inside a chosen list or folder.
  Results update as the vault changes. Smart folder names and queries live in
  this browser profile. Removing a smart folder leaves vault items untouched.
- **More → Select items** lets you move up to 100 editable items to a personal
  folder, change their favorite status or send them to Trash. Select all applies
  to displayed results. The extension saves each change separately.
- **More → Undo last change** reverses the latest supported extension edit,
  move, deletion, merge or batch while the vault remains unlocked. It stops
  if a saved version has changed. Earlier versions stay in desktop memory.
- **More → Extension settings → Remember search and scroll** starts off.
  Enabling it remembers the current list, search text and scroll position for
  each vault and site during the browser session. Switching it off removes
  these positions and queries immediately. Intentionally saved smart folders
  remain available.

### Filling individual fields

- The lock button on a focused field opens or closes suggestions. The eye
  button can reveal a password until the field loses focus. Turn off inline
  buttons in **More → Extension settings**.
- Right-click an editable field and use Cryptarch to fill a username, password
  or one-time code. **Remember this field as** assigns a role on that page.
  Use **Forget this field** to remove the mapping.
- Drag a matching login's username or password from the extension onto an
  HTTPS field. Passwords require a masked input. Drag data contains a single-use
  handle valid for 15 seconds on the originating tab and site.
- **Generator → Remember settings for this site** stores a separate password
  recipe for that origin. Enable it before changing the options. The inline
  generator uses the same recipe.
- Under **More → Extension settings**, configure a mailbox with plus addressing
  or a catch-all domain that already forwards your mail. Then right-click an
  HTTPS email field and choose **Create email alias**. Plus tags expose the base
  address. Test delivery with your provider before relying on an alias for
  account recovery. Cryptarch does not provision or manage a forwarding service.
- **Extension settings** also lets you forget the preferred login for a site
  and review, add or remove **Never save** exclusions. These preferences,
  alias configuration and field mappings are browser-local.

### On web pages

- Click a login box, or press Down in it, to see the logins for that site. Type to
  narrow the list, step through it with Tab, go back with Ctrl+P or Shift+Tab, and press
  Enter to fill in the highlighted login. Down and Up work too. Esc closes the list.
- On an HTTPS checkout page, click the card number box and choose a saved card.
  Cryptarch fills the number, cardholder, expiry and security code where available.
  Check the site before choosing a card.
- For embedded checkout fields, open **Autofill** in the extension. Check the
  receiving site and listed fields, then select a card under that site. Each
  payment provider needs a separate selection. Rescan if the form changes.
- **Autofill** also explains skipped fields, including read-only inputs,
  missing identity details and unmatched dropdowns. The scan does not collect
  field values.
- Click a contact or address field on an HTTPS form to choose an identity.
  Other populated fields are preserved. Billing and shipping sections marked
  by the page are filled separately. Government IDs are excluded.
- After a failed registration, click the new password field and choose
  **Reuse last generated password** on the same HTTPS host. For older entries
  or nonstandard ports, open **Generator → History** or use the recovery button
  in **Autofill**.
- A site with one saved login is filled when the page loads. With several, the one
  you picked last is used.
- Extra boxes, such as an account ID for IAM users, are filled from the login's custom
  fields. A field goes into the box with the same or a similar name. Add one with
  **Add account ID** when editing, or type it once when signing in and save it.
- One-time codes are filled in too. Few sites mark the box for them, so it goes by the words
  around it. Codes sent by text or email aren't in your vault, so those boxes are left alone.
- After you sign in with a new or changed password, it offers to save it.
- On forms that make an account or set a password, clicking the password box offers a generated
  one, and nothing is filled in by itself. If it takes a sign-in for one of those, choose
  **Sign in instead**.
- It never submits a form. Logins and identities stay out of frames from other
  sites. Logins saved as `https` are never filled on insecure pages.
- Filling a login on a site it isn't saved for needs a second confirmation.

**Share link** on a login makes a link that works for a day and copies it. The link icon at the
top has more options. The generator keeps a **History** of the last 50 passwords you copied or
used on a site, encrypted, on this computer only.

What the browser can reach:

- An approved browser has access to the whole vault while the app is unlocked.
  The extension stores no logins.
- It can unlock the app: your master password then goes from the extension's window to the
  app, and isn't kept in the browser. To only ever type it in the app, turn off **Let
  connected browsers unlock Cryptarch** in Settings.
- Items that ask for the master password again stay in the app.
- A page can read whatever is filled into it. If you'd rather choose each time, turn
  off "Fill in logins automatically" under More.
- **More** also lets you override that setting for the current host and port.
  **Always fill** enables automatic matching logins. **Ask first** waits for a
  selection. **Never fill** blocks automatic and manual form fills, including
  cards and identities. Use **Use global setting** to remove an override.
  Reload the page to retry automatic filling. Saving has a separate setting.
- Cryptarch compares domains locally and warns about common spelling changes,
  similar-looking characters and deceptive subdomains. A warning never counts
  as a website match. Check the address even when no warning appears.

## Passkeys

With the extension connected, sites can save passkeys in Cryptarch and sign you in with
them. They are stored in your logins the way Bitwarden does it, so they also work in
Bitwarden's own apps, and passkeys made there work here.

- When a site asks, the app opens and shows which site and account it is. Nothing is
  signed until you say yes. **Use another device** hands over to the browser, for Windows
  Hello, a phone or a security key.
- Passkeys also show in the list under a login box, on sites that support it.
- The private key stays in the app. The app checks the site's address itself, so a
  look-alike site can't use a passkey made for the real one.
- Some sites ask for proof that it's you. Then you type your master password, unless you
  did so in the last 10 minutes.
- Only ES256 passkeys, which nearly all sites use. Sites that accept only certain brands
  of authenticator won't take them.
- Turn this off under **Use passkeys in connected browsers** in Settings.

## Quick search

Press Ctrl+Alt+Space anywhere, type, and press Enter to copy the password. Settings has
other shortcuts. On Wayland, programs can't claim shortcuts themselves: add one for
`cryptarch --quick` in your desktop's keyboard settings.

## Folders

The left side is one tree: your vault, then each organization with its shared folders
(collections), with logins inside. Click a folder to open or close it. The menu at the
top narrows the tree to favorites, one organization, a kind of item and so on.
By default, a sidebar of categories appears beside the tree. To hide it, choose
**Settings → Appearance → Folders only**. In the
extension, choose **Folders** in the menu. Moving items between an organization's folders
has to be done in Bitwarden for now.

## Website icons

Items show the icon of their first website. An item without one shows the icon of a
service its name mentions, such as "Office 365" or "Cisco". Everything else shows a letter.

Icons come from your own Bitwarden server (or Bitwarden's icon service, for accounts
there), as in the official apps, so that server learns which sites are in your vault. If
it has none, Cryptarch opens the website's home page once to look for its icon.
Addresses inside a private network are never used for this. Copies on disk are encrypted. Turn
this off under **Show website icons** in Settings.

## Theme

**Settings → Appearance** has light, dark and system modes, plus color previews
for Catppuccin Mocha and Latte, Tokyo Night, Gruvbox, Dracula, Cyberpunk, Nord,
Rosé Pine, Solarized Light and One Dark. The extension
follows the app.

On Linux, choose **Match GTK** to follow named hex colors in GTK 4 or GTK 3
`gtk.css`, or **Match Qt** to use qt6ct or qt5ct color schemes, user Kvantum
themes selected there, or KDE colors from `kdeglobals`. Cryptarch checks for
changes while the option is selected. If it cannot read a palette, it follows
your computer’s light or dark mode. These options change colors only.

On Linux with the [Serpantinum](https://github.com/ilyamiro/serpantinum) shell, Cryptarch
uses the shell's colors by default ("Shell"), whether they come from the wallpaper
or a preset, and changes along with them. It reads `~/.local/state/serpantinum/qs_colors.json`
(or `QS_COLORS_JSON`, `QS_STATE_DIR` and `XDG_STATE_HOME`, as the shell does). Colors that
would be hard to read are adjusted a little. Without the shell it matches your computer.

## Sharing with people outside your vault

Open a login and click the link icon, in the app or the extension, or use **Shared
links** for text and files up to 100 MB. The other person opens the link in a browser;
they don't need an account. This uses Bitwarden Send, so links also show up in
Bitwarden's own apps.

- Content is encrypted on your computer. The key is in the part of the link after `#`,
  which browsers don't send to the server, so treat the whole link as a secret.
- The page shows your account's email address, so people know who sent it. You can hide
  it, but Bitwarden then warns them that the sender is hidden.
- Links stop working after the time you choose, and you can end them at any moment.
- The pencil under **Shared links** changes a link you already sent: its text, name, end,
  limit or who can open it. You can also pause it. The link itself stays the same. A file
  can't be swapped for another.
  They can also have a limit on opens, a password, or a list of allowed email addresses.
- Someone who has opened a link can keep a copy. Change shared passwords afterwards.
- On bitwarden.com, sharing files needs a paid plan, and other options may too.
  Your organization can turn sharing off. The app shows the server's reason.

## Password generator

- **Random:** letters, digits and symbols, without look-alikes such as l and 1.
- **Words:** several dictionary words, the idea from https://xkcd.com/936/
- **Memorable:** made-up words you can say out loud.

## Password revisions

Every login has a **Revisions** button with its earlier passwords and when each was
replaced. You can show, copy or restore them. Bitwarden keeps the last 5 passwords; it
doesn't keep earlier usernames, notes or other fields.

## Vault health

Open **Vault health** in the app or the extension to see weak, reused and
leaked passwords, plus expired items and those expiring in the next 30 days.
Counts can overlap. Archived and trashed items are excluded. Cards expire at
the end of their expiry month. For other credentials, add a custom field
named **Expires** with a date such as `2027-09-30`. Dates use UTC.


Weak and reused passwords are found on your computer. **Check for leaks** also asks Have
I Been Pwned. It sends only the first 5 characters of each password's SHA-1 hash, which
match hundreds of other passwords, and compares the answers locally.

## SSH keys

Turn on "Let ssh and git use the SSH keys in my vault" in Settings. Private keys never
leave the app, and it asks before each use unless you say otherwise. RSA, Ed25519 and
ECDSA keys work.

- **Windows:** first turn off the "OpenSSH Authentication Agent" service, which uses the
  same address. Git needs to use Windows' own ssh:
  `git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe`
- **Linux:** add the `SSH_AUTH_SOCK` line that Settings shows to your shell profile.

## Search

Type any part of an item's name, username, website, folder, contact details or
visible custom fields, in any order. Letters can be skipped: `jsmith` finds
`john.smith`. If nothing matches, one typo per word is forgiven.

## Security

- Your master password never leaves the computer and is never written to disk.
- The local copy of the vault stays encrypted. It is in `%LOCALAPPDATA%\Cryptarch`
  on Windows and `~/.local/share/Cryptarch` on Linux.
- Passwords, notes and hidden fields are decrypted only when you open or copy an
  item, so search doesn't look inside them.
- Cryptarch clears passwords and all card fields copied with its copy buttons
  after 30 seconds by default, or sooner on lock. It checks that the clipboard
  still contains the copied text first. **Never** disables timed clearing.
  On Windows it requests exclusion from clipboard history.
- All accounts lock after 15 minutes without input. Both times are in Settings.
- The code has not had an independent security review.

Cryptarch can open Bitwarden v2 accounts and read and write whole-item
encrypted blobs for logins, secure notes, cards, identities and SSH keys.
It verifies the signed account keys and security state on sync. Items with
unknown envelope versions stay unavailable for editing.

## Not supported

- Unlocking Cryptarch itself with a passkey, Duo or single sign-on. Authenticator, email and
  YubiKey codes work.
- Migrating an account to v2 or upgrading its security state.
- Deleting permanently, importing.
- Replacing the key in an SSH key item. Add a new one instead.

## Build it

Install Rust from https://rustup.rs, then:

    cargo build --release

The program is `cryptarch` in `target/release`. On Linux this also
needs `pkg-config` and the OpenSSL headers (`libssl-dev` or `openssl-devel`).

A Linux build that runs on other distributions, with
[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild):

    cargo zigbuild --release --bins --features vendored-openssl --target x86_64-unknown-linux-gnu.2.31

Built programs are left out of git by `.gitignore`.

## Try it without an account

    cargo run --example mock_server

Sign in with the server, email and password it prints. Opening
http://127.0.0.1:8087/demo/add acts as another device saving a login, and
http://127.0.0.1:8087/demo/login is a page for trying the extension.

## Tests

    cargo test

Organization keys use the `rsa` crate, which has a known timing issue
(RUSTSEC-2023-0071). It matters for services that decrypt on request for
strangers; this app only decrypts locally.

## Releases

To build the Windows installer locally with NSIS 3, put the matching Windows
x64 executable in `dist/Cryptarch.exe`, then run this from PowerShell with
`makensis` on PATH:

    makensis "/DVERSION=$(python tools/version.py)" windows/setup.nsi

The output is `dist/Cryptarch-Setup.exe`. Both setup and uninstall accept `/S`
for silent operation from an elevated shell.

GitHub tests every push on Windows and Linux, unless it only changes Markdown files. It packs
the programs when the version has no release yet, or when you start the workflow by hand under
**Actions**; they are at the bottom of the run's page. To release a version, raise the number and get the change
onto `main`:

    python tools/version.py 0.11.0
    git commit -am "Version 0.11.0"
    git push

Once everything passes on `main`, it adds the tag `v0.11.0` and publishes the packages under
**Releases**. A push without a new number is only tested.

### Chrome Web Store publishing

Each new GitHub release can submit its Chrome ZIP to the existing
[Cryptarch listing](https://chromewebstore.google.com/detail/oabflpgdoejckakkdhihmnibgccieeco).
Google publishes it after review. The workflow removes the unpacked build's
manifest key in memory and leaves the GitHub download unchanged.

#### One-time setup for gwimbly03/Cryptarch

1. Choose a new Google Cloud project in [Cloud Shell](https://shell.cloud.google.com/).
   Review [the setup script](tools/setup-chrome.sh), then run the following with your project ID.
   It creates a dedicated service account and limits GitHub's short-lived access
   to the Chrome workflow on this repository's main branch.

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/gwimbly03/Cryptarch/main/tools/setup-chrome.sh
   bash setup-chrome.sh YOUR_PROJECT_ID
   ```

2. In the [Web Store dashboard](https://chrome.google.com/webstore/devconsole/),
   select the publisher that owns Cryptarch. Under **Publisher → Settings**,
   copy the publisher ID and link the printed service account email for API access.
3. In [GitHub Actions variables](https://github.com/gwimbly03/Cryptarch/settings/variables/actions),
   create `CWS_SERVICE_ACCOUNT` and `CWS_PROVIDER` using the printed values.
   Set `CWS_PUBLISHER_ID` last to enable automatic submission. These are identifiers.
   No Google private key or refresh token is needed.

For an existing release, check that its version is newer than the store version
and no review is pending. In [Chrome Web Store Actions](https://github.com/gwimbly03/Cryptarch/actions/workflows/chrome.yml),
choose **Run workflow** on **main** to submit the latest GitHub release.
This sends a real submission. If a run fails, check the dashboard before retrying.
Removing `CWS_PUBLISHER_ID` pauses automatic submissions.

### Desktop update signing

For the app to offer releases as updates, they have to be signed. Set that up once with
`python tools/update.py key`, which says what to do with the key. The release job signs every
release from then on. Copies of the app from before that have to be updated by hand.

## Layout

| File | Purpose |
| --- | --- |
| `src/ui.rs` | The window |
| `src/engine.rs` | Session, sync, locking |
| `src/remote.rs` | What the extension can ask for |
| `src/passkey.rs`, `src/passkey_flow.rs` | Passkeys: signing, and asking the user |
| `src/icons.rs` | Website icons |
| `src/palette.rs` | Colors: dark, light, or from the desktop shell |
| `src/platform.rs` | Tray, shortcut, starting at sign-in |
| `src/send.rs` | Shared links |
| `src/attach.rs` | Files on items |
| `src/backup.rs` | Encrypted backups |
| `src/shared.rs` | Organizations' folders |
| `src/made.rs` | Generator history |
| `src/health.rs` | Password health and expiration dates |
| `src/agent.rs` | SSH agent |
| `flake.nix`, `nix/` | Nix package |
| `linux/` | Linux installer and menu entry |
| `src/search.rs` | Fuzzy search |
| `src/bridge.rs`, `src/relay.rs` | Browser link: the app's side, and the browser's |
| `src/update.rs`, `tools/update.py`, `assets/update.pub` | Updates, and signing them |
| `extension/`, `tools/firefox.py` | Browser extension, and its Firefox version |
| `.github/workflows/rust.yml`, `tools/version.py` | Tests, packages and releases on GitHub |
| `src/push.rs` | Live updates |
| `src/api.rs` | Server requests |
| `src/model.rs` | Items, decrypting and encrypting them |
| `src/crypto.rs` | Encryption |
| `src/store.rs` | Files on disk |
| `src/clip.rs`, `src/util.rs` | Clipboard, one-time codes, generator |

## Credits

`assets/words.txt` is the Electronic Frontier Foundation's long word list, used under
the Creative Commons Attribution 3.0 US license.
