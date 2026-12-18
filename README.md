# PawKey

Two-factor codes (the six digits a site asks for after your password) in an encrypted vault, for Linux, Windows, macOS and Android. It works with any site that offers an "authenticator app".

PawKey is new and hasn't had a security audit.

## What it does

- Codes are made on your device; nothing goes online unless you turn sync on
- One vault file, encrypted with your password and any keyfiles (Argon2id and XChaCha20-Poly1305)
- Add an account by pasting its key, its `otpauth://` link or a picture of its QR code
- A Passwords tab for saved logins (label, address, username), in the same vault: click one to copy its password, as in Wisp
- Optional end-to-end encrypted sync between devices, through the same xBrowserSync service as [Wisp](https://github.com/anti-ghostsec/wisp)
- Imports from Authy

## Install

From [Releases](https://github.com/anti-ghostsec/PawKey/releases):

- **Linux:** unpack the `.tar.gz` and run `./install.sh` (needs GTK 4.12+ and libsoup 3)
- **Windows:** unzip and run `PawKey\pawkey.exe`
- **macOS:** unzip and move it to Applications; the first time, right-click it and choose Open
- **Android 8+:** install `android-arm64.apk`

## Using it

1. Pick a password (and keyfiles if you like) and create the vault.
2. Press + and paste the site's setup key, or copy a screenshot of its QR code and choose *Paste a QR picture*. Don't save that screenshot: it holds the secret.
3. Click an account to copy its code.
4. On the Passwords tab, press + to save a login. Click it to copy its password; its buttons copy the username, open the address, edit or delete it. Copied passwords and codes are cleared from the clipboard after 30 seconds and kept out of clipboard history (Windows' included).

Keep each site's recovery codes somewhere safe. To back up, copy `pawkey.vault`; it is useless without the password. A forgotten password can't be recovered.

[docs/DETAILS.md](docs/DETAILS.md) covers the encryption, sync, moving over from Authy and what PawKey can't do yet.

## Build

```sh
cargo build --release
cargo test
android/build-android.sh arm64-v8a
```

The desktop build needs `libgtk-4-dev libsoup-3.0-dev`. Android needs the SDK with NDK 29, JDK 17+ and cargo-ndk.

## License

MIT or Apache-2.0, at your option.
