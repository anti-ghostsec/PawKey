//! Import from Authy, the window's side. The reading is in
//! `pawkey_core::authy`.

use pawkey_core::authy;

use super::*;

/// Bigger than any export of 2FA tokens; keeps a wrong pick from filling memory.
const MAX_FILE: usize = 8 << 20;

impl App {
    pub(super) fn authy_dialog(&self) {
        let (win, content, ok) = dialog(&self.window, "Import from Authy", "Import");
        let intro = gtk::Label::builder()
            .label("Authy can't export, but Twilio sends your tokens if you ask for your data: email its privacy team for a copy of your Authy data (a GDPR access request). You get a CSV of locked secrets, which your Authy backup password opens.\n\nPawKey also reads Authy's token list (JSON) and its file from a rooted phone (com.authy.storage.tokens.authenticator.xml).")
            .wrap(true)
            .xalign(0.0)
            .max_width_chars(52)
            .build();
        intro.add_css_class("dim");
        let pick = gtk::Button::with_label("Choose the file…");
        let password = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text("Authy backup password").activates_default(true).build();
        let spinner = gtk::Spinner::new();
        let err = error_label();
        for w in [intro.upcast_ref::<gtk::Widget>(), pick.upcast_ref(), password.upcast_ref(), spinner.upcast_ref(), err.upcast_ref()] {
            content.append(w);
        }

        let file: Rc<RefCell<Option<Zeroizing<String>>>> = Rc::default();
        let (w2, f2, e2, pw2) = (win.clone(), file.clone(), err.clone(), password.clone());
        pick.connect_clicked(move |b| {
            let fd = gtk::FileDialog::builder().title("Authy export").modal(true).build();
            let (w2, f2, e2, pw2, b) = (w2.clone(), f2.clone(), e2.clone(), pw2.clone(), b.clone());
            glib::spawn_future_local(async move {
                let Ok(picked) = fd.open_future(Some(&w2)).await else { return };
                let read = match picked.load_bytes_future().await {
                    Ok((bytes, _)) if bytes.len() > MAX_FILE => Err("That file is too big to be an Authy export."),
                    Ok((bytes, _)) => text_of(&bytes).ok_or("That file isn't text, so it isn't an Authy export."),
                    Err(_) => Err("PawKey couldn't read that file."),
                };
                match read {
                    Ok(text) => {
                        pw2.set_visible(authy::needs_password(&text));
                        let name = picked.basename().map(|p| p.display().to_string()).unwrap_or_default();
                        b.set_label(&name);
                        *f2.borrow_mut() = Some(Zeroizing::new(text));
                        show_error(&e2, "");
                    }
                    Err(e) => show_error(&e2, e),
                }
            });
        });

        let a = self.clone();
        let w2 = win.clone();
        ok.connect_clicked(move |ok| {
            let Some(text) = file.borrow().clone() else {
                return show_error(&err, "Choose the file first.");
            };
            let pw = Zeroizing::new(password.text().to_string());
            ok.set_sensitive(false);
            spinner.start();
            show_error(&err, "");
            let (a, w2, ok, spinner, err) = (a.clone(), w2.clone(), ok.clone(), spinner.clone(), err.clone());
            glib::spawn_future_local(async move {
                // 100 000 rounds of PBKDF2 a token: off the window's thread.
                let found = gio::spawn_blocking(move || authy::read(&text, &pw)).await.unwrap_or_else(|_| Err("Reading the file failed.".into()));
                ok.set_sensitive(true);
                spinner.stop();
                let found = match found {
                    Ok(f) => f,
                    Err(e) => return show_error(&err, &e),
                };
                let Some(msg) = a.add_imported(found) else { return w2.close() };
                w2.close();
                gtk::AlertDialog::builder()
                    .modal(true)
                    .message(msg)
                    .detail("Check that a code or two works before you remove Authy. Then delete the export file: anyone who gets it, with your backup password, has your secrets.")
                    .build()
                    .show(Some(&a.window));
            });
        });

        win.present();
        pick.grab_focus();
    }

    /// Adds what's new in `found` and saves; what to tell the user, or
    /// `None` if the vault is locked or couldn't be saved (already said).
    pub(super) fn add_imported(&self, found: authy::Found) -> Option<String> {
        let total = found.accounts.len();
        let added = {
            let mut vault = self.vault.borrow_mut();
            let v = vault.as_mut()?;
            let new = authy::new_ones(&v.accounts, found.accounts);
            let n = new.len();
            v.accounts.extend(new);
            n
        };
        if added > 0 && !self.save_or(|v| v.accounts.truncate(v.accounts.len() - added)) {
            self.rebuild();
            return None;
        }
        let mut msg = match added {
            0 => "Nothing new: those accounts are already in PawKey.".to_string(),
            1 => "Imported 1 account from Authy.".to_string(),
            n => format!("Imported {n} accounts from Authy."),
        };
        if total > added && added > 0 {
            msg += &format!(" {} were already here.", total - added);
        }
        if found.skipped > 0 {
            msg += &format!(" {} couldn't be read.", found.skipped);
        }
        if added > 0 {
            self.sync_soon(false);
        }
        self.rebuild();
        Some(msg)
    }
}

/// UTF-8, or UTF-16 with a byte order mark (as Windows tools often save).
fn text_of(b: &[u8]) -> Option<String> {
    let utf16 = |le: bool| {
        let units: Vec<u16> =
            b[2..].chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16(&units).ok()
    };
    match b {
        [0xff, 0xfe, ..] => utf16(true),
        [0xfe, 0xff, ..] => utf16(false),
        _ => String::from_utf8(b.to_vec()).ok(),
    }
}
