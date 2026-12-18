//! The Passwords tab: saved logins with a label and an address, as in
//! Wisp's password list. Clicking one copies its password; its buttons copy
//! the username, open the address, edit it or delete it. They live in the
//! vault, sealed with everything else.

use pawkey_core::logins::{self, Login};

use super::*;

impl App {
    pub(super) fn rebuild_logins(&self) {
        self.logins_list.remove_all();
        let vault = self.vault.borrow();
        let Some(v) = vault.as_ref() else { return };
        let mut order: Vec<&Login> = v.logins.iter().collect();
        order.sort_by_cached_key(|l| l.label.to_lowercase());
        let mut rows = Vec::new();
        let mut widgets = Vec::new();
        for l in order {
            let hbox = gtk::Box::builder().spacing(6).margin_top(8).margin_bottom(8).margin_start(12).margin_end(6).build();
            let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
            text.set_hexpand(true);
            let label = gtk::Label::builder().label(&l.label).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build();
            label.add_css_class("login-label");
            text.append(&label);
            text.set_valign(gtk::Align::Center);
            for line in [&l.address, &l.username].into_iter().filter(|s| !s.is_empty()) {
                let sub = gtk::Label::builder().label(line).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::Middle).build();
                sub.add_css_class("dim");
                text.append(&sub);
            }
            hbox.append(&text);

            let button = |icon: &str, tip: &str| {
                let b = gtk::Button::from_icon_name(icon);
                b.add_css_class("flat");
                b.set_valign(gtk::Align::Center);
                b.set_tooltip_text(Some(tip));
                hbox.append(&b);
                b
            };
            if !l.username.is_empty() {
                let (a, uid) = (self.clone(), l.uid.clone());
                button("avatar-default-symbolic", "Copy the username").connect_clicked(move |_| a.copy_login(&uid, true));
            }
            if logins::openable(&l.address) {
                let (a, address) = (self.clone(), l.address.clone());
                button("send-to-symbolic", "Open the address").connect_clicked(move |_| {
                    gtk::UriLauncher::new(&address).launch(Some(&a.window), gio::Cancellable::NONE, |_| ());
                });
            }
            let (a, uid) = (self.clone(), l.uid.clone());
            button("document-edit-symbolic", "Edit").connect_clicked(move |_| a.login_dialog(Some(uid.clone())));
            let (a, uid) = (self.clone(), l.uid.clone());
            button("user-trash-symbolic", "Delete").connect_clicked(move |_| a.delete_login(uid.clone()));

            let row = gtk::ListBoxRow::builder().child(&hbox).activatable(true).tooltip_text("Click to copy the password").build();
            widgets.push(row);
            rows.push((l.haystack(), l.uid.clone()));
        }
        drop(vault);
        let any = !rows.is_empty();
        *self.login_rows.borrow_mut() = rows;
        for w in widgets {
            self.logins_list.append(&w);
        }
        self.logins_stack.set_visible_child_name(if any { "list" } else { "empty" });
    }

    /// Copies a login's password (or its username), and clears it later.
    pub(super) fn copy_login(&self, uid: &str, username: bool) {
        let found = self.vault.borrow().as_ref().and_then(|v| v.logins.iter().find(|l| l.uid == uid)).map(|l| {
            if username {
                l.username.clone()
            } else {
                l.password.clone()
            }
        });
        if let Some(text) = found {
            self.copy_text(text, if username { "Username copied." } else { "Password copied." });
        }
    }

    fn delete_login(&self, uid: String) {
        let Some(label) = self.vault.borrow().as_ref().and_then(|v| v.logins.iter().find(|l| l.uid == uid)).map(|l| l.label.clone()) else {
            return;
        };
        let ask = gtk::AlertDialog::builder()
            .modal(true)
            .message(format!("Delete the password for {label}?"))
            .detail("It will be gone from PawKey.")
            .buttons(["Cancel", "Delete"])
            .cancel_button(0)
            .default_button(0)
            .build();
        let a = self.clone();
        glib::spawn_future_local(async move {
            if ask.choose_future(Some(&a.window)).await != Ok(1) {
                return;
            }
            let (i, removed) = match a.vault.borrow_mut().as_mut().and_then(|v| v.logins.iter().position(|x| x.uid == uid).map(|i| (i, v))) {
                Some((i, v)) => (i, v.logins.remove(i)),
                None => return,
            };
            if a.save_or(|v| v.logins.insert(i, removed.clone())) {
                a.notify(&format!("Deleted {label}."));
            }
            a.rebuild_logins();
        });
    }

    /// Adds a login, or edits the one with this uid.
    pub(super) fn login_dialog(&self, uid: Option<String>) {
        let old = uid.as_ref().and_then(|u| self.vault.borrow().as_ref().and_then(|v| v.logins.iter().find(|l| &l.uid == u).cloned()));
        if uid.is_some() && old.is_none() {
            return;
        }
        let (win, content, ok) = dialog(&self.window, if old.is_some() { "Edit password" } else { "Add password" }, "Save");
        let entry = |placeholder: &str, value: &str| {
            let e = gtk::Entry::builder().input_hints(PRIVATE_INPUT).placeholder_text(placeholder).activates_default(true).build();
            e.set_text(value);
            e
        };
        let label = entry("Label (Bank, Work email…)", old.as_ref().map_or("", |l| &l.label));
        let address = entry("Address (example.com)", old.as_ref().map_or("", |l| &l.address));
        let username = entry("Username or email", old.as_ref().map_or("", |l| &l.username));
        let password = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text("Password").activates_default(true).hexpand(true).build();
        password.set_text(old.as_ref().map_or("", |l| &l.password));
        let generate = gtk::Button::with_label("Generate");
        generate.set_tooltip_text(Some("A strong random password, 20 characters"));
        let pw_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        pw_row.append(&password);
        pw_row.append(&generate);
        let err = error_label();
        for w in [label.upcast_ref::<gtk::Widget>(), address.upcast_ref(), username.upcast_ref(), pw_row.upcast_ref(), err.upcast_ref()] {
            content.append(w);
        }
        let p2 = password.clone();
        generate.connect_clicked(move |_| {
            p2.set_text(&logins::generate_password());
            p2.set_show_peek_icon(true);
        });

        let focus: gtk::Widget = if old.is_some() { password.clone().upcast() } else { label.clone().upcast() };
        let (a, w2) = (self.clone(), win.clone());
        ok.connect_clicked(move |_| {
            let pw = Zeroizing::new(password.text().to_string());
            let mut new = match Login::new(&label.text(), &address.text(), &username.text(), &pw) {
                Ok(l) => l,
                Err(e) => return show_error(&err, &e),
            };
            let title = new.label.clone();
            let mut vault = a.vault.borrow_mut();
            let Some(v) = vault.as_mut() else { return w2.close() };
            let undo: Box<dyn FnOnce(&mut Vault)> = match &old {
                Some(old) => {
                    new.uid = old.uid.clone();
                    let Some(i) = v.logins.iter().position(|l| l.uid == old.uid) else { return w2.close() };
                    v.logins[i] = new;
                    let old = old.clone();
                    Box::new(move |v: &mut Vault| v.logins[i] = old)
                }
                None => {
                    v.logins.push(new);
                    Box::new(|v: &mut Vault| drop(v.logins.pop()))
                }
            };
            drop(vault);
            if a.save_or(undo) {
                a.notify(&format!("Saved {title}."));
                w2.close();
            }
            a.rebuild_logins();
        });

        win.present();
        focus.grab_focus();
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn spin_until(done: impl Fn() -> bool) -> bool {
        let ctx = glib::MainContext::default();
        let start = Instant::now();
        while !done() && start.elapsed() < Duration::from_secs(10) {
            ctx.iteration(false);
        }
        done()
    }

    /// The Passwords tab: add, search, click to copy, and back after a lock.
    pub(in super::super) fn passwords_tab(app: &App) {
        app.search.set_text("");
        assert_eq!(app.logins_stack.visible_child_name().as_deref(), Some("empty"));
        {
            let mut v = app.vault.borrow_mut();
            let v = v.as_mut().unwrap();
            v.logins.push(Login::new("Work email", "mail.example.com", "me@example.com", "pw-one").unwrap());
            v.logins.push(Login::new("", "bank.example", "", "pw-two").unwrap());
        }
        assert!(app.save_or(|_| ()));
        app.rebuild();
        assert_eq!(app.logins_stack.visible_child_name().as_deref(), Some("list"));
        // Sorted by label: bank.example, then Work email.
        assert_eq!(app.login_rows.borrow().len(), 2);
        assert!(app.login_rows.borrow()[0].0.starts_with("bank.example https://bank.example"));

        // + adds a password while the Passwords tab is showing.
        app.pages.set_visible_child_name("passwords");
        WidgetExt::activate_action(&app.window, "win.add", None).unwrap();
        let top = |title: &str| {
            gtk::Window::list_toplevels().into_iter().filter_map(|w| w.downcast::<gtk::Window>().ok()).find(|w| w.title().as_deref() == Some(title))
        };
        assert!(spin_until(|| top("Add password").is_some()));
        top("Add password").unwrap().close();
        app.pages.set_visible_child_name("codes");

        app.search.set_text("work");
        app.logins_list.invalidate_filter();
        assert!(!app.logins_list.row_at_index(0).unwrap().is_child_visible());
        assert!(app.logins_list.row_at_index(1).unwrap().is_child_visible());
        app.search.set_text("");
        app.logins_list.invalidate_filter();

        // Clicking a row copies its password.
        app.logins_list.row_at_index(1).unwrap().activate();
        let cb = app.window.clipboard();
        let got: Rc<RefCell<Option<String>>> = Rc::default();
        let g = got.clone();
        glib::spawn_future_local(async move {
            *g.borrow_mut() = Some(cb.read_text_future().await.ok().flatten().map(|t| t.to_string()).unwrap_or_default());
        });
        assert!(spin_until(|| got.borrow().is_some()));
        assert_eq!(got.borrow().as_deref(), Some("pw-one"));

        app.lock();
        assert!(app.login_rows.borrow().is_empty() && app.logins_list.row_at_index(0).is_none());
        app.pw1.set_text("pw-test-123");
        app.unlock();
        assert!(spin_until(|| app.vault.borrow().is_some()));
        assert_eq!(app.login_rows.borrow().len(), 2);
        app.vault.borrow_mut().as_mut().unwrap().logins.clear();
        assert!(app.save_or(|_| ()));
        app.rebuild();
    }
}
