use crate::widgets::{column, heading, label, muted, row};
use gtk::{gio, glib, prelude::*};
use pam_manager::{
    locale::Translator,
    package_update::{self, PackageError, PackageUpdate},
    update::InstallSource,
};
use std::{cell::RefCell, rc::Rc};

pub fn page(tr: Translator) -> gtk::Box {
    let panel = column(12);
    panel.add_css_class("inset");
    panel.append(&heading(
        tr.choose("Обновление PAM Manager", "PAM Manager update"),
    ));
    let fields = gtk::Grid::builder()
        .row_spacing(8)
        .column_spacing(20)
        .build();
    let installed = label(env!("CARGO_PKG_VERSION"));
    let available = label("—");
    let source = label("—");
    for (index, (name, value)) in [
        (
            tr.choose("Установленная версия", "Installed version"),
            &installed,
        ),
        (
            tr.choose("Доступная версия", "Available version"),
            &available,
        ),
        (tr.choose("Источник", "Source"), &source),
    ]
    .into_iter()
    .enumerate()
    {
        fields.attach(&muted(name), 0, index as i32, 1, 1);
        fields.attach(value, 1, index as i32, 1, 1);
    }
    panel.append(&fields);
    let controls = row(8);
    let check = gtk::Button::with_label(tr.choose("Проверить обновления", "Check for updates"));
    let install = gtk::Button::with_label(tr.choose("Установить обновление", "Install update"));
    install.set_visible(false);
    let spinner = gtk::Spinner::new();
    controls.append(&check);
    controls.append(&install);
    controls.append(&spinner);
    panel.append(&controls);
    let status = label("");
    panel.append(&status);

    let plan = Rc::new(RefCell::new(None::<(InstallSource, PackageUpdate)>));
    check.connect_clicked({
        let plan = plan.clone();
        let targets = (
            installed.downgrade(),
            available.downgrade(),
            source.downgrade(),
            status.downgrade(),
            spinner.downgrade(),
            install.downgrade(),
        );
        move |check| {
            let (
                Some(installed),
                Some(available),
                Some(source),
                Some(status),
                Some(spinner),
                Some(install),
            ) = (
                targets.0.upgrade(),
                targets.1.upgrade(),
                targets.2.upgrade(),
                targets.3.upgrade(),
                targets.4.upgrade(),
                targets.5.upgrade(),
            )
            else {
                return;
            };
            plan.take();
            install.set_visible(false);
            available.set_label("—");
            check.set_sensitive(false);
            status.set_label(tr.choose(
                "Проверяю подписанный репозиторий…",
                "Checking the signed repository…",
            ));
            spinner.start();
            let (check, plan) = (check.clone(), plan.clone());
            glib::MainContext::default().spawn_local(async move {
                let result = gio::spawn_blocking(|| {
                    let source = package_update::graphical_source()?;
                    let installed = package_update::package_version(source)?;
                    Ok::<_, PackageError>((source, installed, package_update::check(source)))
                })
                .await;
                spinner.stop();
                check.set_sensitive(true);
                match result.unwrap_or(Err(PackageError::Failed)) {
                    Ok((manager, version, result)) => {
                        installed.set_label(&version);
                        source.set_label(package_update::repository(manager).unwrap_or("—"));
                        match result {
                            Ok(result) => {
                                available.set_label(result.available.as_deref().unwrap_or("—"));
                                if result.can_install() {
                                    plan.replace(Some((manager, result)));
                                    install.set_visible(true);
                                    status.set_label(
                                        tr.choose(
                                            "Доступно обновление.",
                                            "An update is available.",
                                        ),
                                    );
                                } else {
                                    status.set_label(tr.choose(
                                        "В подписанном репозитории нет более новой версии.",
                                        "The signed repository has no newer version.",
                                    ));
                                }
                            }
                            Err(error) => status.set_label(&package_update::message(tr, error)),
                        }
                    }
                    Err(error) => status.set_label(&package_update::message(tr, error)),
                }
            });
        }
    });
    install.connect_clicked({
        let targets = (
            check.downgrade(),
            installed.downgrade(),
            status.downgrade(),
            spinner.downgrade(),
        );
        move |install| {
            let (Some(check), Some(installed), Some(status), Some(spinner)) = (
                targets.0.upgrade(),
                targets.1.upgrade(),
                targets.2.upgrade(),
                targets.3.upgrade(),
            ) else {
                return;
            };
            let Some((source, update)) = plan.borrow().clone() else {
                return;
            };
            let Some(window) = install.root().and_downcast::<gtk::ApplicationWindow>() else {
                return;
            };
            let title = tr.choose("Установить обновление?", "Install update?");
            let scope = match source {
                InstallSource::Pacman => tr.choose(
                    "Pacman выполнит полное обновление Arch (pacman -Syu), включая PAM Manager.",
                    "Pacman will perform a full Arch upgrade (pacman -Syu), including PAM Manager.",
                ),
                _ => tr.choose(
                    "APT обновит PAM Manager и необходимые зависимости.",
                    "APT will update PAM Manager and its required dependencies.",
                ),
            };
            let dialog = gtk::MessageDialog::builder()
                .modal(true)
                .transient_for(&window)
                .text(title)
                .secondary_text(scope)
                .build();
            dialog.add_button(tr.choose("Отмена", "Cancel"), gtk::ResponseType::Cancel);
            dialog.add_button(
                tr.choose("Установить", "Install"),
                gtk::ResponseType::Accept,
            );
            dialog.set_default_response(gtk::ResponseType::Cancel);
            let (install, plan) = (install.clone(), plan.clone());
            dialog.connect_response(move |dialog, response| {
                dialog.close();
                if response != gtk::ResponseType::Accept {
                    return;
                }
                let update = update.clone();
                plan.take();
                install.set_visible(false);
                check.set_sensitive(false);
                status.set_label(tr.choose(
                    "Ожидаю разрешения системы и завершения установки…",
                    "Waiting for system authorization and installation…",
                ));
                spinner.start();
                let hold = window.application().map(|app| app.hold());
                let (check, installed, status, spinner) = (
                    check.clone(),
                    installed.clone(),
                    status.clone(),
                    spinner.clone(),
                );
                glib::MainContext::default().spawn_local(async move {
                    let _hold = hold;
                    let result = gio::spawn_blocking(move || update.install_graphical()).await;
                    spinner.stop();
                    check.set_sensitive(true);
                    match result.unwrap_or(Err(PackageError::Failed)) {
                        Ok(version) => {
                            installed.set_label(&version);
                            status.set_label(tr.choose(
                                "Обновление установлено. Закройте и снова откройте PAM Manager.",
                                "The update is installed. Close and reopen PAM Manager.",
                            ));
                        }
                        Err(error) => status.set_label(&package_update::message(tr, error)),
                    }
                });
            });
            dialog.present();
        }
    });
    check.emit_clicked();
    panel
}
