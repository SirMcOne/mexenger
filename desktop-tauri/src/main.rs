//! App de escritorio. La ventana es una interfaz sin permisos: el núcleo, las
//! claves y los archivos se quedan en este proceso.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod desktop;
mod fault;
mod files;
mod images;
mod key;
mod session;
mod settings;

use std::sync::Arc;

use session::Session;
use tauri::Manager;

fn main() {
    use commands::*;
    tauri::Builder::default()
        // Va primero: una segunda copia solo muestra la que ya está abierta.
        .plugin(tauri_plugin_single_instance::init(|h, args, _| {
            desktop::take_args(h, &args);
            desktop::show(h);
        }))
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(desktop::on_window)
        .invoke_handler(tauri::generate_handler![
            phase, unlock, new_phrase, secret_screen, create, link, link_code, cancel_link, set_aside, chats, messages, group_info,
            receipts, devices, backup_status, my_id, send_text, edit_message, delete_message, resend, mark_read, accept_contact,
            block_contact, safety_code, mark_verified, accept_invite, download_file, create_group, add_members, remove_member,
            set_group_admin, rename_group, leave_group, restart_group, inspect_device, approve_device, revoke_device, disable_backup,
            create_invite, set_backup, backup_now, pick_files, discard_file, send_file, save_file, view_image, visible, take_request,
            open_link, settings, set_settings, quit
        ])
        .setup(|app| {
            let h = app.handle().clone();
            app.manage(Arc::new(Session::new(desktop::data_dir(&h)?)));
            desktop::take_args(&h, &std::env::args().collect::<Vec<_>>());
            desktop::build(&h)?;
            // El almacén del sistema puede pedir permiso: no bloquea la ventana.
            tauri::async_runtime::spawn_blocking(move || session::of(&h).open(&h, None));
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("no se pudo iniciar la ventana");
}
