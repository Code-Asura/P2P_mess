mod profile;
use profile::Profile;

// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .setup(|_app| {
            let profile = match Profile::load() {
                Ok(p) => p,
                Err(_) => {
                    let new_profile = Profile::generate("Саша");
                    new_profile.save().unwrap();
                    new_profile
                }
            };
            println!("🔐 Профиль загружен: {:?}", profile);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Ошибка запуска");
}