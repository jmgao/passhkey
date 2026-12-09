// All native plugin calls are invoked from Rust via PasshkeyNative, never directly from WebView JS.
const COMMANDS: &[&str] = &[];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
