use std::path::Path;

fn watch_dir(dir: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                watch_dir(&path);
            } else {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
}

fn main() {
    let dist = Path::new("web/dist");
    if !dist.is_dir() {
        println!(
            "cargo:warning=web/dist not found — run `cd web && npm ci && npm run build` before compiling shoes-panel"
        );
    }
    watch_dir(dist);
}
