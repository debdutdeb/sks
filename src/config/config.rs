#[derive(Debug)]
pub struct SQLiteConfig {
    pub db_path: String,
}

#[derive(Debug)]
pub struct StoreBackendConfig {
    pub sqlite: SQLiteConfig,
}

#[derive(Debug)]
pub struct LogConfig {
    pub level: String,
    pub log_file: String,
}

#[derive(Debug)]
pub struct Config {
    pub store_backend: StoreBackendConfig,
    pub logging_config: LogConfig,
}

fn get_config(p: &str) -> Option<String> {
    Some(std::env::var(p).unwrap_or("".to_string()))
}

fn get_file_path_for_config(environ: &str, last_part: &str) -> String {
    std::env::var(environ)
        .map_or_else(
            |_e| {
                let home = std::env::var("HOME").unwrap();
                std::path::Path::new(&home).join(".sks")
            },
            |path| std::path::Path::new(&path).join(".sks"),
        )
        .join(last_part.to_string())
        .to_str()
        .unwrap()
        .to_string()
}

impl Config {
    pub fn new() -> Result<Self, std::io::Error> {
        // TODO:
        Config::default()
    }
    pub fn default() -> Result<Self, std::io::Error> {
        let db_location: std::path::PathBuf = std::env::var("XDG_DATA_HOME")
            .map_or_else(
                |_e| {
                    let home = std::env::var("HOME").unwrap();
                    std::path::Path::new(&home).join(".sks")
                },
                |path| std::path::Path::new(&path).join(".sks"),
            )
            .join("store");
        match std::fs::create_dir_all(&db_location) {
            Ok(_x) => {}
            Err(err) => return Err(err),
        }
        let db_file = db_location.join("sks.db");
        Ok(Self {
            store_backend: StoreBackendConfig {
                sqlite: SQLiteConfig {
                    db_path: String::from(db_file.to_str().unwrap()),
                },
            },
            logging_config: LogConfig {
                level: "debug".to_string(),
                log_file: get_file_path_for_config("XDG_DATA_HOME", "sks.log"),
            },
        })
    }
}
