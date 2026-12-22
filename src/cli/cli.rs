use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
// #[command(version, about, ]
pub struct Cli {

    #[arg(short, long)]
    log_level: LogLevel,
}

#[derive(Subcommand)]
pub enum Commands {
    Serve {
    },

    Store {
        #[arg(short, long)]
        recreate: bool,
    }
}

#[derive(Clone, Debug)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogLevel::Trace => write!(f, "trace"),
            LogLevel::Debug => write!(f, "debug"),
            LogLevel::Info => write!(f, "info"),
            LogLevel::Warn => write!(f, "warn"),
            LogLevel::Error => write!(f, "error"),
        }
    }
}
