// an implementation of https://www.freedesktop.org/wiki/Specifications/secret-storage-spec/secrets-api-0.1.html?__goaway_challenge=meta-refresh&__goaway_id=1b6a730208a7e22582ff0e7824a1254e&__goaway_referer=https%3A%2F%2Fduckduckgo.com%2F
use std::{env::args, path::Path};

mod config;
mod logging;
mod secrets;
mod store;
mod cli;

use config::config::Config;

use secrets::SecretString;

use std::collections::HashMap;
use zbus::{
    connection, fdo, interface,
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};

// I'll keep this stateless, using Store generic member isn't working; not to mention
// Connection instantiaates Service object independently.
struct Service;

fn path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s).unwrap() // only called with hardcoded valid paths
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    // snake_case becomes PascalCase on the bus, e.g. OpenSession
    fn open_session(
        &self,
        algorithm: &str,
        input: Value<'_>,
    ) -> fdo::Result<(OwnedValue, OwnedObjectPath)> {
        eprintln!("OpenSession algorithm={algorithm:?} input={input:?}");
        // Reject anything but "plain" so real clients (libsecret) fall back to it
        // instead of treating our empty reply as a finished DH exchange.
        if algorithm != "plain" {
            return Err(fdo::Error::NotSupported(format!("algorithm {algorithm}")));
        }
        let out =
            OwnedValue::try_from(Value::from("")).map_err(|e| fdo::Error::Failed(e.to_string()))?;
        Ok((out, path("/org/freedesktop/secrets/session/s1")))
    }

    fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        eprintln!("SearchItems attributes={attributes:?}");
        (vec![], vec![]) // (unlocked, locked)
    }

    fn read_alias(&self, name: &str) -> OwnedObjectPath {
        eprintln!("ReadAlias name={name:?}");
        path("/") // "/" means no such alias
    }

    #[zbus(property)]
    fn collections(&self) -> Vec<OwnedObjectPath> {
        vec![]
    }
}

// https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-marshaling-object-path
// from the example
// For instance, if the owner of example.com is developing a D-Bus API for a music player, they might use the hierarchy of object paths that start with /com/example/MusicPlayer1 for its objects.
// I should be good to replace claude suggested "/org/freedesktop/secret" object path.
const SKS_OBJECT_PATH: &str = "/com/sks/sks";

#[tokio::main]
async fn main() -> zbus::Result<()> {
    let config: Config;
    match Config::new() {
        Ok(c) => config = c,
        Err(e) => return Err(zbus::Error::Failure(e.to_string())),
    }

    let _ = logging::init(
        Path::new(&config.logging_config.log_file),
        &config.logging_config.level,
    );

    log::debug!("using config: {config:?}");

    let mut args = args();
    if args.len() != 2 {
        log::error!("passphrase to keyring must be passed.\n    sks <passphrase>");
        return Err(zbus::Error::Unsupported);
    }
    let passphrase = SecretString::new(args.nth(1).unwrap());
    log::info!("using passphrase {passphrase}");
    let cipher = store::sqlcipher::SQLCipher::new(config.store_backend.sqlite.db_path, passphrase);
    match cipher {
        Err(e) => {
            log::error!("failed to open sqlcipher: {e}");
            return Err(zbus::Error::Failure(String::from(
                "keyring password invalid",
            )));
        }
        Ok(c) => {
            let _ = c;
            log::info!("successfully opened db")
        }
    }
    let _conn = connection::Builder::session()?
        .name("org.freedesktop.secrets")?
        .serve_at(SKS_OBJECT_PATH, Service)?
        .build()
        .await?;
    log::info!("sks listening on org.freedesktop.secrets");
    std::future::pending::<()>().await; // serve forever
    Ok(())
}
