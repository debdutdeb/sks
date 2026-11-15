use std::{env::args, path::Path};

mod logging;
mod secrets;
mod store;

use secrets::SecretString;

use std::collections::HashMap;
use zbus::{
    connection, fdo, interface,
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};

struct Service;

fn path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s).unwrap() // only called with hardcoded valid paths
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    // snake_case becomes PascalCase on the bus: OpenSession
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
        let out = OwnedValue::try_from(Value::from(""))
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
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

#[tokio::main]
async fn main() -> zbus::Result<()> {
    let _ = logging::init(Path::new("sks.log"));
    let mut args = args();
    if args.len() != 2 {
        log::error!("passphrase to keyring must be passed.\n    sks <passphrase>");
        return Err(zbus::Error::Unsupported);
    }
    let passphrase = SecretString::new(args.nth(1).unwrap());
    log::info!("using passphrase {passphrase}");
    let cipher = store::sqlcipher::SQLCipher::new("sks.db", passphrase);
    match cipher {
        Err(e) => {
            log::error!("failed to open sqlcipher: {e}");
            return Err(zbus::Error::Failure(String::from("keyring password invalid")));
        },
        Ok(c) => {
            let _ = c;
            log::info!("successfully opened db")
        }
    }
    let _conn = connection::Builder::session()?
        .name("org.freedesktop.secrets")?
        .serve_at("/org/freedesktop/secrets", Service)?
        .build()
        .await?;
    log::info!("sks listening on org.freedesktop.secrets");
    std::future::pending::<()>().await; // serve forever
    Ok(())
}
