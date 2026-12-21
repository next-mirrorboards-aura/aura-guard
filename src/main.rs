//! Proces strażnika na hoście localnetu (cecha `localnet-host`): adapter, który znika w S7, gdy
//! strażnik żyje już tylko w komórce (aura-cell).
//!
//! Komórka podaje strażnikowi klucz stanu z pakietu sekretów, który sama otworzyła. Na hoście
//! komórki nie ma, więc adapter bierze klucz ze zmiennej [`STATE_KEY_VARIABLE`] (axmx losuje go
//! przy każdym `up` dla procesu, który sam uruchamia) i podaje go jako jedną dostawę z czasem
//! podpisu „teraz” i najmniejszą wysokością aury 0. Wysokość 0 jest tu dopuszczalna: na hoście
//! nie ma nadawcy ani starego pakietu, który ktoś mógłby powtórzyć; nie ma też klucza HPKE, więc
//! dowód trzymania klucza w odpowiedzi nikogo nie obchodzi. Zmienna nie jest częścią konfiguracji
//! strażnika ([`aura_guard::config`]): adapter wyjmuje ją ze zmiennych, zanim strażnik je
//! przeczyta. Najem (`AURA_CELL_LEASE`), nadawcę i epokę axmx podaje jak komórka.
//!
//! Serwer (koperta `korea_server`, dziennik, sygnały) to `korea::server::run_http`; życie
//! strażnika ([`aura_guard::life`]) biegnie obok, a jego koniec to koniec procesu.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use aura_chain_sdk::cell::report_data::Service;
use aura_chain_sdk::secrets::{DeliveredKey, OpenedFor, STATE_KEY_BYTES, Terms};
use aura_guard::config::Config;
use aura_guard::life::{self, Delivery, Started};
use korea::envelope::Variables;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

/// Zmienna z kluczem stanu: 64 małe litery szesnastkowe (32 bajty).
const STATE_KEY_VARIABLE: &str = "AURA_GUARD_STATE_KEY";

/// Klucz stanu na stercie, tak jak niesie go dostawa ([`DeliveredKey`]).
type Key = Box<Zeroizing<[u8; STATE_KEY_BYTES]>>;

#[tokio::main]
async fn main() -> ExitCode {
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aura-guard: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> Result<(), String> {
    let (key, variables) = take_state_key(std::env::vars_os())?;
    let config = Config::read(&variables)?;
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970".to_owned())?
        .as_secs();
    let (deliver, deliveries) = mpsc::channel(1);
    let (answer, answered) = oneshot::channel();
    deliver
        .try_send(Delivery {
            key: DeliveredKey {
                key,
                terms: Terms {
                    epoch: config.guard.epoch,
                    issued_at,
                    min_height: 0,
                    config: config.config_hash,
                },
                opened_for: OpenedFor {
                    lease: config.lease.clone(),
                    service: Service::parse(&config.guard.service_identity)
                        .map_err(|error| format!("AURA_GUARD_SERVICE_IDENTITY: {error}"))?,
                    sender: config.sender,
                },
            },
            hpke: [0; 32],
            answer,
        })
        .map_err(|_| "the delivery of the state key".to_owned())?;

    let Started {
        guard,
        life,
        serving,
        ..
    } = life::start(config, deliveries)?;
    let refused = async move {
        match answered.await {
            Ok(Ok(_)) => std::future::pending().await,
            Ok(Err(refused)) => refused.to_string(),
            Err(_) => "the guard dropped the delivery of the state key".to_owned(),
        }
    };
    // Serwer pierwszy: jego pierwsze wywołanie ustawia dziennik, zanim życie strażnika coś zapisze.
    tokio::select! {
        biased;
        served = korea::server::run_http(|_| guard, serving, &[]) => served.map_err(|error| error.to_string()),
        ended = life => Err(ended.to_string()),
        refused = refused => Err(format!("the guard refused the state key: {refused}")),
    }
}

/// Klucz stanu z [`STATE_KEY_VARIABLE`] i reszta zmiennych bez niego. Ani błąd, ani nic innego
/// nie powtarza znaków klucza.
fn take_state_key(
    pairs: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<(Key, Variables), String> {
    let mut text = None;
    let rest: Vec<_> = pairs
        .into_iter()
        .filter_map(|(name, value)| {
            if name == STATE_KEY_VARIABLE {
                // Bajty, nie tekst: błąd UTF-8 nie oddaje niezerowanej kopii wartości (N3).
                text = Some(Zeroizing::new(value.into_vec()));
                None
            } else {
                Some((name, value))
            }
        })
        .collect();
    let refused = || format!("{STATE_KEY_VARIABLE} must be 64 lowercase hexadecimal characters");
    let text = text.ok_or_else(|| format!("{STATE_KEY_VARIABLE} is required"))?;
    if !text
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(refused());
    }
    let mut key = Box::new(Zeroizing::new([0; STATE_KEY_BYTES]));
    hex::decode_to_slice(&*text, key.as_mut_slice()).map_err(|_| refused())?;
    Ok((key, Variables::from_os_pairs(rest)))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::{STATE_KEY_VARIABLE, take_state_key};

    fn pairs(key: Option<&str>) -> Vec<(OsString, OsString)> {
        let mut pairs = vec![(OsString::from("PATH"), OsString::from("/bin"))];
        pairs.extend(key.map(|key| (OsString::from(STATE_KEY_VARIABLE), OsString::from(key))));
        pairs
    }

    /// Klucz stanu jest wymagany, ma 64 małe litery szesnastkowe i znika ze zmiennych, które
    /// czyta strażnik; błąd nie pokazuje jego znaków (L1, L2 przeglądu 4b).
    #[test]
    fn the_state_key_is_taken_out_and_never_shown() {
        let missing = take_state_key(pairs(None)).unwrap_err();
        assert!(missing.contains(STATE_KEY_VARIABLE), "{missing}");

        // 64 znaki, ale z literami spoza szesnastkowych na końcu.
        let secret = "5ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ezz";
        assert_eq!(secret.len(), 64);
        for bad in [
            &secret[..62],
            secret,
            &format!("{}ab", &secret[..62]).to_uppercase(),
            &format!("{}a", &secret[..62]),
        ] {
            let error = take_state_key(pairs(Some(bad))).unwrap_err();
            assert!(error.contains(STATE_KEY_VARIABLE), "{error}");
            let lower = error.to_lowercase();
            assert!(
                !lower.contains("5ec2e7"),
                "the error shows the key: {error}"
            );
            assert!(!lower.contains("zz"), "the error shows the key: {error}");
        }

        let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let (taken, rest) = take_state_key(pairs(Some(key))).unwrap();
        assert_eq!(hex::encode(**taken), key);
        assert_eq!(rest.names().collect::<Vec<_>>(), ["PATH"]);
        assert!(!format!("{rest:?}").contains("0011"), "{rest:?}");
    }
}
