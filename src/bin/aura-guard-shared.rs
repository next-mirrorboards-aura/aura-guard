//! Proces strażnika wspólnej usługi ([`aura_guard::shared`]). Konfiguracja przychodzi ze środowiska:
//! koperty `aura_guard`, `korea_caller`, `aura_shared` i `korea_server`.

use std::process::ExitCode;

use korea::envelope::Variables;

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().len() != 1 {
        eprintln!("usage: aura-guard-shared");
        return ExitCode::from(2);
    }
    match aura_guard::shared::run(&Variables::from_os_pairs(std::env::vars_os())).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aura-guard-shared: {error}");
            ExitCode::FAILURE
        }
    }
}
