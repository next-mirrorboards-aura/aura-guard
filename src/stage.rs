//! Stan życia strażnika (plan K17 S3): czeka na sekrety, wstaje albo obsługuje; z każdego
//! stanu może przejść w odmawianie na zawsze.
//!
//! Wywołanie poza [`Stage::Serving`] dostaje odmowę [`crate::refusal::Reason::NotServing`]
//! i nie dotyka usługi; pytanie o widok strażnika dostaje `unavailable` z tym samym szczegółem.
//! Szczegół mówi tylko, który to stan ([`Stage::refusal`]): powód ([`Stage::reason`], np. ścieżki,
//! błędy lekkiego klienta) idzie do dziennika i do komórki, nie do nieuwierzytelnionych dzwoniących.

use korea::caller::GuardToken;
use mirrorboards_chain_sdk::call::INSTANCE_LENGTH;

/// Stan życia strażnika.
#[derive(Debug, Clone)]
pub enum Stage {
    /// Czeka na pakiet sekretów z kluczem stanu.
    AwaitingSecrets,
    /// Ma klucz stanu i wstaje: lekki klient nie ma jeszcze zaufanego nagłówka aury
    /// o wysokości z pakietu; `reason` mówi, czego brakuje.
    Starting {
        /// Czego brakuje.
        reason: String,
    },
    /// Obsługuje wywołania podpisane dla instancji `instance`; token `token` zna usługa.
    Serving {
        /// Instancja strażnika (FW-321): losowana przy wejściu w obsługę, więc każde
        /// uruchomienie ma inną. Widok ją podaje, podpis wywołania ją obejmuje, a wywołanie
        /// podpisane dla innej dostaje odmowę [`crate::refusal::Reason::OtherGuard`]: pusta
        /// pamięć nonce po restarcie nie przepuści wywołania, które przyjął poprzedni proces.
        instance: [u8; INSTANCE_LENGTH],
        /// Token strażnika, który usługa czyta z pliku (`korea::caller::GuardTokenFile`).
        token: GuardToken,
    },
    /// Odmawia na zawsze z powodu `reason` (błąd, którego strażnik nie naprawi sam, M5); nowy
    /// start procesu z nową konfiguracją albo nowym punktem.
    Refusing {
        /// Powód.
        reason: String,
    },
}

impl Stage {
    /// Szczegół odmowy wywołania w tym stanie, bez powodu; `None` w [`Stage::Serving`].
    pub fn refusal(&self) -> Option<&'static str> {
        match self {
            Self::AwaitingSecrets => Some("the guard awaits its secrets"),
            Self::Starting { .. } => Some("the guard is starting"),
            Self::Serving { .. } => None,
            Self::Refusing { .. } => {
                Some("the guard refuses all calls until its operator starts it anew")
            }
        }
    }

    /// Stan z powodem, dla dziennika i komórki; `None` w [`Stage::Serving`].
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::AwaitingSecrets => Some("the guard awaits its secrets".to_owned()),
            Self::Starting { reason } => Some(format!("the guard is starting: {reason}")),
            Self::Serving { .. } => None,
            Self::Refusing { reason } => Some(format!("the guard refuses all calls: {reason}")),
        }
    }
}
