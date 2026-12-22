//! Stan życia strażnika (plan K17 S3, K18.6): czeka na sekrety, wstaje, obsługuje albo czeka na
//! wiązanie usługi ze swoim najmem; z każdego stanu może przejść w odmawianie na zawsze.
//!
//! Wywołanie poza [`Stage::Serving`] nie dotyka usługi: w [`Stage::Unbound`] dostaje odmowę
//! [`Reason::Unbound`] z licznikiem wiązania, a w każdym innym stanie
//! [`Reason::NotServing`]. Widok strażnika odpowiada w każdym stanie, gdy strażnik ma korzeń,
//! z instancją i licznikiem wiązania tylko w [`Stage::Serving`] (K18.7 §3).
//! Szczegół mówi tylko, który to stan ([`Stage::refusal`]): powód ([`Stage::reason`], np. ścieżki,
//! błędy lekkiego klienta) idzie do dziennika i do komórki, nie do nieuwierzytelnionych dzwoniących.
//! W [`Stage::Unbound`] i ten powód jest ogólny, bo komórka podaje go nadawcy sekretów
//! (przegląd zagrożeń K18.6, 6); opis wiązania idzie tylko do dziennika.

use korea::caller::GuardToken;
use mirrorboards_chain_sdk::call::INSTANCE_LENGTH;

use aura_chain_sdk::guard::Reason;

use crate::refusal::{Refusal, unbound_detail};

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
        /// Instancja strażnika (FW-321): losowana przy każdym wejściu w obsługę z wiązaniem
        /// o wyższym liczniku niż ostatnie obsługiwane, więc każde uruchomienie i każde nowe
        /// wiązanie ma inną (K18.6). Widok ją podaje, podpis wywołania ją obejmuje, a wywołanie
        /// podpisane dla innej dostaje odmowę [`Reason::OtherGuard`]: pusta pamięć nonce po
        /// restarcie ani powrót wiązania nie przepuszczą wywołania, które przyjęła dawna
        /// instancja.
        instance: [u8; INSTANCE_LENGTH],
        /// Token strażnika, który usługa czyta z pliku (`korea::caller::GuardTokenFile`).
        token: GuardToken,
        /// Licznik wiązania usługi z tym strażnikiem, do którego należy instancja.
        sequence: u64,
    },
    /// Wiązanie usługi nie wskazuje tego strażnika (FW-316, K18.6): odmawia wywołań, ale proces,
    /// klucz stanu, pamięć nonce, token i jego plik zostają; mija, gdy migawka da wiązanie z tym
    /// strażnikiem.
    Unbound {
        /// Licznik wiązania, które strażnik widzi; 0, gdy żadnego.
        sequence: u64,
        /// Opis wiązania dla dziennika.
        reason: String,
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
            Self::Unbound { sequence, .. } => Some(unbound_detail(*sequence)),
            Self::Refusing { .. } => {
                Some("the guard refuses all calls until its operator starts it anew")
            }
        }
    }

    /// Odmowa wywołania w tym stanie: [`Reason::Unbound`] z licznikiem wiązania w
    /// [`Stage::Unbound`], [`Reason::NotServing`] w każdym innym; `None` w [`Stage::Serving`].
    pub fn refused(&self) -> Option<Refusal> {
        match self {
            Self::Unbound { sequence, .. } => Some(Refusal::unbound(*sequence)),
            stage => stage
                .refusal()
                .map(|detail| Refusal::new(Reason::NotServing, detail)),
        }
    }

    /// Stan z powodem, dla dziennika i komórki; `None` w [`Stage::Serving`].
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::AwaitingSecrets => Some("the guard awaits its secrets".to_owned()),
            Self::Starting { reason } => Some(format!("the guard is starting: {reason}")),
            Self::Serving { .. } => None,
            Self::Unbound { .. } => Some(
                "the guard is unbound: the binding of its service does not point to it".to_owned(),
            ),
            Self::Refusing { reason } => Some(format!("the guard refuses all calls: {reason}")),
        }
    }
}
