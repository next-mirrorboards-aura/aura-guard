//! Bramka polityki usługi za strażnikiem (KP3; FW-249, FW-256, FW-282): polityka, którą usługa
//! przypięła w aurze, przeczytana z dowodem z tej samej wysokości co korzeń migawki.
//!
//! [`crate::ledger::ProvenLedger`] liczy bramkę w tle razem z migawką i publikuje obie naraz:
//! tożsamość usługi z łańcucha Mirrorboards, jej przypięcie w magazynie `catalog` aury, głowę
//! przypiętej polityki i jej treść w magazynie `policy`. Ten moduł trzyma kroki bez wejścia
//! i wyjścia: co z udowodnionych bajtów wynika dla bramki. Fakt udowodniony daje bramkę
//! gotową albo niegotową ([`Unready`]); błąd węzła albo dowodu nie jest faktem i odrzuca całe
//! odświeżenie w ledgerze.
//!
//! Strażnik nie zna ról dzwoniącego w obiektach usługi (do KP6), więc ocenia z rolami
//! nieznanymi, dolnym oszacowaniem. Jedynym miejscem tego trybu jest [`caller`]: KP6 zmienia je
//! jednym cięciem, a test pilnuje, że w źródłach strażnika jest jedno takie użycie.

use std::sync::Arc;

use aura_chain_sdk::proto::aura::catalog::v1::Pin;
use aura_policy::{Act, Caller, Decision, Identity, Kind, Policies, Roles, decide};
use sha2::{Digest, Sha256};

/// Bramka jednej migawki: epoka, stan i wiązanie usługi z tej samej wysokości.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    epoch: u64,
    state: GateState,
    bound: Bound,
}

impl Gate {
    /// Bramka w epoce `epoch` w stanie `state` z wiązaniem `bound`.
    pub fn new(epoch: u64, state: GateState, bound: Bound) -> Self {
        Self {
            epoch,
            state,
            bound,
        }
    }

    /// Epoka: rośnie przy każdej zmianie stanu bramki albo wiązania.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Stan bramki.
    pub fn state(&self) -> &GateState {
        &self.state
    }

    /// Wiązanie usługi z najmem (FW-316): strażnik obsługuje tylko wtedy, gdy wskazuje jego
    /// ([`Bound::Ours`]).
    pub fn bound(&self) -> Bound {
        self.bound
    }
}

/// Stan bramki: przypięta polityka gotowa do oceny albo powód, dla którego jej nie ma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateState {
    /// Przypięta polityka przeczytana i sprawdzona.
    Ready(Ready),
    /// Usługa nie ma ważnej przypiętej polityki: każde wywołanie dostaje odmowę (FW-249).
    Unready(Unready),
}

/// Przypięta polityka usługi, przeczytana z dowodem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    /// Numer tożsamości usługi.
    pub service: u64,
    /// Licznik przypięć usługi z przypięcia.
    pub pin_sequence: u64,
    /// Numer przypiętej polityki.
    pub policy: u64,
    /// Wersja treści z głowy.
    pub version: u64,
    /// SHA-256 treści z głowy.
    pub hash: [u8; 32],
    /// Treść przeczytana silnikiem polityk.
    pub policies: Arc<Policies>,
}

/// Powód, dla którego usługa nie ma ważnej przypiętej polityki. Opisy są stałe: nie niosą
/// numerów ani treści polityki, więc mogą iść do dzwoniącego.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unready {
    /// Łańcuch Mirrorboards nie ma tożsamości usługi.
    #[error("the chain has no identity of the service")]
    ServiceUnknown,
    /// Usługa jest tożsamością najwyższego poziomu: nie ma przestrzeni, do której należałaby
    /// jej polityka (FW-282).
    #[error("the service is a top-level identity, which has no namespace to own its policy")]
    TopLevelService,
    /// Usługa nigdy nie przypięła polityki.
    #[error("the service pins no policy")]
    NotPinned,
    /// Usługa odpięła politykę: wpis przypięcia z `policy` 0 zostaje, a jego licznik przypięć
    /// i odpięć (`sequence`, od 1) to licznik odpięcia.
    #[error("the service unpinned its policy")]
    Unpinned {
        /// `sequence` wpisu przypięcia z odpięciem.
        sequence: u64,
    },
    /// Udowodnione bajty przypięcia nie są przypięciem.
    #[error("aura holds a pin of the service that does not decode")]
    UnreadablePin,
    /// Przypięcie dowiedziono z innego łańcucha Mirrorboards niż łańcuch strażnika.
    #[error("the pin of the service was proven from another Mirrorboards chain")]
    PinOfAnotherChain,
    /// Przypięcie dowiedziono przez innego klienta mirrorlink niż klient migawki.
    #[error("the pin of the service was proven through another Mirrorboards client of aura")]
    PinOfAnotherClient,
    /// Przypięcie podpisał inny klucz niż bieżący klucz tożsamości usługi.
    #[error("the pin of the service was signed by another key than the key of the service")]
    PinOfAnotherKey,
    /// Aura daje przypięcie starsze niż to, które strażnik już widział.
    #[error("aura gives an older pin of the service than the guard saw")]
    OlderPin,
    /// Aura daje inne przypięcie o tym samym liczniku niż to, które strażnik już widział.
    #[error("aura gives another pin of the service of the same sequence than the guard saw")]
    ConflictingPin,
    /// Aura nie ma wpisu przypiętej polityki.
    #[error("aura has no entry of the pinned policy")]
    PolicyUnknown,
    /// Udowodnione bajty głowy nie są głową.
    #[error("aura holds a head of the pinned policy that does not decode")]
    UnreadableHead,
    /// Przypięta polityka nie ma jeszcze treści (wersja 0).
    #[error("the pinned policy has no content")]
    NoContent,
    /// Właściciel przypiętej polityki nie jest przestrzenią usługi (FW-282).
    #[error("the pinned policy is not of the namespace of the service")]
    PolicyOfAnotherOwner,
    /// Aura daje wersję polityki starszą niż ta, którą strażnik już widział (FW-256).
    #[error("aura gives an older version of the pinned policy than the guard saw")]
    OlderVersion,
    /// Aura daje inną treść tej samej wersji niż ta, którą strażnik już widział.
    #[error(
        "aura gives another content of the same version of the pinned policy than the guard saw"
    )]
    ConflictingVersion,
    /// Aura dowodzi braku treści polityki, której głowa ma wersję.
    #[error("aura has no content of the pinned policy")]
    ContentMissing,
    /// Skrót treści nie jest skrótem z głowy.
    #[error("the content of the pinned policy does not have the hash of its head")]
    ContentOfAnotherHash,
    /// Treści nie da się przeczytać (FW-256).
    #[error("the content of the pinned policy does not decode")]
    UnreadableContent,
    /// Treść nazywa inny numer, właściciela albo wersję niż jej wpis.
    #[error(
        "the content of the pinned policy names another policy, owner or version than its entry"
    )]
    ContentOfAnotherEntry,
    /// Katalog aury nie ma wpisu typu usługi w wersji, którą strażnik obsługuje (FW-311).
    #[error("the catalog of aura has no entry of the type and version the guard serves")]
    NoCatalogEntry,
    /// Udowodnione bajty spod klucza wpisu katalogu nie są wpisem tego typu i tej wersji.
    #[error(
        "aura holds a catalog entry of the type and version the guard serves that does not decode"
    )]
    UnreadableCatalogEntry,
}

/// Wiązanie usługi z najmem w katalogu aury (FW-316, K18.6), z dowodem z tej samej wysokości co
/// bramka migawki: czy wskazuje ten strażnik, a jeśli nie, dlaczego. Nie niesie najmu ani
/// żadnej wartości z wpisu poza licznikiem, więc jego opis może iść do dziennika i do komórki.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Bound {
    /// Wiązanie podpisane bieżącym kluczem usługi wskazuje najem, usługę manifestu i skrót
    /// konfiguracji tego strażnika.
    #[error("the binding {sequence} of the service points to this guard")]
    Ours {
        /// Licznik wiązania.
        sequence: u64,
    },
    /// Wiązanie wskazuje inny najem, inną usługę manifestu albo inną konfigurację strażnika.
    #[error("the binding {sequence} of the service points to another {what}")]
    Elsewhere {
        /// Licznik wiązania.
        sequence: u64,
        /// Pierwsze pole celu, które się nie zgadza.
        what: &'static str,
    },
    /// Wiązanie nie mówi, który najem obsługuje usługę: odwołane, z innego łańcucha albo
    /// podpisane innym kluczem niż bieżący klucz usługi.
    #[error("{why} (binding {sequence})")]
    NotServing {
        /// Licznik wiązania.
        sequence: u64,
        /// Dlaczego.
        why: aura_chain_sdk::binding::NotServing,
    },
    /// Aura dowodzi, że usługi nigdy nie wiązano.
    #[error("the service was never bound to a lease")]
    Never,
    /// Aura daje wiązanie starsze niż to, które strażnik już widział, albo dowód braku po nim
    /// (zapadka): węzeł kłamie albo się myli.
    #[error("aura gives an older binding of the service than the guard saw (binding {sequence})")]
    Older {
        /// Licznik wiązania z aury; 0 przy dowodzie braku.
        sequence: u64,
    },
    /// Aura daje inną treść wiązania o tym samym liczniku niż ta, którą strażnik już widział.
    #[error(
        "aura gives another binding of the service of the same sequence than the guard saw (binding {sequence})"
    )]
    Conflicting {
        /// Licznik wiązania.
        sequence: u64,
    },
    /// Udowodnione bajty spod klucza wiązania nie są wiązaniem.
    #[error("aura holds a binding of the service that does not decode")]
    Unreadable,
    /// Migawka nie ma tożsamości usługi, więc strażnik nie ocenia wiązania; dawne wiązanie nie
    /// obowiązuje.
    #[error("the guard checks no binding without the identity of the service")]
    Unchecked,
}

impl Bound {
    /// Licznik wiązania, które wskazuje ten strażnik; `None` w każdym innym stanie.
    pub fn ours(&self) -> Option<u64> {
        match self {
            Self::Ours { sequence } => Some(*sequence),
            _ => None,
        }
    }

    /// Licznik wiązania, które strażnik widzi; 0, gdy żadnego nie widzi.
    pub fn sequence(&self) -> u64 {
        match self {
            Self::Ours { sequence }
            | Self::Elsewhere { sequence, .. }
            | Self::NotServing { sequence, .. }
            | Self::Older { sequence }
            | Self::Conflicting { sequence } => *sequence,
            Self::Never | Self::Unreadable | Self::Unchecked => 0,
        }
    }
}

/// Fakty o tożsamości usługi z łańcucha, których potrzebuje bramka.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Service<'a> {
    /// Numer tożsamości.
    pub number: u64,
    /// Numer właściciela; 0 dla tożsamości najwyższego poziomu.
    pub owner: u64,
    /// Bieżący klucz tożsamości.
    pub key: &'a [u8],
}

impl Service<'_> {
    /// Przestrzeń usługi, do której musi należeć jej polityka.
    pub(crate) fn namespace(&self) -> Result<u64, Unready> {
        match self.owner {
            0 => Err(Unready::TopLevelService),
            owner => Ok(owner),
        }
    }
}

/// Wpis katalogu typu `type` w wersji `version` z udowodnionych bajtów: `None` to dowiedziony
/// brak wpisu.
pub(crate) fn read_entry(bytes: Option<&[u8]>, r#type: &str, version: u64) -> Result<(), Unready> {
    let bytes = bytes.ok_or(Unready::NoCatalogEntry)?;
    aura_chain_sdk::catalog::decode_entry(bytes, r#type, version)
        .map(drop)
        .ok_or(Unready::UnreadableCatalogEntry)
}

/// Przypięcie z udowodnionych bajtów: `None` to dowiedziony brak wpisu.
pub(crate) fn read_pin(bytes: Option<&[u8]>) -> Result<Pin, Unready> {
    let bytes = bytes.ok_or(Unready::NotPinned)?;
    let pin = aura_chain_sdk::catalog::decode_pin(bytes).ok_or(Unready::UnreadablePin)?;
    // Każde przyjęte przypięcie i odpięcie ma licznik od 1.
    if pin.sequence == 0 {
        return Err(Unready::UnreadablePin);
    }
    Ok(pin)
}

/// Numer polityki, gdy przypięcie służy usłudze `service` przez klienta `client_id` łańcucha
/// `chain_id`. Łańcuch, klient i klucz przed odpięciem: odpięcie starym kluczem mówi o innym
/// kluczu, nie o zwykłym odpięciu.
pub(crate) fn pinned_policy(
    pin: &Pin,
    service: &Service<'_>,
    chain_id: &str,
    client_id: &str,
) -> Result<u64, Unready> {
    if pin.mirrorboards_chain_id != chain_id {
        return Err(Unready::PinOfAnotherChain);
    }
    if pin.client_id != client_id {
        return Err(Unready::PinOfAnotherClient);
    }
    if pin.key != service.key {
        return Err(Unready::PinOfAnotherKey);
    }
    if pin.policy == 0 {
        return Err(Unready::Unpinned {
            sequence: pin.sequence,
        });
    }
    Ok(pin.policy)
}

/// Głowa przypiętej polityki: wersja i skrót treści.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Head {
    pub version: u64,
    pub hash: [u8; 32],
}

/// Głowa z udowodnionych bajtów, gdy polityka należy do przestrzeni `namespace` i ma treść.
pub(crate) fn read_head(bytes: Option<&[u8]>, namespace: u64) -> Result<Head, Unready> {
    let bytes = bytes.ok_or(Unready::PolicyUnknown)?;
    let head = aura_chain_sdk::policy::decode_head(bytes).ok_or(Unready::UnreadableHead)?;
    if head.version == 0 {
        return Err(Unready::NoContent);
    }
    let hash = <[u8; 32]>::try_from(head.hash.as_slice()).map_err(|_| Unready::UnreadableHead)?;
    if head.owner != namespace {
        return Err(Unready::PolicyOfAnotherOwner);
    }
    Ok(Head {
        version: head.version,
        hash,
    })
}

/// Treść polityki `policy` przestrzeni `namespace` z udowodnionych bajtów, gdy ma skrót i wersję
/// z głowy `head` i nazywa ten sam wpis.
pub(crate) fn read_content(
    bytes: Option<&[u8]>,
    policy: u64,
    namespace: u64,
    head: &Head,
) -> Result<Policies, Unready> {
    let bytes = bytes.ok_or(Unready::ContentMissing)?;
    if <[u8; 32]>::from(Sha256::digest(bytes)) != head.hash {
        return Err(Unready::ContentOfAnotherHash);
    }
    let policies = Policies::decode(&[bytes]).map_err(|_| Unready::UnreadableContent)?;
    // Jedna treść to dokładnie jedna polityka, ta z głowy.
    let named = matches!(
        policies.policies(),
        [read] if read.id() == policy && read.owner() == namespace && read.version() == head.version
    );
    if !named {
        return Err(Unready::ContentOfAnotherEntry);
    }
    Ok(policies)
}

/// Dzwoniący dla oceny: numer i właściciel z rekordu tożsamości łańcucha, rodzaj z delegacji, role
/// nieznane do KP6.
/// Fakty, których silnik nie przyjmuje (zero, sam swój właściciel), to `None`.
pub(crate) fn caller(number: u64, owner: u64, kind: Kind) -> Option<Caller> {
    let identity = match owner {
        0 => Identity::TopLevel(number),
        owner => Identity::Member { id: number, owner },
    };
    Caller::new(identity, Roles::Unknown, kind).ok()
}

/// Odmowa polityki: dlaczego bramka nie wpuszcza wywołania.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Denied {
    /// Ścieżka nie jest nazwą metody w składni polityk (FW-277).
    #[error("the path is not a method name of a policy")]
    Method,
    /// Łańcuch daje fakty o dzwoniącym, których silnik nie przyjmuje.
    #[error("the chain gives facts of the caller a policy cannot judge")]
    Caller,
    /// Polityka nie wpuszcza dzwoniącego do tej metody.
    #[error("the policy of the service does not let the caller call this method")]
    Policy,
}

/// Ocena wywołania metody `path` przez tożsamość `number` właściciela `owner`, z delegacją rodzaju
/// `kind`, przypiętą polityką `ready`: ścieżka bez żadnej normalizacji, ta sama, którą strażnik przekazuje usłudze. To
/// jedyne miejsce decyzji strażnika: strumień (np. `watch`) też idzie tu jako `call` metody, do
/// osobnego kroku FW-286 (zgoda także na `subscribe` zdarzeń, które metoda strumienia dosyła).
pub(crate) fn admits(
    ready: &Ready,
    number: u64,
    owner: u64,
    kind: Kind,
    path: &str,
) -> Result<(), Denied> {
    let act = Act::call(path).map_err(|_| Denied::Method)?;
    let caller = caller(number, owner, kind).ok_or(Denied::Caller)?;
    match decide(&ready.policies, &caller, act) {
        Decision::Allow => Ok(()),
        Decision::Deny => Err(Denied::Policy),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_chain_sdk::proto::aura::policy::v1::PolicyHead;
    use buffa::Message;

    const KEY: [u8; 33] = [2; 33];

    fn service() -> Service<'static> {
        Service {
            number: 7,
            owner: 5,
            key: &KEY,
        }
    }

    fn pin(policy: u64, sequence: u64) -> Pin {
        Pin {
            policy,
            sequence,
            mirrorboards_chain_id: "mirrorboards-test".to_owned(),
            client_id: "07-tendermint-0".to_owned(),
            key: KEY.to_vec(),
            ..Default::default()
        }
    }

    fn head(owner: u64, version: u64, hash: Vec<u8>) -> Vec<u8> {
        PolicyHead {
            admin: "akash1admin".to_owned(),
            owner,
            version,
            hash,
            ..Default::default()
        }
        .encode_to_vec()
    }

    /// Kanoniczna polityka: jedna reguła zgody na wywołanie każdej metody dla przestrzeni
    /// `namespace` (pola w kolejności numerów, jak koder kanoniczny).
    fn content(id: u64, owner: u64, version: u64, namespace: u64) -> Vec<u8> {
        content_of(id, owner, version, namespace, None)
    }

    /// To samo z zgodą tylko na metodę `method`, gdy jest.
    fn content_of(
        id: u64,
        owner: u64,
        version: u64,
        namespace: u64,
        method: Option<&str>,
    ) -> Vec<u8> {
        let call = match method {
            // What.call_all = All {}
            None => vec![0x12, 0x00],
            // What.call_methods = Methods { names: [method] }
            Some(method) => {
                let name = method.as_bytes();
                let length = u8::try_from(name.len()).unwrap();
                let mut call = vec![0x1a, length + 2, 0x0a, length];
                call.extend_from_slice(name);
                call
            }
        };
        let namespaces = [0x0a, 0x01, u8::try_from(namespace).unwrap()]; // Namespaces.ids
        let mut rule = vec![0x08, 0x01, 0x1a, 0x03]; // effect ALLOW, who = namespaces
        rule.extend_from_slice(&namespaces);
        rule.extend_from_slice(&[0x32, u8::try_from(call.len()).unwrap()]); // what
        rule.extend_from_slice(&call);
        let mut policy = vec![
            0x08,
            u8::try_from(id).unwrap(),
            0x10,
            u8::try_from(owner).unwrap(),
            0x18,
            u8::try_from(version).unwrap(),
            0x22,
            u8::try_from(rule.len()).unwrap(),
        ];
        policy.extend_from_slice(&rule);
        policy
    }

    fn hash(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    #[test]
    fn a_pin_is_proven_present_decodable_and_counted() {
        assert_eq!(read_pin(None), Err(Unready::NotPinned));
        assert_eq!(read_pin(Some(&[0xff])), Err(Unready::UnreadablePin));
        assert_eq!(
            read_pin(Some(&pin(1, 0).encode_to_vec())),
            Err(Unready::UnreadablePin)
        );
        assert_eq!(read_pin(Some(&pin(1, 3).encode_to_vec())), Ok(pin(1, 3)));
    }

    #[test]
    fn a_pin_serves_the_service_only_of_this_chain_client_and_key() {
        let ok = pinned_policy(
            &pin(4, 1),
            &service(),
            "mirrorboards-test",
            "07-tendermint-0",
        );
        assert_eq!(ok, Ok(4));
        let at =
            |pin: &Pin, chain: &str, client: &str| pinned_policy(pin, &service(), chain, client);
        assert_eq!(
            at(&pin(0, 2), "mirrorboards-test", "07-tendermint-0"),
            Err(Unready::Unpinned { sequence: 2 })
        );
        assert_eq!(
            at(&pin(4, 1), "mirrorboards-other", "07-tendermint-0"),
            Err(Unready::PinOfAnotherChain)
        );
        assert_eq!(
            at(&pin(4, 1), "mirrorboards-test", "07-tendermint-1"),
            Err(Unready::PinOfAnotherClient)
        );
        let mut other = pin(4, 1);
        other.key[0] = 3;
        assert_eq!(
            at(&other, "mirrorboards-test", "07-tendermint-0"),
            Err(Unready::PinOfAnotherKey)
        );
        // Odpięcie innym kluczem, innego łańcucha albo klienta mówi o tym, nie o odpięciu.
        let mut unpinned = pin(0, 2);
        unpinned.key[0] = 3;
        assert_eq!(
            at(&unpinned, "mirrorboards-test", "07-tendermint-0"),
            Err(Unready::PinOfAnotherKey)
        );
        assert_eq!(
            at(&pin(0, 2), "mirrorboards-other", "07-tendermint-0"),
            Err(Unready::PinOfAnotherChain)
        );
        assert_eq!(
            at(&pin(0, 2), "mirrorboards-test", "07-tendermint-1"),
            Err(Unready::PinOfAnotherClient)
        );
    }

    #[test]
    fn a_top_level_service_has_no_namespace_for_a_policy() {
        assert_eq!(service().namespace(), Ok(5));
        let top = Service {
            owner: 0,
            ..service()
        };
        assert_eq!(top.namespace(), Err(Unready::TopLevelService));
    }

    #[test]
    fn a_head_has_content_of_the_namespace_of_the_service() {
        let good = head(5, 2, vec![9; 32]);
        assert_eq!(
            read_head(Some(&good), 5),
            Ok(Head {
                version: 2,
                hash: [9; 32]
            })
        );
        assert_eq!(read_head(None, 5), Err(Unready::PolicyUnknown));
        assert_eq!(read_head(Some(&[0xff]), 5), Err(Unready::UnreadableHead));
        assert_eq!(
            read_head(Some(&head(5, 0, Vec::new())), 5),
            Err(Unready::NoContent)
        );
        assert_eq!(
            read_head(Some(&head(5, 2, vec![9; 31])), 5),
            Err(Unready::UnreadableHead)
        );
        assert_eq!(
            read_head(Some(&head(6, 2, vec![9; 32])), 5),
            Err(Unready::PolicyOfAnotherOwner)
        );
    }

    #[test]
    fn a_content_has_the_hash_and_names_its_entry() {
        let bytes = content(4, 5, 2, 5);
        let head = Head {
            version: 2,
            hash: hash(&bytes),
        };
        let policies = read_content(Some(&bytes), 4, 5, &head).unwrap();
        assert_eq!(policies.policies().len(), 1);

        assert_eq!(
            read_content(None, 4, 5, &head),
            Err(Unready::ContentMissing)
        );
        let other = content(4, 5, 2, 6);
        assert_eq!(
            read_content(Some(&other), 4, 5, &head),
            Err(Unready::ContentOfAnotherHash)
        );
        let unreadable = [0x08, 0x04];
        let at = |bytes: &[u8], policy, namespace, version| {
            read_content(
                Some(bytes),
                policy,
                namespace,
                &Head {
                    version,
                    hash: hash(bytes),
                },
            )
        };
        assert_eq!(at(&unreadable, 4, 5, 2), Err(Unready::UnreadableContent));
        assert_eq!(at(&bytes, 3, 5, 2), Err(Unready::ContentOfAnotherEntry));
        assert_eq!(at(&bytes, 4, 6, 2), Err(Unready::ContentOfAnotherEntry));
        assert_eq!(at(&bytes, 4, 5, 3), Err(Unready::ContentOfAnotherEntry));
    }

    fn ready(namespace: u64) -> Ready {
        ready_of(content(4, 5, 2, namespace))
    }

    fn ready_of(bytes: Vec<u8>) -> Ready {
        Ready {
            service: 7,
            pin_sequence: 1,
            policy: 4,
            version: 2,
            hash: hash(&bytes),
            policies: Arc::new(Policies::decode(&[&bytes]).unwrap()),
        }
    }

    #[test]
    fn the_policy_admits_a_call_by_the_exact_path() {
        let ready = ready(5);
        assert_eq!(
            admits(&ready, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Ok(())
        );
        assert_eq!(
            admits(&ready, 5, 0, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Ok(())
        );
        assert_eq!(
            admits(&ready, 9, 6, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Err(Denied::Policy)
        );
        for path in [
            "/xboards.echo.v1.Echo/Say/",
            "//xboards.echo.v1.Echo/Say",
            "/xboards.echo.v1.Echo/%53ay",
            "xboards.echo.v1.Echo/Say",
            "",
        ] {
            assert_eq!(
                admits(&ready, 9, 5, Kind::Client, path),
                Err(Denied::Method),
                "{path:?}"
            );
        }
        // Zgoda na jedną metodę: inna wielkość liter to inna metoda.
        let one = ready_of(content_of(4, 5, 2, 5, Some("/xboards.echo.v1.Echo/Say")));
        assert_eq!(
            admits(&one, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Ok(())
        );
        for path in [
            "/xboards.echo.v1.Echo/say",
            "/Xboards.echo.v1.Echo/Say",
            "/xboards.echo.v1.Echo/Watch",
        ] {
            assert_eq!(
                admits(&one, 9, 5, Kind::Client, path),
                Err(Denied::Policy),
                "{path:?}"
            );
        }
        assert_eq!(
            admits(&ready, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/%53ay"),
            Err(Denied::Method)
        );
        assert_eq!(
            admits(&ready, 5, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Err(Denied::Caller)
        );
        assert_eq!(
            admits(&ready, 0, 0, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Err(Denied::Caller)
        );
    }

    #[test]
    fn a_deny_for_a_role_stops_every_caller_while_roles_are_unknown() {
        // Zgoda dla każdego i zakaz dla roli `blocked` (Participants, pole 4) na każdą metodę.
        let allow = [0x08, 0x01, 0x2a, 0x00, 0x32, 0x02, 0x12, 0x00];
        let deny = [
            0x08, 0x02, 0x22, 0x09, 0x0a, 0x07, b'b', b'l', b'o', b'c', b'k', b'e', b'd', 0x32,
            0x02, 0x12, 0x00,
        ];
        let mut policy = vec![0x08, 0x04, 0x10, 0x05, 0x18, 0x02];
        for rule in [&allow[..], &deny[..]] {
            policy.extend_from_slice(&[0x22, u8::try_from(rule.len()).unwrap()]);
            policy.extend_from_slice(rule);
        }
        let ready = ready_of(policy);
        assert_eq!(
            admits(&ready, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
            Err(Denied::Policy)
        );
    }

    #[test]
    fn the_guard_judges_roles_as_unknown_in_one_place() {
        // KP6 zmienia tryb ról strażnika jednym cięciem: jedno użycie w całym strażniku.
        let sources = [
            include_str!("at.rs"),
            include_str!("bin/aura-guard-shared.rs"),
            include_str!("caller.rs"),
            include_str!("check.rs"),
            include_str!("clock.rs"),
            include_str!("config.rs"),
            include_str!("gate.rs"),
            include_str!("guard.rs"),
            include_str!("ledger.rs"),
            include_str!("lib.rs"),
            include_str!("life.rs"),
            include_str!("listens.rs"),
            include_str!("local.rs"),
            include_str!("memory.rs"),
            include_str!("nonces.rs"),
            include_str!("paced.rs"),
            include_str!("quota.rs"),
            include_str!("ratchet.rs"),
            include_str!("reads.rs"),
            include_str!("refusal.rs"),
            include_str!("registry.rs"),
            include_str!("response.rs"),
            include_str!("shared.rs"),
            include_str!("stage.rs"),
            include_str!("state.rs"),
            include_str!("trust.rs"),
            include_str!("waiting.rs"),
        ];
        let needle = ["Roles", "::Unknown"].concat();
        let uses: usize = sources
            .iter()
            .map(|source| source.matches(needle.as_str()).count())
            .sum();
        assert_eq!(uses, 1);
        let files = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
            .unwrap()
            .count();
        assert_eq!(files, sources.len(), "every source of the guard is counted");
    }
}
