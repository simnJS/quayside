//! Changements d'état JMAP diffusés après chaque écriture validée (EventSource du webmail).

use std::collections::BTreeMap;
use tokio::sync::broadcast;

/// Nouvel état des types modifiés d'un compte (`{"Email": "42", "Mailbox": "42"}`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateChange {
    pub account_id: String,
    pub changed: BTreeMap<&'static str, String>,
}

#[derive(Clone)]
pub struct Push {
    tx: broadcast::Sender<StateChange>,
}

impl Default for Push {
    fn default() -> Self {
        // Un abonné en retard perd des événements (Lagged) : le webmail recharge alors tout
        Self { tx: broadcast::channel(256).0 }
    }
}

impl Push {
    pub fn subscribe(&self) -> broadcast::Receiver<StateChange> {
        self.tx.subscribe()
    }

    pub fn send(&self, change: StateChange) {
        let _ = self.tx.send(change);
    }
}
