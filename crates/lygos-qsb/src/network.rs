//! The networks a vault is derived for. Adapted from the PQB crate's `network.rs` (origin/feat/quantum-copy), with
//! signet added for staging's Mutinynet.

use serde::{Deserialize, Serialize};

use crate::QsbError;

/// A network, by the label the derivation path and the server use. Mainnet is `"mainnet"`, never `"bitcoin"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// `"mainnet"`, hrp `bc`.
    Mainnet,
    /// `"testnet4"`, hrp `tb`.
    Testnet4,
    /// `"signet"`, hrp `tb`: staging's Mutinynet.
    Signet,
    /// `"regtest"`, hrp `bcrt`.
    Regtest,
}

impl Network {
    /// Every network.
    pub const ALL: [Self; 4] = [Self::Mainnet, Self::Testnet4, Self::Signet, Self::Regtest];

    /// The label: part of every vault's derivation label, so it never changes.
    pub fn label(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet4 => "testnet4",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    /// The label back to the network, exactly: no case folding, no aliases.
    pub fn from_label(label: &str) -> Result<Self, QsbError> {
        Self::ALL
            .into_iter()
            .find(|n| n.label() == label)
            .ok_or_else(|| QsbError::Unknown {
                what: "network",
                value: label.to_owned(),
            })
    }

    /// The `bitcoin` network whose address rules (hrp) this network uses.
    pub fn address_network(self) -> bitcoin::Network {
        match self {
            Self::Mainnet => bitcoin::Network::Bitcoin,
            Self::Testnet4 => bitcoin::Network::Testnet4,
            Self::Signet => bitcoin::Network::Signet,
            Self::Regtest => bitcoin::Network::Regtest,
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}
