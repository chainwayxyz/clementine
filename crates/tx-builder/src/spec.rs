#[derive(Debug, Clone)]
pub enum SpendSpec<Leaf> {
    KeySpend {
        sighash_type: bitcoin::TapSighashType,
    },
    NamedLeaf {
        leaf: Leaf,
        sighash_type: bitcoin::TapSighashType,
    },
}

impl<Leaf> SpendSpec<Leaf> {
    pub fn key_spend(sighash_type: bitcoin::TapSighashType) -> Self {
        Self::KeySpend { sighash_type }
    }

    pub fn named_leaf(leaf: impl Into<Leaf>, sighash_type: bitcoin::TapSighashType) -> Self {
        Self::NamedLeaf {
            leaf: leaf.into(),
            sighash_type,
        }
    }

    pub fn sighash_type(&self) -> bitcoin::TapSighashType {
        match self {
            Self::KeySpend { sighash_type } | Self::NamedLeaf { sighash_type, .. } => *sighash_type,
        }
    }
}
