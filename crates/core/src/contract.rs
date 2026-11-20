use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContractId(pub String);

impl ContractId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl From<String> for ContractId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ContractId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl std::fmt::Display for ContractId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContractOrigin {
    LocalFile {
        path: String,
    },
    Compiler {
        name: String,
        version: String,
    },
    Deployed {
        chain_id: u64,
        block: BlockReference,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockReference {
    pub number: Option<u64>,
    pub hash: Option<String>,
}

impl BlockReference {
    pub fn by_number(number: u64) -> Self {
        Self {
            number: Some(number),
            hash: None,
        }
    }

    pub fn by_hash(hash: impl Into<String>) -> Self {
        Self {
            number: None,
            hash: Some(hash.into()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractCode {
    pub source: Option<String>,
    pub bytecode: Option<String>,
    pub deployed_bytecode: Option<String>,
}

impl ContractCode {
    pub fn source(source: impl Into<String>) -> Self {
        Self {
            source: Some(source.into()),
            bytecode: None,
            deployed_bytecode: None,
        }
    }

    pub fn bytecode(bytecode: impl Into<String>) -> Self {
        let bytecode = bytecode.into();
        Self {
            source: None,
            bytecode: Some(bytecode.clone()),
            deployed_bytecode: Some(bytecode),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractRecord {
    pub id: ContractId,
    pub name: Option<String>,
    pub address: Option<String>,
    pub origin: ContractOrigin,
    pub code: ContractCode,
}
