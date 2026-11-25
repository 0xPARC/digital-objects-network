//! The parts of the DON's Merkle trees one block's derivation reads, and the
//! databases that build and consume them.
//!
//! The guest loads a witness into a pod2 [`MemDB`] and runs the ordinary
//! container code on it. Nodes are rebuilt from their contents and values are
//! stored under their own raw form, so an entry the trees' roots do not
//! commit to can never be reached.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use pod2::{
    backends::plonky2::primitives::merkletree::{self, Intermediate, Leaf, Node},
    middleware::{
        EMPTY_HASH, Hash, RawValue, Value,
        containers::ContainerKind,
        db::{self, mem::MemDB},
    },
};
use serde::{Deserialize, Serialize};

/// A tree node by its contents only: the hash it is stored under is computed
/// from them when the witness is loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitnessNode {
    Leaf { key: RawValue, value: RawValue },
    Intermediate { left: Hash, right: Hash },
}

impl WitnessNode {
    fn into_node(self) -> Node {
        match self {
            Self::Leaf { key, value } => Node::Leaf(Leaf::new(key, value)),
            Self::Intermediate { left, right } => {
                Node::Intermediate(Intermediate::new(left, right))
            }
        }
    }

    fn from_node(node: &Node) -> Self {
        serde_json::to_value(node)
            .and_then(serde_json::from_value)
            .expect("a pod2 node carries its contents in its serialized form")
    }
}

/// A value preimage. The DON's trees hold only these kinds of value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitnessValue {
    Int(i64),
    String(String),
    Untyped(RawValue),
}

impl WitnessValue {
    fn into_value(self) -> Value {
        match self {
            Self::Int(int) => Value::from(int),
            Self::String(string) => Value::from(string),
            Self::Untyped(raw) => Value::from(raw),
        }
    }

    fn from_value(value: &Value) -> Self {
        if let Some(int) = value.as_int() {
            Self::Int(int)
        } else if let Some(string) = value.as_str() {
            Self::String(string.to_string())
        } else if value.is_untyped() {
            Self::Untyped(value.raw())
        } else {
            panic!("the DON's trees hold only ints, strings and untyped values, not {value}")
        }
    }
}

/// The tree nodes and value preimages one block's derivation reads that it
/// did not write itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockWitness {
    pub nodes: Vec<WitnessNode>,
    pub values: Vec<WitnessValue>,
}

impl BlockWitness {
    /// A database holding exactly the witness, every entry stored under the
    /// key its contents determine.
    pub fn into_db(self) -> anyhow::Result<MemDB> {
        let database = MemDB::new();
        let mut transaction = db::DB::tx(&database);
        for node in self.nodes {
            transaction.store_node(node.into_node())?;
        }
        for value in self.values {
            transaction.store_value(value.into_value())?;
        }
        db::TX::commit(transaction)?;
        Ok(database)
    }
}

/// Declares the kind of the container at `root`, which a root does not commit
/// to, so that it opens as that kind.
pub fn declare_kind(database: &dyn db::DB, root: Hash, kind: ContainerKind) -> anyhow::Result<()> {
    let mut transaction = db::DB::tx(database);
    transaction.update_kind(root, kind)?;
    db::TX::commit(transaction)
}

#[derive(Debug, Default)]
struct Recording {
    written_nodes: HashSet<Hash>,
    written_values: HashSet<RawValue>,
    read_nodes: HashMap<Hash, Node>,
    read_values: HashMap<RawValue, Value>,
}

impl Recording {
    fn node_read(&mut self, hash: Hash, node: &Option<Node>) {
        if let Some(node) = node
            && hash != EMPTY_HASH
            && !self.written_nodes.contains(&hash)
        {
            self.read_nodes.entry(hash).or_insert_with(|| node.clone());
        }
    }

    fn value_read(&mut self, raw: RawValue, value: &Option<Value>) {
        if let Some(value) = value
            && !self.written_values.contains(&raw)
        {
            self.read_values.entry(raw).or_insert_with(|| value.clone());
        }
    }
}

/// Wraps a complete database and records every node and value read from it
/// that was not written earlier through the wrapper: the witness of the
/// derivation run against it.
#[derive(Debug, Clone)]
pub struct RecordingDb {
    inner: Box<dyn db::DB>,
    recording: Arc<Mutex<Recording>>,
}

impl RecordingDb {
    pub fn new(inner: Box<dyn db::DB>) -> Self {
        Self {
            inner,
            recording: Arc::default(),
        }
    }

    pub fn witness(&self) -> BlockWitness {
        let recording = self.recording.lock().expect("not poisoned");
        BlockWitness {
            nodes: recording
                .read_nodes
                .values()
                .map(WitnessNode::from_node)
                .collect(),
            values: recording
                .read_values
                .values()
                .map(WitnessValue::from_value)
                .collect(),
        }
    }
}

impl merkletree::db::Read for RecordingDb {
    fn load_node(&self, hash: Hash) -> anyhow::Result<Option<Node>> {
        let node = self.inner.load_node(hash)?;
        self.recording
            .lock()
            .expect("not poisoned")
            .node_read(hash, &node);
        Ok(node)
    }
}

impl merkletree::db::DB for RecordingDb {
    fn tx<'a>(&'a self) -> Box<dyn merkletree::db::TX + 'a> {
        Box::new(RecordingTx {
            inner: db::DB::tx(self.inner.as_ref()),
            recording: self.recording.clone(),
        })
    }
}

impl db::Read for RecordingDb {
    fn load_value(&self, raw: RawValue) -> anyhow::Result<Option<Value>> {
        let value = self.inner.load_value(raw)?;
        self.recording
            .lock()
            .expect("not poisoned")
            .value_read(raw, &value);
        Ok(value)
    }

    fn load_kind(&self, root: Hash) -> anyhow::Result<Option<ContainerKind>> {
        self.inner.load_kind(root)
    }
}

impl db::DB for RecordingDb {
    fn clone_box(&self) -> Box<dyn db::DB> {
        Box::new(self.clone())
    }

    fn tx<'a>(&'a self) -> Box<dyn db::TX + 'a> {
        Box::new(RecordingTx {
            inner: db::DB::tx(self.inner.as_ref()),
            recording: self.recording.clone(),
        })
    }
}

struct RecordingTx<'a> {
    inner: Box<dyn db::TX + 'a>,
    recording: Arc<Mutex<Recording>>,
}

impl merkletree::db::Read for RecordingTx<'_> {
    fn load_node(&self, hash: Hash) -> anyhow::Result<Option<Node>> {
        let node = self.inner.load_node(hash)?;
        self.recording
            .lock()
            .expect("not poisoned")
            .node_read(hash, &node);
        Ok(node)
    }
}

impl merkletree::db::TX for RecordingTx<'_> {
    fn store_node(&mut self, node: Node) -> anyhow::Result<()> {
        self.recording
            .lock()
            .expect("not poisoned")
            .written_nodes
            .insert(node.hash());
        self.inner.store_node(node)
    }

    fn commit(self: Box<Self>) -> anyhow::Result<()> {
        db::TX::commit(self.inner)
    }
}

impl db::Read for RecordingTx<'_> {
    fn load_value(&self, raw: RawValue) -> anyhow::Result<Option<Value>> {
        let value = self.inner.load_value(raw)?;
        self.recording
            .lock()
            .expect("not poisoned")
            .value_read(raw, &value);
        Ok(value)
    }

    fn load_kind(&self, root: Hash) -> anyhow::Result<Option<ContainerKind>> {
        self.inner.load_kind(root)
    }
}

impl db::TX for RecordingTx<'_> {
    fn store_value(&mut self, value: Value) -> anyhow::Result<()> {
        self.recording
            .lock()
            .expect("not poisoned")
            .written_values
            .insert(value.raw());
        self.inner.store_value(value)
    }

    fn update_kind(&mut self, root: Hash, kind: ContainerKind) -> anyhow::Result<()> {
        self.inner.update_kind(root, kind)
    }

    fn commit(self: Box<Self>) -> anyhow::Result<()> {
        db::TX::commit(self.inner)
    }
}
