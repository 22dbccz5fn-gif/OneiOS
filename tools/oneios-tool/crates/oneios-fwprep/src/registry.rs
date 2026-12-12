// SPDX-License-Identifier: GPL-3.0-or-later

//! The IOKit registry and flattened DeviceTree reader from iDroid's registry.go.

// OSSerializeBinary values are ordered and retain their original number widths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Str(Vec<u8>),
    Data(Vec<u8>),
    Num(u64),
    U32(u64),
    Bool(bool),
    Array(VArray),
    Dict(VDict),
}

pub type VArray = Vec<Value>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kv {
    pub k: Vec<u8>,
    pub v: Value,
}

pub fn kv(k: impl AsRef<[u8]>, v: Value) -> Kv {
    Kv { k: k.as_ref().to_vec(), v }
}

pub fn v_str(s: impl AsRef<[u8]>) -> Value {
    Value::Str(s.as_ref().to_vec())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VDict(pub Vec<Kv>);

impl VDict {
    pub fn get(&self, k: impl AsRef<[u8]>) -> Option<&Value> {
        self.0.iter().find(|e| e.k == k.as_ref()).map(|e| &e.v)
    }

    pub fn get_mut(&mut self, k: impl AsRef<[u8]>) -> Option<&mut Value> {
        self.0.iter_mut().find(|e| e.k == k.as_ref()).map(|e| &mut e.v)
    }

    pub fn set(&mut self, k: impl AsRef<[u8]>, v: Value) {
        if let Some(entry) = self.get_mut(&k) {
            *entry = v;
        } else {
            self.0.push(kv(k, v));
        }
    }

    pub fn del(&mut self, k: impl AsRef<[u8]>) {
        if let Some(i) = self.0.iter().position(|e| e.k == k.as_ref()) {
            self.0.remove(i);
        }
    }
}

#[derive(Clone, Debug)]
pub struct DtProp {
    pub name: String,
    pub value: Vec<u8>,
    pub placeholder: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DtNode {
    pub props: Vec<DtProp>,
    pub children: Vec<DtNode>,
}

impl DtNode {
    pub fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props.iter().find(|p| p.name == name).map(|p| p.value.as_slice())
    }
}

#[derive(Clone, Debug)]
pub struct RegNode {
    pub name: String,
    pub class: String,
    pub chain: Vec<String>,
    pub planes: u64,
    pub props: VDict,
    pub id: u64,
    pub children: Vec<RegNode>,
}

#[derive(Default)]
pub struct Ids {
    pub next: u64,
}

impl Ids {
    pub fn take(&mut self) -> u64 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        id
    }
}

pub const BASE: &[&str] = &["IOService", "IORegistryEntry", "OSObject"];
pub const REMOVED: &[&str] = &["xART"];

pub fn cat(a: &[&str], b: &[&str]) -> Vec<String> {
    b.iter().chain(a).map(|s| (*s).into()).collect()
}

pub fn strs(s: &[impl AsRef<[u8]>]) -> Value {
    Value::Array(s.iter().map(v_str).collect())
}

pub fn u32(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

pub fn u64(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

pub use crate::util::cstr;

pub fn service(name: &str, cls: &str, chain: &[&str], props: VDict, id: &mut Ids) -> RegNode {
    let mut p = VDict(vec![
        kv("IOClass", v_str(cls)),
        kv("IOProviderClass", v_str("IOResources")),
        kv("IOMatchCategory", v_str(cls)),
        kv("IOUserClientClass", v_str(format!("{cls}UserClient"))),
    ]);
    for e in props.0 {
        p.set(e.k, e.v);
    }
    RegNode {
        name: name.into(),
        class: cls.into(),
        chain: cat(chain, &[cls]),
        planes: 1,
        props: p,
        id: id.take(),
        children: Vec::new(),
    }
}

pub fn node_value(n: &RegNode) -> Value {
    Value::Dict(VDict(vec![
        kv("name", v_str(&n.name)),
        kv("class", v_str(&n.class)),
        kv("chain", strs(&n.chain)),
        kv("id", Value::Num(n.id)),
        kv("planes", Value::Num(n.planes)),
        kv("props", Value::Dict(n.props.clone())),
        kv("children", Value::Array(n.children.iter().map(node_value).collect())),
    ]))
}
