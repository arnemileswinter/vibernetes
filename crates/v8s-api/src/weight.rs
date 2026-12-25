//! What a document takes in memory once it is decoded, told from one pass over its text
//! that builds nothing: a small map takes hundreds of bytes for the eight of its text.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::value::MAX_DEPTH;

const VALUE: usize = size_of::<Value>();
const TEXT: usize = size_of::<String>();
/// The entries a node of a `BTreeMap` has room for, however few it holds.
const NODE_ENTRIES: usize = 11;
const NODE: usize = NODE_ENTRIES * (TEXT + VALUE) + 24;
/// An entry of a map of several nodes, which are little more than half full.
const ENTRY: usize = NODE / 5;
/// The least a list has room for, and how far it grows beyond what it holds.
const LIST: usize = 4;
const GROWTH: usize = 2;

/// The bytes a JSON text takes as a [`Value`]. For text that is not JSON, about those of
/// what is before the mistake.
#[must_use]
pub fn of_json(text: &[u8]) -> usize {
    let mut weight = Weight::new();
    let mut at = 0;
    while let Some(byte) = text.get(at) {
        at += 1;
        match byte {
            b'"' => {
                let start = at;
                while let Some(byte) = text.get(at).filter(|byte| **byte != b'"') {
                    at += if *byte == b'\\' { 2 } else { 1 };
                }
                weight.text(at - start);
                at += 1;
            }
            b'{' => {
                if !weight.open(true) {
                    break;
                }
            }
            b'[' => {
                if !weight.open(false) {
                    break;
                }
                let next = text[at..].iter().find(|byte| !byte.is_ascii_whitespace());
                if next != Some(&b']') {
                    weight.hold();
                }
            }
            b':' => weight.hold(),
            b',' if weight.in_list() => weight.hold(),
            b'}' | b']' => weight.close(),
            _ => {}
        }
    }
    weight.bytes
}

struct Open {
    map: bool,
    held: usize,
    /// In a map read node by node, whether the next one is the value of a key.
    value_next: bool,
    anchor: usize,
    /// The bytes before it.
    start: usize,
}

/// The weight of what was read so far, and the maps and lists that are open.
pub(crate) struct Weight {
    pub bytes: usize,
    open: Vec<Open>,
    anchored: BTreeMap<usize, usize>,
}

impl Weight {
    pub(crate) fn new() -> Self {
        Self {
            bytes: VALUE,
            open: Vec::new(),
            anchored: BTreeMap::new(),
        }
    }

    pub(crate) fn add(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes);
    }

    pub(crate) fn text(&mut self, len: usize) {
        self.add(TEXT + len);
    }

    /// Starts a map or a list; `false` where no reader goes deeper.
    pub(crate) fn open(&mut self, map: bool) -> bool {
        let room = self.open.len() < MAX_DEPTH;
        if room {
            self.open.push(Open {
                map,
                held: 0,
                value_next: false,
                anchor: 0,
                start: self.bytes,
            });
        }
        room
    }

    /// Ends the map or list opened last.
    pub(crate) fn close(&mut self) {
        if let Some(closed) = self.open.pop() {
            self.anchor(closed.anchor, closed.start);
        }
    }

    /// Reads what may turn out not to be what it was taken for: then nothing of it counts.
    pub(crate) fn attempt(&mut self, read: impl FnOnce(&mut Self) -> Option<()>) -> bool {
        let (bytes, depth) = (self.bytes, self.open.len());
        let done = read(self).is_some();
        if !done {
            self.bytes = bytes;
            self.open.truncate(depth);
        }
        done
    }

    /// The room of a list of `elements` beside that of what they hold.
    pub(crate) fn list(&mut self, elements: usize) {
        self.add(elements.max(LIST).saturating_mul(GROWTH * VALUE));
    }

    fn in_list(&self) -> bool {
        self.open.last().is_some_and(|open| !open.map)
    }

    /// One more entry or element of what was opened last.
    pub(crate) fn hold(&mut self) {
        let Some(open) = self.open.last_mut() else {
            return;
        };
        open.held += 1;
        let more = match (open.map, open.held) {
            (true, 1) => NODE,
            (true, held) if held <= NODE_ENTRIES => 0,
            (true, held) if held == NODE_ENTRIES + 1 => held * ENTRY,
            (true, _) => ENTRY,
            (false, 1) => LIST * VALUE,
            (false, held) if held <= LIST => 0,
            (false, _) => GROWTH * VALUE,
        };
        self.add(more);
    }

    /// One more node, which in a map is a key or the value of the key before.
    pub(crate) fn node(&mut self) {
        let is_value = self.open.last_mut().is_some_and(|open| {
            let is_value = open.map && open.value_next;
            open.value_next = open.map && !is_value;
            is_value
        });
        if !is_value {
            self.hold();
        }
    }

    /// Names the map or list opened last.
    pub(crate) fn name_open(&mut self, anchor: usize) {
        if let Some(open) = self.open.last_mut() {
            open.anchor = anchor;
        }
    }

    /// Names what was read since there were `start` bytes. The reader keeps a copy of it.
    pub(crate) fn anchor(&mut self, anchor: usize, start: usize) {
        if anchor != 0 {
            let bytes = self.bytes.saturating_sub(start);
            self.anchored.insert(anchor, bytes);
            self.add(bytes);
        }
    }

    pub(crate) fn repeat(&mut self, anchor: usize) {
        self.add(self.anchored.get(&anchor).copied().unwrap_or_default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::yaml;

    #[test]
    fn the_weight_follows_what_is_allocated() {
        assert_eq!(size_of::<Value>(), 32);
        assert_eq!(of_json(b"1"), VALUE);
        assert_eq!(of_json(b"{}"), VALUE);
        assert_eq!(of_json(b" [ ] "), VALUE);
        assert_eq!(of_json(br#""a\"b""#), VALUE + TEXT + 4);
        assert_eq!(of_json(br#"{"a":1}"#), VALUE + NODE + TEXT + 1);
        assert_eq!(of_json(b"[1,2,3,4]"), VALUE + 4 * VALUE);
        assert_eq!(of_json(b"[1,2,3,4,5]"), VALUE + 6 * VALUE);
        // Commas and brackets in a text are text.
        assert_eq!(of_json(br#"["[{,:"]"#), VALUE + 4 * VALUE + TEXT + 4);

        // Eight bytes of text for a map of its own.
        let small = format!("[{}]", vec![r#"{"a":1}"#; 1000].join(","));
        let expected = 1000 * (NODE + TEXT + 1);
        assert!((expected..expected + 65 * 1000).contains(&of_json(small.as_bytes())));
    }

    #[test]
    fn broken_text_ends_the_pass() {
        for text in ["\"a\\", "[", "{\"a\":", "]]]]", "", "\"", ":,:"] {
            assert!(of_json(text.as_bytes()) < 1000, "{text}");
        }
        assert!(of_json("[".repeat(3 << 20).as_bytes()) < 1 << 16);
    }

    #[test]
    fn yaml_weighs_what_the_same_json_does() {
        let json = br#"{"a":[{"b":"c"},{"d":"1"}],"e":{"f":{}}}"#;
        assert_eq!(yaml::weight(json), of_json(json));
        let block = b"a:\n- b: c\n- d: 1\ne:\n  f: {}\n---\nnot: read\n";
        assert_eq!(yaml::weight(block), of_json(json));

        // What has an anchor is kept, and an alias of it weighs as much each time.
        let once = yaml::weight(b"a: {b: 1}\n");
        let map = NODE + 2 * (TEXT + 1);
        let aliases = yaml::weight(b"a: &x {b: 1}\nc: *x\nd: *x\n");
        assert_eq!(aliases, once + 3 * map + 2 * (TEXT + 1));
    }
}
