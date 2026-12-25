//! The part of the D-Bus wire format that calls to systemd need.

use tokio::io::{AsyncRead, AsyncReadExt};

use super::SystemdError;

/// A connection carries one call.
const SERIAL: u32 = 1;
const CALL: u8 = 1;
const RETURN: u8 = 2;
const ERROR: u8 = 3;
/// What systemd sends of its own accord, to be skipped, stays far below these.
const MAX_FIELDS: usize = 64 << 10;
const MAX_BODY: usize = 1 << 20;

/// A value of a unit property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value<'a> {
    Flag(bool),
    Number(u64),
    Text(&'a str),
    List(&'a [&'a str]),
}

pub(crate) type Property<'a> = (&'a str, Value<'a>);

/// Marshals values, each padded to its alignment from the start of the buffer.
#[derive(Default)]
pub(super) struct Writer(Vec<u8>);

/// The peer refuses a message that long.
fn length(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

impl Writer {
    fn align(&mut self, alignment: usize) {
        self.0.resize(self.0.len().next_multiple_of(alignment), 0);
    }

    pub(super) fn u32(&mut self, value: u32) {
        self.align(4);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.align(8);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    pub(super) fn flag(&mut self, value: bool) {
        self.u32(u32::from(value));
    }

    pub(super) fn text(&mut self, text: &str) {
        self.u32(length(text.len()));
        self.0.extend_from_slice(text.as_bytes());
        self.0.push(0);
    }

    pub(super) fn signature(&mut self, signature: &str) {
        self.0
            .push(u8::try_from(signature.len()).unwrap_or(u8::MAX));
        self.0.extend_from_slice(signature.as_bytes());
        self.0.push(0);
    }

    fn array(&mut self, alignment: usize, elements: impl FnOnce(&mut Self)) {
        self.u32(0);
        let length_at = self.0.len() - 4;
        self.align(alignment);
        let start = self.0.len();
        elements(self);
        let bytes = length(self.0.len() - start).to_le_bytes();
        self.0[length_at..length_at + 4].copy_from_slice(&bytes);
    }

    fn variant(&mut self, value: Value<'_>) {
        match value {
            Value::Flag(flag) => {
                self.signature("b");
                self.flag(flag);
            }
            Value::Number(number) => {
                self.signature("t");
                self.u64(number);
            }
            Value::Text(text) => {
                self.signature("s");
                self.text(text);
            }
            Value::List(items) => {
                self.signature("as");
                self.array(4, |array| {
                    for item in items {
                        array.text(item);
                    }
                });
            }
        }
    }

    /// An `a(sv)`.
    pub(super) fn properties(&mut self, properties: &[Property<'_>]) {
        self.array(8, |array| {
            for (name, value) in properties {
                array.align(8);
                array.text(name);
                array.variant(*value);
            }
        });
    }

    /// An array of structures without any in it.
    pub(super) fn no_structures(&mut self) {
        self.array(8, |_| {});
    }
}

fn message(kind: u8, texts: &[(u8, &str, &str)], signature: &str, body: &Writer) -> Vec<u8> {
    // Little endian, no flags, version 1 of the protocol.
    let mut message = Writer(vec![b'l', kind, 0, 1]);
    message.u32(length(body.0.len()));
    message.u32(SERIAL);
    message.array(8, |fields| {
        for (code, kind, value) in texts {
            fields.align(8);
            fields.0.push(*code);
            fields.signature(kind);
            fields.text(value);
        }
        fields.align(8);
        fields.0.push(8);
        fields.signature("g");
        fields.signature(signature);
    });
    message.align(8);
    message.0.extend_from_slice(&body.0);
    message.0
}

/// A call of a method of systemd's manager object.
pub(super) fn call(interface: &str, member: &str, signature: &str, body: &Writer) -> Vec<u8> {
    let fields = [
        (1, "o", "/org/freedesktop/systemd1"),
        (6, "s", "org.freedesktop.systemd1"),
        (2, "s", interface),
        (3, "s", member),
    ];
    message(CALL, &fields, signature, body)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn align(&mut self, alignment: usize) {
        self.at = self.at.next_multiple_of(alignment);
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        self.align(4);
        self.take(4)?.try_into().ok().map(u32::from_le_bytes)
    }

    fn terminated(&mut self, count: usize) -> Option<&'a str> {
        let text = self.take(count)?;
        self.take(1)?;
        std::str::from_utf8(text).ok()
    }

    fn text(&mut self) -> Option<&'a str> {
        let count = usize::try_from(self.u32()?).ok()?;
        self.terminated(count)
    }

    fn signature(&mut self) -> Option<&'a str> {
        let count = usize::from(self.u8()?);
        self.terminated(count)
    }
}

/// What a message says to the one call of its connection.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Incoming {
    /// The text the method returned, if it returns one, bare or as a variant.
    Returned(Option<String>),
    Failed {
        name: String,
        message: String,
    },
    /// No answer to the call, a signal for example.
    Other,
}

fn first_text(signature: &str, body: &[u8]) -> Option<String> {
    let mut body = Reader::new(body);
    let kind = if signature.starts_with('v') {
        body.signature()?
    } else {
        signature
    };
    if !kind.starts_with('s') {
        return None;
    }
    body.text().map(ToOwned::to_owned)
}

/// Reads the header fields and the body of a message of the kind `kind`; `None` when
/// they are malformed.
fn parse(kind: u8, fields: &[u8], body: &[u8]) -> Option<Incoming> {
    let mut reader = Reader::new(fields);
    let (mut answers, mut error, mut signature) = (None, None, "");
    while reader.at < fields.len() {
        reader.align(8);
        let code = reader.u8()?;
        match (code, reader.signature()?) {
            (5, "u") => answers = reader.u32(),
            (4, "s") => error = reader.text(),
            (8, "g") => signature = reader.signature()?,
            (_, "s" | "o") => {
                reader.text()?;
            }
            (_, "g") => {
                reader.signature()?;
            }
            (_, "u") => {
                reader.u32()?;
            }
            _ => return None,
        }
    }
    Some(match kind {
        RETURN if answers == Some(SERIAL) => Incoming::Returned(first_text(signature, body)),
        ERROR if answers == Some(SERIAL) => Incoming::Failed {
            name: error?.to_owned(),
            message: first_text(signature, body).unwrap_or_default(),
        },
        _ => Incoming::Other,
    })
}

pub(super) async fn read(stream: &mut (impl AsyncRead + Unpin)) -> Result<Incoming, SystemdError> {
    let mut head = [0; 16];
    stream.read_exact(&mut head).await?;
    let mut numbers = Reader {
        bytes: &head,
        at: 4,
    };
    let (Some(body), Some(_), Some(fields)) = (numbers.u32(), numbers.u32(), numbers.u32()) else {
        return Err(SystemdError::Protocol);
    };
    let (Ok(body), Ok(fields)) = (usize::try_from(body), usize::try_from(fields)) else {
        return Err(SystemdError::Protocol);
    };
    if head[0] != b'l' || fields > MAX_FIELDS || body > MAX_BODY {
        return Err(SystemdError::Protocol);
    }
    let body_at = fields.next_multiple_of(8);
    let mut rest = vec![0; body_at + body];
    stream.read_exact(&mut rest).await?;
    parse(head[1], &rest[..fields], &rest[body_at..]).ok_or(SystemdError::Protocol)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const REPLY_TO: [u8; 4] = SERIAL.to_le_bytes();

    /// A message systemd could send: an answer to the call, or a signal.
    pub(in crate::systemd) fn from_systemd(
        kind: u8,
        error: Option<&str>,
        signature: &str,
        body: &Writer,
    ) -> Vec<u8> {
        let mut fields = Writer::default();
        if kind != 4 {
            fields.0.push(5);
            fields.signature("u");
            fields.0.extend_from_slice(&REPLY_TO);
        }
        if let Some(name) = error {
            fields.align(8);
            fields.0.push(4);
            fields.signature("s");
            fields.text(name);
        }
        fields.align(8);
        fields.0.push(8);
        fields.signature("g");
        fields.signature(signature);
        let mut message = Writer(vec![b'l', kind, 0, 1]);
        message.u32(length(body.0.len()));
        message.u32(7);
        message.u32(length(fields.0.len()));
        message.0.extend_from_slice(&fields.0);
        message.align(8);
        message.0.extend_from_slice(&body.0);
        message.0
    }

    /// Bytes a real systemd answered.
    #[test]
    fn calls_are_marshalled() {
        let mut body = Writer::default();
        body.text("org.freedesktop.systemd1.Manager");
        body.text("SystemState");
        let expected = [
            &b"l\x01\x00\x018\x00\x00\x00\x01\x00\x00\x00\x90\x00\x00\x00"[..],
            b"\x01\x01o\x00\x19\x00\x00\x00/org/freedesktop/systemd1\0\0\0\0\0\0\0",
            b"\x06\x01s\x00\x18\x00\x00\x00org.freedesktop.systemd1\0\0\0\0\0\0\0\0",
            b"\x02\x01s\x00\x1f\x00\x00\x00org.freedesktop.DBus.Properties\0",
            b"\x03\x01s\x00\x03\x00\x00\x00Get\0\0\0\0\0",
            b"\x08\x01g\x00\x02ss\x00",
            b"\x20\x00\x00\x00org.freedesktop.systemd1.Manager\0\0\0\0",
            b"\x0b\x00\x00\x00SystemState\0",
        ]
        .concat();
        let call = call("org.freedesktop.DBus.Properties", "Get", "ss", &body);
        assert_eq!(call, expected);
    }

    #[test]
    fn properties_are_marshalled() {
        let mut body = Writer::default();
        body.text("a.slice");
        body.flag(true);
        body.properties(&[
            ("TasksMax", Value::Number(5)),
            ("Wants", Value::List(&["b.slice", "c"])),
            ("On", Value::Flag(true)),
            ("Description", Value::Text("d")),
        ]);
        body.no_structures();
        let expected = [
            &b"\x07\x00\x00\x00a.slice\0"[..],
            b"\x01\x00\x00\x00\x6a\x00\x00\x00\0\0\0\0",
            b"\x08\x00\x00\x00TasksMax\0\x01t\0\x05\0\0\0\0\0\0\0",
            b"\x05\x00\x00\x00Wants\0\x02as\0\0\0\x12\x00\x00\x00",
            b"\x07\x00\x00\x00b.slice\0\x01\x00\x00\x00c\0\0\0",
            b"\x02\x00\x00\x00On\0\x01b\0\0\0\x01\x00\x00\x00",
            b"\x0b\x00\x00\x00Description\0\x01s\0\0\x01\x00\x00\x00d\0",
            b"\0\0\0\0\0\0",
        ]
        .concat();
        assert_eq!(body.0, expected);
    }

    #[tokio::test]
    async fn answers_are_told_from_signals() {
        let mut state = Writer::default();
        state.variant(Value::Text("running"));
        let mut text = Writer::default();
        text.text("Unit a.slice not loaded.");
        let empty = Writer::default();
        for (bytes, expected) in [
            (
                from_systemd(RETURN, None, "v", &state),
                Incoming::Returned(Some("running".to_owned())),
            ),
            (
                from_systemd(RETURN, None, "", &empty),
                Incoming::Returned(None),
            ),
            (from_systemd(4, None, "s", &text), Incoming::Other),
            (
                from_systemd(ERROR, Some("x.NoSuchUnit"), "s", &text),
                Incoming::Failed {
                    name: "x.NoSuchUnit".to_owned(),
                    message: "Unit a.slice not loaded.".to_owned(),
                },
            ),
        ] {
            assert_eq!(read(&mut &bytes[..]).await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn malformed_messages_are_errors() {
        let mut text = Writer::default();
        text.text("t");
        let good = from_systemd(ERROR, Some("x.y"), "s", &text);
        let refused = |bytes: Vec<u8>| async move {
            matches!(read(&mut &bytes[..]).await, Err(SystemdError::Protocol))
        };
        let mut big_endian = good.clone();
        big_endian[0] = b'B';
        assert!(refused(big_endian).await);
        let mut endless = good.clone();
        endless[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(refused(endless).await);
        let mut long_name = good.clone();
        // The length of the error's name, after the field for the serial.
        long_name[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(refused(long_name).await);
        assert!(matches!(
            read(&mut &good[..20]).await,
            Err(SystemdError::Unreachable(_))
        ));
    }
}
