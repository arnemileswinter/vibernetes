//! Whom a server hears that is no member as far as it knows. One that was
//! away while the configuration changed learns of the change only from a
//! leader it may never have heard of, so it asks the members it knows.

/// What a member says of a server that asks to be heard by another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    No,
    /// It is a member in the configuration held here. Whether the others
    /// agree is unknown, because nobody leads.
    Held,
    /// The majority agrees now that it is a member.
    Agreed,
}

impl Word {
    /// `listed` is whether the configuration held here names the server,
    /// `confirmed` whether a read barrier passed just before, and `led`
    /// whether there may be a leader. What a server held before it was away may
    /// be outdated, so while there is a leader to ask that is not enough.
    pub fn of(listed: bool, confirmed: bool, led: bool) -> Self {
        match (listed, confirmed, led) {
            (true, true, _) => Self::Agreed,
            (true, false, false) => Self::Held,
            _ => Self::No,
        }
    }

    /// Whether to hear the server. Where the log here holds its removal,
    /// `removed`, only the majority can say that this was never agreed on.
    pub fn opens(self, removed: bool) -> bool {
        match self {
            Self::No => false,
            Self::Held => !removed,
            Self::Agreed => true,
        }
    }

    pub fn encode(self) -> u8 {
        match self {
            Self::No => 0,
            Self::Held => 1,
            Self::Agreed => 2,
        }
    }

    pub fn decode(byte: u8) -> Self {
        match byte {
            1 => Self::Held,
            2 => Self::Agreed,
            _ => Self::No,
        }
    }
}
