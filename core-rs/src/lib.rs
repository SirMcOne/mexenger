//! Núcleo compartido de mensajería. Protocolo: docs/specs/02.
#![forbid(unsafe_code)]

mod codec;
mod db;
mod engine;
mod envelope;
mod error;
mod events;
mod identity;
mod mls;
mod relay;
mod storage;

pub use codec::{Id16, Id32};
pub use engine::{
    ArchiveStatus, Change, ContactState, Conversation, DeviceInfo, DeviceStatus, Engine, FileReader, FileState, FileView, IncomingMessage, GroupInfo, LinkRequest, Member, MessageView,
    NewFile, Notice, NoticeKind, Options, Person, Profile, PushTarget, ReceiptView, Status, SyncSummary, TxPoint,
};
pub use error::{CoreError, Result};

/// Frase nueva para `Engine::create`. Permite anotarla antes de crear nada.
pub fn generate_phrase() -> zeroize::Zeroizing<String> {
    identity::Seed::generate().phrase()
}

pub use storage::Storage;

pub use relay::{HttpTransport, NetError, Request, Response, Transport, WsStream};
