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

pub use codec::{Id16, Id32};
pub use engine::{
    Change, ContactState, Conversation, Engine, IncomingMessage, MessageView, Options, Profile,
    Status, SyncSummary, TxPoint,
};
pub use error::{CoreError, Result};
pub use relay::{HttpTransport, NetError, Request, Response, Transport, WsStream};
