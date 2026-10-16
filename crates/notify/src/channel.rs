//! Puerto de un canal de avisos (ADR-0033 §2): mandar y editar. Cada canal decide cómo se ve
//! un [`Message`] (bloques de Slack, texto plano de Telegram) y dónde va.

use std::future::Future;

use uuid::Uuid;

use crate::template::Message;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Tiene que salir ahora y avisar.
    Realtime,
    /// Sale solo si el canal tiene un lugar silencioso para el issue (el hilo de Slack); si no,
    /// el canal devuelve `None` y el aviso va al digest.
    Quiet,
}

#[derive(Debug, Clone, Copy)]
pub struct Outgoing<'a> {
    pub message: &'a Message,
    pub issue_id: Option<Uuid>,
    pub delivery: Delivery,
}

/// Referencia a un mensaje ya mandado, para editarlo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub conversation: String,
    pub id: String,
}

pub trait Channel {
    type Error: std::error::Error;

    /// `Ok(None)` solo con [`Delivery::Quiet`]: no había dónde mandarlo en silencio.
    fn send(
        &mut self,
        out: Outgoing<'_>,
    ) -> impl Future<Output = Result<Option<Sent>, Self::Error>> + Send;

    fn edit(
        &mut self,
        sent: &Sent,
        message: &Message,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}
