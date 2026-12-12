//! Two-byte length framing for the public stream-based Link adapters.
//! PeerHandler uses the separate varint framing in yggdrasil-wire.
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Mutex,
};

use crate::LinkError;

pub(crate) fn frame_len(size: usize, limit: usize) -> Result<u16, LinkError> {
    let max = limit.min(u16::MAX as usize);
    if size > max {
        return Err(LinkError::MessageTooLarge { size, max });
    }
    Ok(size as u16)
}

pub(crate) struct FramedStream<S> {
    stream: Mutex<S>,
    connected: AtomicBool,
    limit: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedStream<S> {
    pub(crate) fn new(stream: S, limit: usize) -> Self {
        Self {
            stream: Mutex::new(stream),
            connected: AtomicBool::new(true),
            limit,
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub(crate) async fn send(&self, data: &[u8]) -> Result<(), LinkError> {
        if !self.is_connected() {
            return Err(LinkError::Closed);
        }
        let length = frame_len(data.len(), self.limit)?;
        let mut stream = self.stream.lock().await;
        stream.write_u16(length).await?;
        stream.write_all(data).await?;
        stream.flush().await?;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, LinkError> {
        if !self.is_connected() {
            return Err(LinkError::Closed);
        }
        let mut stream = self.stream.lock().await;
        let len = usize::from(stream.read_u16().await?);
        frame_len(len, self.limit)?;
        let mut data = vec![0; len];
        stream.read_exact(&mut data).await?;
        Ok(data)
    }

    pub(crate) async fn close(&self) -> Result<(), LinkError> {
        self.connected.store(false, Ordering::Release);
        self.stream.lock().await.shutdown().await?;
        Ok(())
    }
}
