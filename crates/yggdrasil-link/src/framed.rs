//! Two-byte length framing for the public stream-based Link adapters.
//! PeerHandler uses the separate varint framing in yggdrasil-wire.
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split},
    sync::Mutex,
};

use crate::link::{CloseSignal, LinkError};

pub(crate) fn frame_len(size: usize, limit: usize) -> Result<u16, LinkError> {
    let max = limit.min(u16::MAX as usize);
    if size > max {
        return Err(LinkError::MessageTooLarge { size, max });
    }
    Ok(size as u16)
}

pub(crate) struct FramedStream<S> {
    // Serialize complete frames in each direction independently.
    reader: Mutex<ReadHalf<S>>,
    writer: Mutex<WriteHalf<S>>,
    closed: CloseSignal,
    limit: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedStream<S> {
    pub(crate) fn new(stream: S, limit: usize) -> Self {
        let (reader, writer) = split(stream);
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            closed: CloseSignal::new(),
            limit,
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        !self.closed.is_closed()
    }

    pub(crate) async fn send(&self, data: &[u8]) -> Result<(), LinkError> {
        if !self.is_connected() {
            return Err(LinkError::Closed);
        }
        let length = frame_len(data.len(), self.limit)?;
        let mut stream = self.writer.lock().await;
        if !self.is_connected() {
            return Err(LinkError::Closed);
        }
        stream.write_u16(length).await?;
        stream.write_all(data).await?;
        stream.flush().await?;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, LinkError> {
        self.closed
            .while_open(async {
                let mut stream = self.reader.lock().await;
                let len = usize::from(stream.read_u16().await?);
                frame_len(len, self.limit)?;
                let mut data = vec![0; len];
                stream.read_exact(&mut data).await?;
                Ok(data)
            })
            .await
    }

    pub(crate) async fn close(&self) -> Result<(), LinkError> {
        self.closed.close();
        // Let an in-flight frame finish before shutting down the writer.
        self.writer.lock().await.shutdown().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn close_finishes_the_current_frame_and_rejects_the_next() {
        // One byte of capacity blocks the writer halfway through the prefix.
        let (io, mut peer) = tokio::io::duplex(1);
        let link = FramedStream::new(io, 4);
        let first = link.send(b"one");
        let next = link.send(b"two");
        let close = link.close();
        tokio::pin!(first, next, close);
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut next).is_pending());
        assert!(futures::poll!(&mut close).is_pending());
        assert!(!link.is_connected());

        let mut bytes = Vec::new();
        let (first, next, close, read) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(first, next, close, peer.read_to_end(&mut bytes))
        })
        .await
        .unwrap();
        first.unwrap();
        assert!(matches!(next, Err(LinkError::Closed)));
        close.unwrap();
        read.unwrap();
        assert_eq!(bytes, b"\0\x03one");
    }
}
