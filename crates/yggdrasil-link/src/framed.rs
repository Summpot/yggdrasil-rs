//! Two-byte length framing for the public stream-based Link adapters.
//! PeerHandler uses the separate varint framing in yggdrasil-wire.
use std::io;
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

/// Own partial reads with the stream. A caller can drop a pending recv
/// (for example on a timeout) without losing the start of its frame.
pub(crate) struct FrameReader<R> {
    stream: R,
    prefix: [u8; 2],
    payload: Option<Vec<u8>>,
    // Position within the prefix, or within the payload once allocated.
    offset: usize,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub(crate) fn new(stream: R) -> Self {
        Self {
            stream,
            prefix: [0; 2],
            payload: None,
            offset: 0,
        }
    }

    pub(crate) async fn recv(&mut self, limit: usize) -> Result<Vec<u8>, LinkError> {
        loop {
            let buf = self.payload.as_deref_mut().unwrap_or(&mut self.prefix);
            if self.offset < buf.len() {
                let n = self.stream.read(&mut buf[self.offset..]).await?;
                if n == 0 {
                    let eof = io::ErrorKind::UnexpectedEof;
                    return Err(LinkError::Io(if self.payload.is_some() {
                        io::Error::new(eof, "early eof")
                    } else {
                        eof.into()
                    }));
                }
                self.offset += n;
                continue;
            }

            self.offset = 0;
            if let Some(payload) = self.payload.take() {
                return Ok(payload);
            }
            let len = usize::from(u16::from_be_bytes(self.prefix));
            frame_len(len, limit)?;
            self.payload = Some(vec![0; len]);
        }
    }
}

pub(crate) struct FramedStream<S> {
    // Serialize complete frames in each direction independently.
    reader: Mutex<FrameReader<ReadHalf<S>>>,
    writer: Mutex<WriteHalf<S>>,
    closed: CloseSignal,
    limit: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedStream<S> {
    pub(crate) fn new(stream: S, limit: usize) -> Self {
        let (reader, writer) = split(stream);
        Self {
            reader: Mutex::new(FrameReader::new(reader)),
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
            .while_open(async { self.reader.lock().await.recv(self.limit).await })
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
    async fn cancelling_a_read_keeps_the_prefix_body_and_next_frame_aligned() {
        let bytes = b"\0\x03abc\0\0\0\x01d";
        for cut in 0..5 {
            let (io, mut peer) = tokio::io::duplex(16);
            let link = FramedStream::new(io, 3);
            peer.write_all(&bytes[..cut]).await.unwrap();
            {
                let read = link.recv();
                tokio::pin!(read);
                assert!(futures::poll!(&mut read).is_pending());
            }
            peer.write_all(&bytes[cut..]).await.unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(link.recv().await.unwrap(), b"abc", "cut {cut}");
            assert!(link.recv().await.unwrap().is_empty());
            assert_eq!(link.recv().await.unwrap(), b"d");
            assert!(matches!(link.recv().await, Err(LinkError::Io(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof));
        }
    }

    #[tokio::test]
    async fn incomplete_prefix_and_body_preserve_their_io_errors() {
        for (bytes, expected) in [
            (
                &b"\0"[..],
                io::Error::from(io::ErrorKind::UnexpectedEof).to_string(),
            ),
            (&b"\0\x02a"[..], "early eof".to_string()),
        ] {
            let (io, mut peer) = tokio::io::duplex(4);
            let link = FramedStream::new(io, 2);
            peer.write_all(bytes).await.unwrap();
            peer.shutdown().await.unwrap();
            let Err(LinkError::Io(error)) = link.recv().await else {
                panic!("expected a truncated stream");
            };
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(error.to_string(), expected);
        }
    }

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
