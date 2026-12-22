//! Length-prefixed framing: `u32` big-endian length, then that many bytes of UTF-8 JSON.
//!
//! Every frame is bounded by `max_len`: a misbehaving or compromised plugin cannot make
//! the core allocate unbounded memory.

use crate::rpc::RpcMessage;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame of {got} bytes exceeds limit of {max}")]
    TooLarge { got: usize, max: usize },
    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("connection closed")]
    Closed,
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &RpcMessage,
) -> Result<(), FrameError> {
    let bytes = serde_json::to_vec(msg)?;
    let len = u32::try_from(bytes.len()).map_err(|_| FrameError::TooLarge {
        got: bytes.len(),
        max: u32::MAX as usize,
    })?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> Result<RpcMessage, FrameError> {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len > max_len {
        return Err(FrameError::TooLarge {
            got: len,
            max: max_len,
        });
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_and_limit() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let m = RpcMessage::request(1, "ping", serde_json::json!({"x": 1}));
        write_frame(&mut a, &m).await.unwrap();
        let got = read_frame(&mut b, 1024).await.unwrap();
        assert_eq!(got.method.as_deref(), Some("ping"));

        write_frame(&mut a, &RpcMessage::notification("log", "x".repeat(2000)))
            .await
            .unwrap();
        assert!(matches!(
            read_frame(&mut b, 1024).await,
            Err(FrameError::TooLarge { .. })
        ));
    }
}
