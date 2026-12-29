use std::fmt;

use bytes::Buf;
use h3::error::StreamError;
use h3::webtransport::SessionId;
use h3::{ConnectionState, SharedState, quic};
pub use h3_datagram::datagram::Datagram;
use h3_datagram::datagram_handler::{DatagramReader, HandleDatagramsExt};
use h3_datagram::quic_traits::{DatagramConnectionExt, RecvDatagram};

use super::WebTransportSession;
use crate::server::Connection;

impl<C, B> WebTransportSession<C, B>
where
    C: quic::Connection<B> + DatagramConnectionExt<B>,
    C::BidiStream: quic::BidiStream<B>,
    Connection<C, B>: HandleDatagramsExt<C, B>,
    B: Buf,
{
    /// Receive datagrams addressed to this session. Datagrams for other
    /// requests are returned intact in [ReadDatagramError::Other].
    ///
    /// All readers consume the same connection queue. Use a single reader
    /// and dispatch by stream ID when sharing a connection across extensions.
    pub fn datagram_reader(&self) -> SessionDatagramReader<C::RecvDatagramHandler> {
        SessionDatagramReader {
            reader: self.connection_datagram_reader(),
            session_id: self.session_id(),
        }
    }

    /// Receive datagrams for every HTTP request on the connection.
    ///
    /// Check [Datagram::stream_id] before delivering a payload to a session.
    /// This reader and [Self::datagram_reader] compete for the same datagrams.
    pub fn connection_datagram_reader(&self) -> DatagramReader<C::RecvDatagramHandler> {
        match self.incoming.conn.lock() {
            Ok(conn) => conn.get_datagram_reader(),
            Err(poisoned) => {
                self.incoming.mark_connection_poisoned();
                poisoned.into_inner().get_datagram_reader()
            }
        }
    }
}

/// A connection reader that checks the stream ID of each datagram against
/// the WebTransport session's CONNECT stream.
#[derive(Debug)]
pub struct SessionDatagramReader<H: RecvDatagram> {
    reader: DatagramReader<H>,
    session_id: SessionId,
}

impl<H: RecvDatagram> ConnectionState for SessionDatagramReader<H> {
    fn shared_state(&self) -> &SharedState {
        self.reader.shared_state()
    }
}

impl<H: RecvDatagram> SessionDatagramReader<H> {
    /// Read one datagram. [ReadDatagramError::Other] leaves the reader
    /// usable and transfers the entire datagram to the caller for routing.
    pub async fn read_datagram(
        &mut self,
    ) -> Result<Datagram<H::Buffer>, ReadDatagramError<H::Buffer>> {
        for_session(self.session_id, self.reader.read_datagram().await)
    }
}

/// A datagram could not be delivered to the selected session.
pub enum ReadDatagramError<B: Buf> {
    /// The underlying HTTP/3 reader failed.
    Stream(StreamError),
    /// The datagram belongs to a different request on this connection.
    Other(Datagram<B>),
}

// A routing error may carry another request's application data. Keep that
// payload out of diagnostics, including the Debug output of an unwrap.
impl<B: Buf> fmt::Debug for ReadDatagramError<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream(error) => f.debug_tuple("Stream").field(error).finish(),
            Self::Other(datagram) => f.debug_tuple("Other").field(&datagram.stream_id()).finish(),
        }
    }
}

impl<B: Buf> fmt::Display for ReadDatagramError<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream(error) => fmt::Display::fmt(error, f),
            Self::Other(datagram) => write!(
                f,
                "datagram for another request ({:?})",
                datagram.stream_id()
            ),
        }
    }
}

impl<B: Buf> std::error::Error for ReadDatagramError<B> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stream(error) => Some(error),
            Self::Other(_) => None,
        }
    }
}

fn for_session<B: Buf>(
    session: SessionId,
    received: Result<Datagram<B>, StreamError>,
) -> Result<Datagram<B>, ReadDatagramError<B>> {
    let datagram = received.map_err(ReadDatagramError::Stream)?;
    if SessionId::from(datagram.stream_id()) == session {
        Ok(datagram)
    } else {
        Err(ReadDatagramError::Other(datagram))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use h3::quic::StreamId;

    use super::*;

    #[test]
    fn interleaved_requests_preserve_stream_ids_and_payloads() {
        let session = SessionId::try_from(68).unwrap();
        for (id, data) in [
            (68, "first"),
            (0, "private"),
            (72, "foreign-body"),
            (68, "last"),
        ] {
            let stream_id = StreamId::try_from(id).unwrap();
            let mut frame = Datagram::new(stream_id, Bytes::from_static(data.as_bytes())).encode();
            let decoded = Datagram::decode(frame.copy_to_bytes(frame.remaining())).unwrap();
            let result = for_session(session, Ok(decoded));
            let datagram = if id == 68 {
                result.unwrap()
            } else {
                let error = result.unwrap_err();
                assert!(!format!("{error:?} {error}").contains(data));
                let ReadDatagramError::Other(datagram) = error else {
                    panic!("expected the other request's datagram");
                };
                datagram
            };
            assert_eq!(datagram.stream_id(), stream_id);
            assert_eq!(datagram.into_payload(), data);
        }
    }

    #[test]
    fn stream_errors_remain_distinguishable_from_routing_events() {
        let session = SessionId::try_from(0).unwrap();
        let result = for_session::<Bytes>(session, Err(StreamError::RemoteClosing));
        assert!(matches!(
            result,
            Err(ReadDatagramError::Stream(StreamError::RemoteClosing))
        ));
    }
}
