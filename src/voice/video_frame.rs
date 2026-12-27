//! Frame header of the video and screen lanes.
//!
//! Same 12-byte layout as `saorsa_webrtc_core::datagram_lane::AudioDatagram`,
//! big-endian, then the encoded picture:
//!
//! ```text
//! [version u8 = 1][flags u8][seq u32][timestamp_ms u48]
//! ```

use saorsa_webrtc_core::datagram_lane::{DATAGRAM_HEADER_LEN, DATAGRAM_VERSION};
use saorsa_webrtc_core::link_transport::StreamType;

/// Flag bit of a frame that decodes without any earlier frame. Bit 0 stays
/// clear because the shared layout reserves it for the end of a talk spurt.
pub const VIDEO_FLAG_KEYFRAME: u8 = 0x02;

/// Header of one encoded frame on the video or screen lane. Unknown flag
/// bits are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFrameHeader {
    /// Whether the frame decodes without any earlier frame.
    pub keyframe: bool,
    /// Lane sequence number.
    pub seq: u32,
    /// Capture time in milliseconds (48 bits on the wire).
    pub timestamp_ms: u64,
}

impl VideoFrameHeader {
    /// The wire frame: this header, then `payload`.
    #[must_use]
    pub fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(DATAGRAM_HEADER_LEN + payload.len());
        frame.push(DATAGRAM_VERSION);
        frame.push(if self.keyframe {
            VIDEO_FLAG_KEYFRAME
        } else {
            0
        });
        frame.extend_from_slice(&self.seq.to_be_bytes());
        frame.extend_from_slice(&self.timestamp_ms.to_be_bytes()[2..]);
        frame.extend_from_slice(payload);
        frame
    }

    /// Read the header of `frame`. `None` if the version is unknown or no
    /// payload follows the header.
    #[must_use]
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let (header, payload) = frame.split_first_chunk::<DATAGRAM_HEADER_LEN>()?;
        let [version, flags, s0, s1, s2, s3, t0, t1, t2, t3, t4, t5] = *header;
        (version == DATAGRAM_VERSION && !payload.is_empty()).then_some(Self {
            keyframe: flags & VIDEO_FLAG_KEYFRAME != 0,
            seq: u32::from_be_bytes([s0, s1, s2, s3]),
            timestamp_ms: u64::from_be_bytes([0, 0, t0, t1, t2, t3, t4, t5]),
        })
    }
}

/// Whether frames on `lane` depend on earlier ones and carry a
/// [`VideoFrameHeader`].
#[must_use]
pub fn is_video_lane(lane: StreamType) -> bool {
    matches!(lane, StreamType::Video | StreamType::Screen)
}

/// Whether `frame` has a valid [`VideoFrameHeader`] that marks a keyframe.
pub(crate) fn is_keyframe(frame: &[u8]) -> bool {
    VideoFrameHeader::decode(frame).is_some_and(|header| header.keyframe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use saorsa_webrtc_core::datagram_lane::AudioDatagram;

    #[test]
    fn header_bytes_are_pinned() {
        let header = VideoFrameHeader {
            keyframe: true,
            seq: 0x0102_0304,
            timestamp_ms: 0x0506_0708_090A,
        };
        let frame = header.encode(b"vp8");
        assert_eq!(
            frame,
            b"\x01\x02\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0Avp8"
        );
        assert_eq!(VideoFrameHeader::decode(&frame), Some(header));

        let shared = AudioDatagram::decode(bytes::Bytes::from(frame)).expect("shared layout");
        assert_eq!(shared.seq, header.seq);
        assert_eq!(shared.timestamp_ms, header.timestamp_ms);
        assert_eq!(shared.flags, VIDEO_FLAG_KEYFRAME);
        assert_eq!(&shared.payload[..], b"vp8");
    }

    #[test]
    fn malformed_headers_are_refused_and_unknown_flags_are_not() {
        let delta = VideoFrameHeader {
            keyframe: false,
            seq: 7,
            timestamp_ms: 40,
        };
        let mut frame = delta.encode(b"p");
        frame[1] = !VIDEO_FLAG_KEYFRAME;
        assert_eq!(VideoFrameHeader::decode(&frame), Some(delta));
        frame[0] = 2;
        assert_eq!(VideoFrameHeader::decode(&frame), None);
        assert_eq!(VideoFrameHeader::decode(&delta.encode(b"")), None);
        assert_eq!(VideoFrameHeader::decode(b"\x01\x02"), None);
    }
}
