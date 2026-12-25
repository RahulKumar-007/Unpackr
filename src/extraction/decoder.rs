use crate::archive::CompressionMethod;
use crate::extraction::error::ExtractionError;

/// Result of a single incremental decode step over caller-owned slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeStep {
    /// Exact number of compressed bytes consumed from `input`.
    pub consumed: usize,
    /// Exact number of uncompressed bytes written into `output`.
    pub produced: usize,
    /// True when the current stream/frame has reached a clean end marker.
    pub finished: bool,
}

/// Uniform streaming decompression interface with exact consumed-input tracking.
///
/// Because callers own both input and output slices, bytes remaining in `input[consumed..]`
/// are guaranteed unread and must never be hole-punched by `--stream-reclaim`.
pub trait StreamingDecoder {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        eof: bool,
    ) -> Result<DecodeStep, ExtractionError>;

    /// Returns true if the decoder allows concatenated streams/frames when more compressed input remains.
    fn supports_multi_stream(&self) -> bool {
        false
    }

    /// Resets decoder state to begin a subsequent concatenated stream/frame.
    fn reset(&mut self) -> Result<(), ExtractionError> {
        Ok(())
    }

    /// Returns true if the decoder is currently inside an unfinished frame/stream at EOF.
    fn has_unfinished_frame(&self) -> bool {
        false
    }
}

/// Constructs a streaming decoder for the given archive compression method.
pub fn create_decoder(
    method: CompressionMethod,
    entry_name: &str,
) -> Result<Box<dyn StreamingDecoder>, ExtractionError> {
    match method {
        CompressionMethod::Stored => Ok(Box::new(StoredDecoder)),
        CompressionMethod::Deflated => Ok(Box::new(RawDeflateDecoder::new(entry_name))),
        CompressionMethod::Deflate64 => {
            #[cfg(feature = "deflate64")]
            {
                Ok(Box::new(Deflate64StreamDecoder::new(entry_name)))
            }
            #[cfg(not(feature = "deflate64"))]
            {
                Err(ExtractionError::Archive(format!(
                    "Entry '{}' uses Deflate64 (method 9), which is not enabled in this build (rebuild with --features deflate64)",
                    entry_name
                )))
            }
        }
        CompressionMethod::BZip2 => {
            #[cfg(feature = "bzip2")]
            {
                Ok(Box::new(BZip2StreamDecoder::new(entry_name)))
            }
            #[cfg(not(feature = "bzip2"))]
            {
                Err(ExtractionError::Archive(format!(
                    "Entry '{}' uses BZip2 (method 12), which is not enabled in this build (rebuild with --features bzip2)",
                    entry_name
                )))
            }
        }
        CompressionMethod::Zstd => {
            #[cfg(feature = "zstd")]
            {
                Ok(Box::new(ZstdStreamDecoder::new(entry_name)?))
            }
            #[cfg(not(feature = "zstd"))]
            {
                Err(ExtractionError::Archive(format!(
                    "Entry '{}' uses Zstd (method 93), which is not enabled in this build (rebuild with --features zstd)",
                    entry_name
                )))
            }
        }
        CompressionMethod::Unsupported(m) => Err(ExtractionError::UnsupportedCompression(
            CompressionMethod::Unsupported(m),
        )),
    }
}

struct StoredDecoder;

impl StreamingDecoder for StoredDecoder {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        eof: bool,
    ) -> Result<DecodeStep, ExtractionError> {
        let n = input.len().min(output.len());
        output[..n].copy_from_slice(&input[..n]);
        Ok(DecodeStep {
            consumed: n,
            produced: n,
            finished: eof && n == input.len(),
        })
    }
}

struct RawDeflateDecoder {
    inner: flate2::Decompress,
    entry_name: String,
    active: bool,
}

impl RawDeflateDecoder {
    fn new(entry_name: &str) -> Self {
        Self {
            inner: flate2::Decompress::new(false),
            entry_name: entry_name.to_string(),
            active: false,
        }
    }
}

impl StreamingDecoder for RawDeflateDecoder {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        _eof: bool,
    ) -> Result<DecodeStep, ExtractionError> {
        let before_in = self.inner.total_in();
        let before_out = self.inner.total_out();
        let flush = flate2::FlushDecompress::None;
        let status =
            self.inner
                .decompress(input, output, flush)
                .map_err(|e| ExtractionError::Io {
                    entry: self.entry_name.clone(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
                })?;
        let consumed = (self.inner.total_in() - before_in) as usize;
        let produced = (self.inner.total_out() - before_out) as usize;
        let finished = matches!(status, flate2::Status::StreamEnd);
        self.active = !finished;
        Ok(DecodeStep {
            consumed,
            produced,
            finished,
        })
    }

    fn has_unfinished_frame(&self) -> bool {
        self.active
    }
}

#[cfg(feature = "deflate64")]
struct Deflate64StreamDecoder {
    inner: deflate64::InflaterManaged,
    entry_name: String,
    active: bool,
}

#[cfg(feature = "deflate64")]
impl Deflate64StreamDecoder {
    fn new(entry_name: &str) -> Self {
        Self {
            inner: deflate64::InflaterManaged::new(),
            entry_name: entry_name.to_string(),
            active: false,
        }
    }
}

#[cfg(feature = "deflate64")]
impl StreamingDecoder for Deflate64StreamDecoder {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        _eof: bool,
    ) -> Result<DecodeStep, ExtractionError> {
        let res = self.inner.inflate(input, output);
        if res.data_error || self.inner.errored() {
            return Err(ExtractionError::Io {
                entry: self.entry_name.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Corrupt Deflate64 stream",
                ),
            });
        }
        let finished = self.inner.finished();
        self.active = !finished;
        Ok(DecodeStep {
            consumed: res.bytes_consumed,
            produced: res.bytes_written,
            finished,
        })
    }

    fn has_unfinished_frame(&self) -> bool {
        self.active
    }
}

#[cfg(feature = "bzip2")]
struct BZip2StreamDecoder {
    inner: bzip2::Decompress,
    entry_name: String,
    active: bool,
}

#[cfg(feature = "bzip2")]
impl BZip2StreamDecoder {
    fn new(entry_name: &str) -> Self {
        Self {
            inner: bzip2::Decompress::new(false),
            entry_name: entry_name.to_string(),
            active: false,
        }
    }
}

#[cfg(feature = "bzip2")]
impl StreamingDecoder for BZip2StreamDecoder {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        _eof: bool,
    ) -> Result<DecodeStep, ExtractionError> {
        let before_in = self.inner.total_in();
        let before_out = self.inner.total_out();
        let status = self
            .inner
            .decompress(input, output)
            .map_err(|e| ExtractionError::Io {
                entry: self.entry_name.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
            })?;
        let consumed = (self.inner.total_in() - before_in) as usize;
        let produced = (self.inner.total_out() - before_out) as usize;
        let finished = matches!(status, bzip2::Status::StreamEnd);
        self.active = !finished;
        Ok(DecodeStep {
            consumed,
            produced,
            finished,
        })
    }

    fn has_unfinished_frame(&self) -> bool {
        self.active
    }
}

#[cfg(feature = "zstd")]
struct ZstdStreamDecoder {
    inner: zstd::stream::raw::Decoder<'static>,
    entry_name: String,
    active: bool,
}

#[cfg(feature = "zstd")]
impl ZstdStreamDecoder {
    fn new(entry_name: &str) -> Result<Self, ExtractionError> {
        let inner = zstd::stream::raw::Decoder::new().map_err(|e| ExtractionError::Io {
            entry: entry_name.to_string(),
            source: e,
        })?;
        Ok(Self {
            inner,
            entry_name: entry_name.to_string(),
            active: false,
        })
    }
}

#[cfg(feature = "zstd")]
impl StreamingDecoder for ZstdStreamDecoder {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        _eof: bool,
    ) -> Result<DecodeStep, ExtractionError> {
        use zstd::stream::raw::Operation;
        let status = self
            .inner
            .run_on_buffers(input, output)
            .map_err(|e| ExtractionError::Io {
                entry: self.entry_name.clone(),
                source: e,
            })?;
        let finished = status.remaining == 0;
        self.active = !finished;
        Ok(DecodeStep {
            consumed: status.bytes_read,
            produced: status.bytes_written,
            finished,
        })
    }

    fn supports_multi_stream(&self) -> bool {
        true
    }

    fn reset(&mut self) -> Result<(), ExtractionError> {
        use zstd::stream::raw::Operation;
        self.inner.reinit().map_err(|e| ExtractionError::Io {
            entry: self.entry_name.clone(),
            source: e,
        })
    }

    fn has_unfinished_frame(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Pumps a decoder in deliberately tiny slices to stress streaming & consumed-input accuracy.
    fn decode_all_chunked(
        method: CompressionMethod,
        compressed: &[u8],
        in_chunk: usize,
        out_chunk: usize,
    ) -> Result<(Vec<u8>, usize), ExtractionError> {
        let mut decoder = create_decoder(method, "test")?;
        let mut out = Vec::new();
        let mut out_buf = vec![0u8; out_chunk];
        let mut cursor = 0usize;
        let mut window: Vec<u8> = Vec::new();
        let mut win_pos = 0usize;
        let mut total_consumed = 0usize;

        loop {
            if win_pos == window.len() && cursor < compressed.len() {
                let end = (cursor + in_chunk).min(compressed.len());
                window.clear();
                window.extend_from_slice(&compressed[cursor..end]);
                cursor = end;
                win_pos = 0;
            }
            let eof = cursor == compressed.len();
            if win_pos == window.len() && eof && !decoder.has_unfinished_frame() {
                break;
            }
            let step = decoder.decode(&window[win_pos..], &mut out_buf, eof)?;
            win_pos += step.consumed;
            total_consumed += step.consumed;
            out.extend_from_slice(&out_buf[..step.produced]);

            if step.finished {
                if win_pos < window.len() || cursor < compressed.len() {
                    if decoder.supports_multi_stream() {
                        decoder.reset()?;
                        continue;
                    }
                    break;
                }
                break;
            }
            if step.consumed == 0 && step.produced == 0 {
                if eof {
                    return Err(ExtractionError::Archive(
                        "unexpected EOF / stall".to_string(),
                    ));
                }
                // Compact and read more input
                let rem = window[win_pos..].to_vec();
                window = rem;
                win_pos = 0;
                let end = (cursor + in_chunk).min(compressed.len());
                window.extend_from_slice(&compressed[cursor..end]);
                cursor = end;
            }
        }
        Ok((out, total_consumed))
    }

    #[test]
    fn test_stored_and_deflate_streaming_decoder() {
        let payload = b"hello unpackr streaming decoder! ".repeat(512);

        let (out_s, cons_s) =
            decode_all_chunked(CompressionMethod::Stored, &payload, 37, 29).unwrap();
        assert_eq!(out_s, payload);
        assert_eq!(cons_s, payload.len());

        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&payload).unwrap();
        let comp = enc.finish().unwrap();
        let (out_d, cons_d) =
            decode_all_chunked(CompressionMethod::Deflated, &comp, 37, 29).unwrap();
        assert_eq!(out_d, payload);
        assert_eq!(cons_d, comp.len());

        // Truncated deflate fails cleanly
        assert!(
            decode_all_chunked(CompressionMethod::Deflated, &comp[..comp.len() / 2], 16, 64)
                .is_err()
        );
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn test_zstd_multiframe_streaming_decoder() {
        let p1 = b"frame-one-data-".repeat(200);
        let p2 = b"frame-two-data-".repeat(300);
        let mut expected = p1.clone();
        expected.extend_from_slice(&p2);

        let mut comp = zstd::stream::encode_all(&p1[..], 1).unwrap();
        comp.extend_from_slice(&zstd::stream::encode_all(&p2[..], 1).unwrap());

        let (out, cons) = decode_all_chunked(CompressionMethod::Zstd, &comp, 23, 41).unwrap();
        assert_eq!(out, expected);
        assert_eq!(cons, comp.len());
        // Truncate inside the second frame (not right on the frame-1 boundary!)
        assert!(
            decode_all_chunked(CompressionMethod::Zstd, &comp[..comp.len() - 5], 32, 64).is_err()
        );
    }

    #[cfg(feature = "bzip2")]
    #[test]
    fn test_bzip2_streaming_decoder() {
        let payload = b"bzip2-stream-payload-".repeat(1000);
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        enc.write_all(&payload).unwrap();
        let comp = enc.finish().unwrap();

        let (out, cons) = decode_all_chunked(CompressionMethod::BZip2, &comp, 53, 61).unwrap();
        assert_eq!(out, payload);
        assert_eq!(cons, comp.len());
        assert!(
            decode_all_chunked(CompressionMethod::BZip2, &comp[..comp.len() / 2], 32, 64).is_err()
        );
    }

    #[cfg(feature = "deflate64")]
    #[test]
    fn test_deflate64_streaming_decoder() {
        // Use a pseudo-random + short-token payload so Deflate never emits symbol 285
        // (which has a different extra-bits meaning in Deflate64 vs Deflate).
        let mut payload = Vec::with_capacity(8192);
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        for i in 0..8192 {
            if i % 64 < 8 {
                payload.push(b"UNPACKR!"[i % 8]);
            } else {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                payload.push((x >> 24) as u8);
            }
        }
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&payload).unwrap();
        let comp = enc.finish().unwrap();

        let (out, cons) = decode_all_chunked(CompressionMethod::Deflate64, &comp, 31, 47).unwrap();
        assert_eq!(out, payload);
        assert_eq!(cons, comp.len());
        assert!(decode_all_chunked(
            CompressionMethod::Deflate64,
            &comp[..comp.len() - 5],
            32,
            64
        )
        .is_err());
    }
}
