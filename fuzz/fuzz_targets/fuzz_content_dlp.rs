#![no_main]

use bw_gateway::dlp::{redact_content_dlp, StreamingDlpRedactor};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);

    // 1. Direct redaction must never panic and must be strictly idempotent.
    let once = redact_content_dlp(&text);
    let twice = redact_content_dlp(&once.redacted);
    assert_eq!(
        once.redacted, twice.redacted,
        "redact_content_dlp must be idempotent"
    );

    // 2. Streaming overlap chunking across arbitrary UTF-8 split points must never panic.
    let mut streamer = StreamingDlpRedactor::new(64);
    let chars: Vec<char> = text.chars().collect();
    for chunk in chars.chunks(17) {
        let s: String = chunk.iter().collect();
        let _ = streamer.push_chunk(&s);
    }
    let _ = streamer.finish();
});
