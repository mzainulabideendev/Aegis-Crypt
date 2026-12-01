#![no_main]

use aegis_format::{Header, Manifest, RecordHeader, RECORD_HEADER_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((header, consumed)) = Header::parse(data) {
        assert!(consumed <= data.len());
        assert_eq!(header.encode().as_slice(), &data[..consumed]);
    }

    if data.len() >= RECORD_HEADER_LEN {
        if let Ok(record) = RecordHeader::parse(data[..RECORD_HEADER_LEN].try_into().unwrap()) {
            assert_eq!(record.encode().as_slice(), &data[..RECORD_HEADER_LEN]);
        }
    }

    if let Ok(manifest) = Manifest::parse(data) {
        assert_eq!(manifest.encode().unwrap().as_slice(), data);
    }
});
