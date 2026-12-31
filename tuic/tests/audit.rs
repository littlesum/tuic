//! Regression tests for issues found in the code review.
//!
//! - H1: `Fragments` declared one extra fragment whenever
//!   `(payload - first_frag_size)` was an exact multiple of
//!   `frag_size`, so the sender panicked (or truncated) while the
//!   receiver stalled waiting for the phantom fragment.
//! - H2: a zero-length payload panicked on `payload[0]` inside the
//!   fragment iterator.
//! - H4: `PacketBuffer` is sized by the *first* fragment's `frag_total`;
//!   a later fragment declaring a larger total could index the buffer
//!   out of bounds (pre-auth DoS over datagrams).

use tuic::model::{AssembleError, Connection};
use tuic::{Address, Header, VERSION};

fn roundtrip(header: &Header) -> Header {
    let mut buf = vec![];
    header.marshal(&mut buf).unwrap();
    Header::unmarshal(&mut buf.as_slice()).unwrap()
}

#[test]
fn roundtrip_all() {
    let uuid = uuid::Uuid::from_u128(0x1122_3344_5566_7788_99aa_bbcc_ddee_ffff);
    let headers = vec![
        Header::Authenticate(tuic::Authenticate::new(uuid, [7u8; 32])),
        Header::Connect(tuic::Connect::new(Address::DomainAddress("example.com".into(), 443))),
        Header::Connect(tuic::Connect::new(Address::SocketAddress("1.2.3.4:53".parse().unwrap()))),
        Header::Connect(tuic::Connect::new(Address::SocketAddress("[::1]:80".parse().unwrap()))),
        Header::Connect(tuic::Connect::new(Address::None)),
        Header::Packet(tuic::Packet::new(1, 2, 3, 0, 42, Address::DomainAddress("a.io".into(), 53))),
        Header::Packet(tuic::Packet::new(0, 0, 1, 0, 0, Address::None)),
        Header::Dissociate(tuic::Dissociate::new(9)),
        Header::Heartbeat(tuic::Heartbeat::new()),
    ];
    for h in &headers {
        let r = roundtrip(h);
        // compare via re-marshal
        let mut b1 = vec![];
        let mut b2 = vec![];
        h.marshal(&mut b1).unwrap();
        r.marshal(&mut b2).unwrap();
        assert_eq!(b1, b2, "roundtrip mismatch: {h:?} vs {r:?}");
    }
}

#[test]
fn version_and_layout() {
    let mut buf = vec![];
    Header::Heartbeat(tuic::Heartbeat::new()).marshal(&mut buf).unwrap();
    assert_eq!(buf, vec![VERSION, 0x04]);
    let mut buf = vec![];
    Header::Dissociate(tuic::Dissociate::new(0x0102)).marshal(&mut buf).unwrap();
    assert_eq!(buf, vec![VERSION, 0x03, 0x01, 0x02]);
}

fn frag_count(max_pkt_size: usize, addr: &Address, payload_len: usize) -> (usize, usize) {
    let conn: Connection<Vec<u8>> = Connection::new();
    let pkt = conn.send_packet(0, addr.clone(), max_pkt_size);
    let payload = vec![0u8; payload_len];
    let frags: Vec<_> = pkt.into_fragments(payload).collect();
    (frags.len(), frags.iter().map(|(_, d)| d.len()).sum())
}

/// H1 regression: the declared fragment count must equal the ceil formula
/// for every payload length, and the yielded fragments must cover the
/// payload exactly (no phantom fragment, no truncation).
#[test]
fn frag_total_matches_ceil_formula() {
    // domain "abc:53" -> addr field = 1 + 3 + 2 = 6 bytes.
    // With MTU 1500: header-with-addr = 17 B -> first chunk 1483 B;
    // header-without-addr = 11 B -> subsequent chunks 1489 B.
    let addr = Address::DomainAddress("abc".into(), 53);

    // Sanity: a 1-byte payload is a single fragment.
    let (n1, sum1) = frag_count(1500, &addr, 1);
    assert_eq!((n1, sum1), (1, 1));

    // first_frag_size = 1500 - header_with_addr; frag_size = 1500 - header_none.
    // From the original code: header_with_addr = 17, header_none = 11.
    let first = 1500 - 17;
    let frag_size = 1500 - 11;

    for pl in [
        1usize,
        first,          // exactly one fragment
        first + 1,      // two fragments, second tiny
        2 * first,      // exact multiple of first chunk
        2972,           // original repro: declared 3, sent 2
        2973,
        first + frag_size,     // remaining == frag_size (exact multiple) -> was 3, must be 2
        first + 2 * frag_size, // another exact multiple -> was 4, must be 3
        first + 2 * frag_size + 1,
        4461,
        4462,
        4463,
        10_000,
    ] {
        let (n, sum) = frag_count(1500, &addr, pl);
        let remaining = pl.saturating_sub(first);
        let expected = if remaining == 0 {
            1
        } else {
            1 + (remaining + frag_size - 1) / frag_size
        };
        assert_eq!(n, expected, "payload={pl}: frag count {n} != expected {expected}");
        assert_eq!(sum, pl, "payload={pl}: fragment bytes {sum} != payload len");
    }
}

/// H2 regression: a zero-length payload must not panic; it yields no
/// fragments at all.
#[test]
fn empty_payload_yields_no_fragments() {
    let conn: Connection<Vec<u8>> = Connection::new();
    let pkt = conn.send_packet(0, Address::None, 1500);
    let count = pkt.into_fragments(vec![0u8; 0]).count();
    assert_eq!(count, 0);
}

/// H4 regression: `PacketBuffer` sized by the first fragment's
/// `frag_total` must reject (not panic on) a later fragment whose
/// `frag_id` exceeds the buffer length.
#[test]
fn packet_buffer_rejects_oob_fragment() {
    let conn: Connection<Vec<u8>> = Connection::new();
    let addr = Address::SocketAddress("1.2.3.4:53".parse().unwrap());

    // First fragment: frag_total = 2, frag_id = 0 -> buffer of 2 slots.
    let pkt = conn.recv_packet_unrestricted(tuic::Packet::new(
        0,
        1,
        2,
        0,
        4,
        addr.clone(),
    ));
    let res = pkt.assemble(vec![0u8; 4]);
    assert!(res.is_ok(), "first fragment: {res:?}");
    assert!(res.unwrap().is_none(), "packet not complete yet");

    // Hostile second fragment: same pkt_id, but declares frag_total = 5
    // and frag_id = 3. `frag_id < frag_total` passes, yet index 3 is out
    // of the 2-slot buffer. Address must be None (an address in a
    // non-first fragment is rejected earlier by the address check).
    let pkt = conn.recv_packet_unrestricted(tuic::Packet::new(0, 1, 5, 3, 4, Address::None));
    let res = pkt.assemble(vec![0u8; 4]);
    assert!(
        matches!(res, Err(AssembleError::InvalidFragmentId(2, 3))),
        "expected InvalidFragmentId(2, 3), got {res:?}"
    );
}
