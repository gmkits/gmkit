use gmkit_asn1::*;
#[test]
fn canonical_lengths_and_truncation() {
    for n in [0, 1, 127, 128, 255, 256, 65535, 65536] {
        let value = vec![0x5a; n];
        let item = octets(&value).unwrap();
        validate(&item).unwrap();
        let mut r = Reader::new(&item);
        assert_eq!(r.take(4).unwrap(), value);
        r.finish().unwrap();
        for i in 0..item.len().min(8) {
            assert!(validate(&item[..i]).is_err());
        }
        assert!(validate(&item[..item.len() - 1]).is_err());
    }
    for i in 0..=255 {
        assert_eq!(Reader::new(&integer(i).unwrap()).byte_int(), Ok(i));
    }
}
#[test]
fn rejects_ambiguous_values_and_unordered_sets() {
    for invalid in [
        &[0, 0][..],
        &[2, 0],
        &[2, 2, 0, 1],
        &[2, 2, 255, 128],
        &[4, 128, 0, 0],
        &[4, 129, 0],
        &[4, 130, 0, 128],
        &[3, 2, 1, 1],
        &[6, 1, 128],
        &[6, 1, 255],
        &[1, 1, 1],
        &[5, 0, 5, 0],
        &[0x30, 1, 0],
        &[0x31, 6, 2, 1, 2, 2, 1, 1],
        b"\x18\x0f20230229000000Z",
    ] {
        assert_eq!(validate(invalid), Err(Error::Invalid), "{invalid:x?}");
    }
    validate(b"\x18\x0f20240229000000Z").unwrap();
    let items = set(&[&integer(2).unwrap(), &integer(1).unwrap()]).unwrap();
    assert_eq!(items, [0x31, 6, 2, 1, 1, 2, 1, 2]);
    validate(&items).unwrap();
}
#[test]
fn budgets_are_enforced() {
    let mut nested = integer(1).unwrap();
    for _ in 0..25 {
        nested = seq(&[&nested]).unwrap();
    }
    assert_eq!(validate(&nested), Err(Error::Limit));
    let many = vec![&[5u8, 0][..]; MAX_ITEMS + 1];
    assert_eq!(validate(&seq(&many).unwrap()), Err(Error::Limit));
    assert_eq!(set(&many), Err(Error::Limit));
    assert_eq!(octets(&vec![0; MAX_SIZE]), Err(Error::Limit));
}
