//! Minimal DER reader/writer: just enough to read signer certificates and emit a CMS
//! `SignedData`. Certificate fields are copied as raw bytes, never re-encoded, so the issuer and
//! serial number in the signature always match the certificate exactly.

/// Encode one tag-length-value element.
pub(crate) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(body);
    out
}

pub(crate) fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// DER requires the members of a `SET OF` to be sorted by their encoding.
pub(crate) fn sorted_concat(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.sort();
    parts.concat()
}

pub(crate) struct Element<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    /// Header and body together.
    pub raw: &'a [u8],
}

/// Read the first element of `data`; returns it with the remaining bytes.
pub(crate) fn read(data: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)? as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let len = data
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    let raw = data.get(..end)?;
    Some((
        Element {
            tag,
            body: &raw[header..],
            raw,
        },
        &data[end..],
    ))
}

pub(crate) fn children(mut body: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (el, rest) = read(body)?;
        out.push(el);
        body = rest;
    }
    Some(out)
}
