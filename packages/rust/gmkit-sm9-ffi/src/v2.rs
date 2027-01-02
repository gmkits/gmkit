//! Dispatch shared by the v2 C and JNI entry points. Access to a session is
//! serialized across its phase check, size query and (for real calls) mutation.
use std::sync::Mutex;

use gmkit_sm9::{
    DecryptOptions, EncryptOptions, KexSession, MAX_DERIVED_KEY_BYTES,
    MAX_SINGLE_IBE_CIPHERTEXT_BYTES as MAX_CT, MAX_SINGLE_IBE_PLAINTEXT_BYTES as MAX_PT, MacMode,
    MacPolicy, Scheme,
};
use zeroize::Zeroizing;

use crate::boundary::{bytes, c_entry, copy, disjoint, valid_buffer, valid_size};
use crate::files::PEM_LIMIT;
use crate::handles::Registry;
use crate::keys::{ENC_MASTERS, ENC_USERS, Kind, SIGN_MASTERS, SIGN_USERS};

pub(crate) const ABI: i32 = 2;
const COMPRESS: i32 = 256;
const SHORT_POINT: i32 = 1 << 16;
const RESPONDER: i32 = 1 << 17;
const CONFIRM: i32 = 1 << 18;
const TAG_SIZE: usize = 32;

type Buffer = Zeroizing<Vec<u8>>;

fn pem_kind(op: i32) -> Option<Kind> {
    Some(match op {
        1 => Kind::SignPrivate,
        2 => Kind::SignPublic,
        3 => Kind::SignUser,
        4 => Kind::EncPrivate,
        5 => Kind::EncPublic,
        6 => Kind::EncUser,
        _ => return None,
    })
}

fn key_len(flags: i32, allowed: i32) -> Option<usize> {
    let len = usize::try_from(flags & !allowed).ok()?;
    (1..=MAX_DERIVED_KEY_BYTES).contains(&len).then_some(len)
}

fn point_size(compressed: bool) -> usize {
    if compressed { 33 } else { 65 }
}

pub(crate) fn open(op: i32, h: i64, flags: i32, a: &[u8], b: &[u8]) -> Option<i64> {
    match op {
        1..=6 if h == 0 && flags == 0 => pem_kind(op)?.import(a, b),
        20 => {
            let len = key_len(flags, SHORT_POINT | RESPONDER | CONFIRM)?;
            let initiator = flags & RESPONDER == 0;
            let confirm = flags & CONFIRM != 0;
            let user = ENC_USERS.get(h)?;
            let inner = KexSession::new(&user, a, b, initiator, len, confirm).ok()?;
            SESSIONS.insert(Mutex::new(Some(Exchange {
                inner,
                len,
                initiator,
                confirm,
                compressed: flags & SHORT_POINT != 0,
                awaiting_s2: false,
            })))
        }
        _ => None,
    }
}

pub(crate) fn close(h: i64) {
    SESSIONS.remove(h);
}

// A failed transfer is terminal too. For example a responder must never
// remain waiting for S2 if copying S1 to the caller failed.
pub(crate) fn transfer<T>(op: i32, h: i64, run: impl FnOnce() -> Option<T>) -> Option<T> {
    let result = run();
    if matches!(op, 22 | 23) && result.is_none() {
        close(h);
    }
    result
}

// No work that consumes randomness or advances state may happen in a query.
enum Reply {
    Size(usize),
    Data(Buffer),
}

fn respond(query: bool, max: usize, run: impl FnOnce() -> Option<Buffer>) -> Option<Reply> {
    if query {
        return Some(Reply::Size(max));
    }
    let bytes = run()?;
    (1..=max)
        .contains(&bytes.len())
        .then_some(Reply::Data(bytes))
}

fn export(op: i32, h: i64, flags: i32, pass: &[u8], query: bool) -> Option<Reply> {
    let kind = pem_kind(op)?;
    kind.check_password(pass)?;
    let public = matches!(kind, Kind::SignPublic | Kind::EncPublic);
    if flags != 0 && !(flags == COMPRESS && public) {
        return None;
    }
    if query {
        match kind {
            Kind::SignPrivate | Kind::SignPublic => {
                SIGN_MASTERS.get(h)?;
            }
            Kind::SignUser => {
                SIGN_USERS.get(h)?;
            }
            Kind::EncPrivate | Kind::EncPublic => {
                ENC_MASTERS.get(h)?;
            }
            Kind::EncUser => {
                ENC_USERS.get(h)?;
            }
        }
    }
    respond(query, PEM_LIMIT, || {
        if flags == 0 {
            return kind.export(h, pass);
        }
        let pem = match kind {
            Kind::SignPublic => SIGN_MASTERS.get(h)?.to_public_pem_compressed().ok()?,
            Kind::EncPublic => ENC_MASTERS.get(h)?.to_public_pem_compressed().ok()?,
            _ => return None,
        };
        Some(Zeroizing::new(pem))
    })
}

fn scheme(flags: i32) -> Option<Scheme> {
    Some(match flags {
        0 => Scheme::Xor,
        1 => Scheme::Ecb,
        2 => Scheme::CbcZeroIv,
        3 => Scheme::CbcPrefixedIv,
        _ => return None,
    })
}

fn dispatch(op: i32, h: i64, flags: i32, a: &[u8], b: &[u8], query: bool) -> Option<Reply> {
    if matches!(op, 21..=23) {
        return exchange(op, h, flags, a, b, query);
    }
    if (1..=6).contains(&op) && b.is_empty() {
        return export(op, h, flags, a, query);
    }
    if a.is_empty() {
        return None;
    }
    match op {
        10 if (1..=MAX_PT).contains(&b.len()) => {
            let compressed = flags & COMPRESS != 0;
            let (scheme, mac) = match flags & !COMPRESS {
                16 => (Scheme::Xor, MacMode::Legacy),
                raw => (scheme(raw)?, MacMode::Standard),
            };
            let key = ENC_MASTERS.get(h)?;
            let opts = EncryptOptions {
                scheme,
                mac,
                compressed,
            };
            respond(query, (b.len() + 149).min(MAX_CT), || {
                key.encrypt(a, b, opts).ok().map(Zeroizing::new)
            })
        }
        11 if (1..=MAX_CT).contains(&b.len()) => {
            let (scheme, mac) = match flags {
                16 => (Scheme::Xor, MacPolicy::Legacy),
                32 => (Scheme::Xor, MacPolicy::Dual),
                raw => (scheme(raw)?, MacPolicy::Standard),
            };
            let key = ENC_USERS.get(h)?;
            let opts = DecryptOptions {
                scheme,
                mac,
                compressed: true,
            };
            respond(query, b.len().min(MAX_PT), || {
                key.decrypt(a, b, opts).ok().map(Zeroizing::new)
            })
        }
        12 if b.is_empty() => {
            let len = key_len(flags, SHORT_POINT)?;
            let compressed = flags & SHORT_POINT != 0;
            let key = ENC_MASTERS.get(h)?;
            let size = point_size(compressed) + len;
            respond(query, size, || {
                let kem = key.encapsulate(a, len, compressed).ok()?;
                let mut bytes = Zeroizing::new(Vec::with_capacity(size));
                bytes.extend_from_slice(&kem.ciphertext);
                bytes.extend_from_slice(&kem.secret);
                Some(bytes)
            })
        }
        13 if matches!(b.len(), 33 | 65) => {
            let len = key_len(flags, 0)?;
            let key = ENC_USERS.get(h)?;
            respond(query, len, || key.decapsulate(a, b, len).ok())
        }
        14 if flags == 0 && b.is_empty() => {
            let key = i64::from_be_bytes(a.try_into().ok()?);
            if query {
                SIGN_USERS.get(key)?;
                crate::sign::check_signing(h)?;
            }
            respond(query, 72, || {
                crate::sign::compressed(h, key).map(Zeroizing::new)
            })
        }
        15 if flags == 0 && b.is_empty() => {
            let key = SIGN_USERS.get(h)?;
            respond(query, 1, || {
                let matches = key.matches_identity(a).ok()?;
                Some(Zeroizing::new(vec![u8::from(matches)]))
            })
        }
        16 if flags == 0 && b.is_empty() => {
            let key = ENC_USERS.get(h)?;
            respond(query, 1, || {
                let matches = key.matches_identity(a).ok()?;
                Some(Zeroizing::new(vec![u8::from(matches)]))
            })
        }
        _ => None,
    }
}

struct Exchange {
    inner: KexSession,
    len: usize,
    initiator: bool,
    confirm: bool,
    compressed: bool,
    awaiting_s2: bool,
}

static SESSIONS: Registry<Mutex<Option<Exchange>>> = Registry::new();

impl Exchange {
    fn size(&self, op: i32, flags: i32, a: &[u8], b: &[u8]) -> Option<usize> {
        if flags != 0 {
            return None;
        }
        match op {
            21 if a.is_empty() && b.is_empty() => Some(point_size(self.compressed)),
            22 if !self.awaiting_s2 && matches!(a.len(), 33 | 65) => {
                if self.confirm && self.initiator {
                    (b.len() == TAG_SIZE).then_some(self.len + TAG_SIZE)
                } else {
                    b.is_empty()
                        .then_some(if self.confirm { TAG_SIZE } else { self.len })
                }
            }
            23 if self.awaiting_s2 && a.len() == TAG_SIZE && b.is_empty() => Some(self.len),
            _ => None,
        }
    }
}

fn exchange(op: i32, h: i64, flags: i32, a: &[u8], b: &[u8], query: bool) -> Option<Reply> {
    let entry = SESSIONS.get(h)?;
    let mut active = entry.lock().ok()?;
    if query || op == 21 {
        let state = active.as_ref()?;
        let size = state.size(op, flags, a, b)?;
        return respond(query, size, || {
            let result = if state.compressed {
                state.inner.public_compressed()
            } else {
                state.inner.public()
            };
            result.ok().map(Zeroizing::new)
        });
    }

    // Take the state before validating the real request. A failed receive,
    // bad confirmation, replay or panic permanently retires this exchange.
    let mut state = active.take()?;
    let size = state.size(op, flags, a, b)?;
    if op == 23 {
        state.inner.confirm(a).ok()?;
        return respond(false, size, || state.inner.key().ok());
    }
    let tag = Zeroizing::new(state.inner.receive(a).ok()?);
    if !state.confirm {
        return respond(false, size, || state.inner.key().ok());
    }
    if !state.initiator {
        if tag.len() != TAG_SIZE {
            return None;
        }
        state.awaiting_s2 = true;
        *active = Some(state);
        return Some(Reply::Data(tag));
    }
    let s2 = Zeroizing::new(state.inner.confirm(b).ok()?);
    let key = state.inner.key().ok()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    bytes.extend_from_slice(&key);
    bytes.extend_from_slice(&s2);
    (bytes.len() == size).then_some(Reply::Data(bytes))
}

pub(crate) fn call(op: i32, h: i64, flags: i32, a: &[u8], b: &[u8]) -> Option<Buffer> {
    match dispatch(op, h, flags, a, b, false)? {
        Reply::Data(bytes) => Some(bytes),
        Reply::Size(_) => None,
    }
}

c_entry! { fn gmkit_sm9_abi_version() -> i32 { Some(ABI) } }
c_entry! { fn gmkit_sm9_close(h: i64) -> () { close(h); Some(()) } }

c_entry! {
    fn gmkit_sm9_open(op: i32, h: i64, flags: i32, a: *const u8, alen: i64,
                      b: *const u8, blen: i64) -> i64 {
        // SAFETY: Both input regions are borrowed only during this call.
        let (a, b) = unsafe { (bytes(a, alen)?, bytes(b, blen)?) };
        open(op, h, flags, a, b)
    }
}

c_entry! {
    fn gmkit_sm9_call(op: i32, h: i64, flags: i32, a: *const u8, alen: i64, b: *const u8,
                      blen: i64, out: *mut u8, cap: i64, len: *mut i64) -> i32 {
        let query = out.is_null();
        let run = || {
            // Check raw ranges first. An invalid first argument must not
            // hide an overlap with the second argument or output buffer.
            let ranges = [(a, alen), (b, blen), (out.cast_const(), cap)];
            if !valid_size(len, &[]) || ranges.iter().any(|&(ptr, count)| {
                !ptr.is_null() && count > 0 && !usize::try_from(count).is_ok_and(|size|
                    disjoint(len.addr(), size_of::<i64>(), ptr.addr(), size))
            }) {
                return None;
            }
            // SAFETY: The caller supplies a live writable size slot. We
            // checked alignment and separation before touching any storage.
            unsafe { len.write(0) };
            // SAFETY: Both inputs are borrowed only during this call.
            let (a, b) = unsafe { (bytes(a, alen)?, bytes(b, blen)?) };
            if query {
                let Reply::Size(size) = dispatch(op, h, flags, a, b, true)? else { return None };
                // SAFETY: The size slot is valid and disjoint from both inputs.
                unsafe { len.write(i64::try_from(size).ok()?) };
                return Some(1);
            }
            if !valid_buffer(out, cap, len, &[a, b]) {
                return None;
            }
            let data = call(op, h, flags, a, b)?;
            // SAFETY: Only an authenticated, owned result can reach this copy.
            unsafe { copy(out, cap, len, &data) }
        };
        // A size query is always observational. Real receive/confirm calls
        // retire on any failure, including invalid pointers and short buffers.
        if query { run() } else { transfer(op, h, run) }
    }
}
