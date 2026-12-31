use gmkit_sm9::{EncMaster, EncUser, SignMaster, SignUser};
use zeroize::Zeroizing;

use crate::files::{self, PEM_LIMIT};
use crate::handles::Registry;

pub(crate) static SIGN_MASTERS: Registry<SignMaster> = Registry::new();
pub(crate) static SIGN_USERS: Registry<SignUser> = Registry::new();
pub(crate) static ENC_MASTERS: Registry<EncMaster> = Registry::new();
pub(crate) static ENC_USERS: Registry<EncUser> = Registry::new();

#[derive(Clone, Copy)]
#[repr(i32)]
pub(crate) enum Kind {
    SignPrivate = 1,
    SignPublic = 2,
    SignUser = 3,
    EncPrivate = 4,
    EncPublic = 5,
    EncUser = 6,
}

impl Kind {
    fn is_public(self) -> bool {
        matches!(self, Self::SignPublic | Self::EncPublic)
    }

    pub(crate) fn check_password(self, password: &[u8]) -> Option<()> {
        (password.is_empty() == self.is_public() && !password.contains(&0)).then_some(())
    }

    pub(crate) fn import(self, password: &[u8], pem: &[u8]) -> Option<i64> {
        self.check_password(password)?;
        if pem.is_empty() || pem.len() > PEM_LIMIT {
            return None;
        }
        match self {
            Self::SignPrivate => SIGN_MASTERS.insert(SignMaster::from_pem(pem, password).ok()?),
            Self::SignPublic => SIGN_MASTERS.insert(SignMaster::from_public_pem(pem).ok()?),
            Self::SignUser => SIGN_USERS.insert(SignUser::from_pem(pem, password).ok()?),
            Self::EncPrivate => ENC_MASTERS.insert(EncMaster::from_pem(pem, password).ok()?),
            Self::EncPublic => ENC_MASTERS.insert(EncMaster::from_public_pem(pem).ok()?),
            Self::EncUser => ENC_USERS.insert(EncUser::from_pem(pem, password).ok()?),
        }
    }

    pub(crate) fn export(self, h: i64, password: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.check_password(password)?;
        let pem = match self {
            Self::SignPrivate => SIGN_MASTERS.get(h)?.to_pem(password),
            Self::SignPublic => SIGN_MASTERS.get(h)?.to_public_pem(),
            Self::SignUser => SIGN_USERS.get(h)?.to_pem(password),
            Self::EncPrivate => ENC_MASTERS.get(h)?.to_pem(password),
            Self::EncPublic => ENC_MASTERS.get(h)?.to_public_pem(),
            Self::EncUser => ENC_USERS.get(h)?.to_pem(password),
        };
        Some(Zeroizing::new(pem.ok()?))
    }

    pub(crate) fn read(self, password: &[u8], path: &[u8]) -> Option<i64> {
        self.check_password(password)?;
        self.import(password, &files::read(path)?)
    }

    pub(crate) fn write(self, h: i64, password: &[u8], path: &[u8]) -> Option<i32> {
        files::write(path, &self.export(h, password)?, !self.is_public())?;
        Some(1)
    }
}
