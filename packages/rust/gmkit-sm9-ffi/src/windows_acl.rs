//! Windows security descriptors for newly created, exclusively held PEM files.
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetSecurityInfo, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

#[allow(unsafe_code)]
pub(super) fn owner_only(file: &File) -> Option<()> {
    let handle = file.as_raw_handle();
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The file retains its handle until return. GetSecurityInfo
    // allocates the descriptor and returns a SID borrowed from that allocation.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS || descriptor.is_null() {
        return None;
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: SET_ACCESS,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: owner.cast(),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut acl = null_mut();
    // SAFETY: The owner SID is live until LocalFree(descriptor). Construct
    // a fresh single-entry ACL. A null DACL would allow everyone, so never
    // install it, even if the filesystem reports success without a result.
    let ok = unsafe {
        let created = !owner.is_null()
            && SetEntriesInAclW(1, &entry, null(), &mut acl) == ERROR_SUCCESS
            && !acl.is_null();
        let restricted = created
            && SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null(),
            ) == ERROR_SUCCESS;
        if created {
            LocalFree(acl.cast());
        }
        LocalFree(descriptor);
        restricted
    };
    ok.then_some(())
}
