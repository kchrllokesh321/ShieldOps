//! Administrator-only file checks for the Windows monitor state.

#![cfg(windows)]

use std::path::Path;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    AclSizeInformation, AddAccessAllowedAceEx, AddAce, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid, INHERIT_ONLY_ACE,
    InitializeAcl, OBJECT_INHERIT_ACE, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::core::PCWSTR;

const WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA
    | 0x0000_0004 // FILE_APPEND_DATA
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

pub fn protect_admin_path(path: &Path) -> Result<(), String> {
    let wide = wide(path);
    unsafe {
        let admin = well_known(WinBuiltinAdministratorsSid)?;
        let system = well_known(WinLocalSystemSid)?;
        enable_owner_privileges()?;
        let directory = path.is_dir();
        let entries = [explicit(&admin, directory), explicit(&system, directory)];
        let mut acl = std::ptr::null_mut();
        let set = SetEntriesInAclW(Some(&entries), None, &mut acl);
        if set.0 != 0 {
            return Err(format!("SetEntriesInAclW failed: {}", set.0));
        }
        let status = SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OBJECT_SECURITY_INFORMATION(
                OWNER_SECURITY_INFORMATION.0
                    | DACL_SECURITY_INFORMATION.0
                    | PROTECTED_DACL_SECURITY_INFORMATION.0,
            ),
            Some(PSID(admin.as_ptr() as *mut _)),
            None,
            Some(acl),
            None,
        );
        let _ = LocalFree(Some(HLOCAL(acl as *mut _)));
        if status.0 != 0 {
            return Err(format!("SetNamedSecurityInfoW failed: {}", status.0));
        }
    }
    admin_path_ok(path)
}

pub fn trusted_path_ok(path: &Path, allow_engine_write: bool) -> Result<(), String> {
    let engine = if allow_engine_write {
        crate::engine::engine_sid().ok()
    } else {
        None
    };
    path_ok(path, engine.as_deref())
}

pub fn admin_path_ok(path: &Path) -> Result<(), String> {
    path_ok(path, None)
}

fn path_ok(path: &Path, engine: Option<&[u8]>) -> Result<(), String> {
    let wide = wide(path);
    unsafe {
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OBJECT_SECURITY_INFORMATION(OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0),
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            &mut descriptor,
        );
        if status.0 != 0 {
            return Err(format!(
                "cannot read security descriptor for {}",
                path.display()
            ));
        }
        let admin = well_known(WinBuiltinAdministratorsSid)?;
        let system = well_known(WinLocalSystemSid)?;
        let owner_ok = EqualSid(owner, PSID(admin.as_ptr() as *mut _)).is_ok()
            || EqualSid(owner, PSID(system.as_ptr() as *mut _)).is_ok()
            || engine
                .is_some_and(|engine| EqualSid(owner, PSID(engine.as_ptr() as *mut _)).is_ok());
        let mut problem = None;
        if !owner_ok {
            problem = Some(format!(
                "{} is not owned by Administrators or SYSTEM",
                path.display()
            ));
        } else if dacl.is_null() {
            problem = Some(format!("{} has no DACL", path.display()));
        } else if let Err(reason) = dacl_grants_write(dacl, &admin, &system, engine) {
            problem = Some(format!("{} {reason}", path.display()));
        }
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        match problem {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }
}

unsafe fn dacl_grants_write(
    dacl: *mut ACL,
    admin: &[u8],
    system: &[u8],
    engine: Option<&[u8]>,
) -> Result<(), String> {
    let mut info = ACL_SIZE_INFORMATION::default();
    unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut _,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
        .map_err(|e| format!("GetAclInformation failed: {e}"))?;
        for index in 0..info.AceCount {
            let mut ace = std::ptr::null_mut();
            GetAce(dacl, index, &mut ace).map_err(|e| format!("GetAce failed: {e}"))?;
            let header = &*(ace as *const ACE_HEADER);
            if header.AceType != 0 {
                continue;
            }
            let allowed = &*(ace as *const windows::Win32::Security::ACCESS_ALLOWED_ACE);
            if allowed.Mask & WRITE_MASK == 0 {
                continue;
            }
            let sid = PSID(&allowed.SidStart as *const u32 as *mut _);
            let trusted = EqualSid(sid, PSID(admin.as_ptr() as *mut _)).is_ok()
                || EqualSid(sid, PSID(system.as_ptr() as *mut _)).is_ok()
                || engine
                    .is_some_and(|engine| EqualSid(sid, PSID(engine.as_ptr() as *mut _)).is_ok());
            if !trusted {
                return Err("grants write access to a non-administrator".into());
            }
        }
    }
    Ok(())
}

unsafe fn well_known(
    kind: windows::Win32::Security::WELL_KNOWN_SID_TYPE,
) -> Result<Vec<u8>, String> {
    let mut sid = vec![0u8; 68];
    let mut len = sid.len() as u32;
    unsafe {
        CreateWellKnownSid(kind, None, Some(PSID(sid.as_mut_ptr() as *mut _)), &mut len)
            .map_err(|e| format!("CreateWellKnownSid failed: {e}"))?;
    }
    sid.truncate(len as usize);
    Ok(sid)
}

fn enable_owner_privileges() -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
        let result = (|| {
            for name in [SE_TAKE_OWNERSHIP_NAME, SE_RESTORE_NAME] {
                let mut luid = LUID::default();
                LookupPrivilegeValueW(windows::core::PCWSTR::null(), name, &mut luid)
                    .map_err(|e| format!("LookupPrivilegeValueW failed: {e}"))?;
                let privileges = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None)
                    .map_err(|e| format!("AdjustTokenPrivileges failed: {e}"))?;
            }
            Ok(())
        })();
        let _ = CloseHandle(token);
        result
    }
}

fn explicit(sid: &[u8], directory: bool) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0x001F_01FF, // FILE_ALL_ACCESS
        grfAccessMode: SET_ACCESS,
        grfInheritance: if directory {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            windows::Win32::Security::ACE_FLAGS(0)
        },
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: windows::core::PWSTR(sid.as_ptr() as *mut u16),
            ..Default::default()
        },
    }
}

/// Add one allow ACE for the engine account. Existing administrator ACEs stay.
pub fn grant_engine_ace(path: &Path, mask: u32, inherit: bool) -> Result<(), String> {
    let inheritance = if inherit {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        ACE_FLAGS(0)
    };
    grant_engine_ace_with(path, mask, inheritance)
}

/// Let files created later in this directory inherit engine access.
/// Subdirectories do not inherit it, so a sibling state directory stays closed.
/// This ACE is appended. `SET_ACCESS` would replace the engine's directory ACE,
/// and an inherit-only ACE does not let the engine open the directory.
pub fn grant_engine_file_inherit(path: &Path, mask: u32) -> Result<(), String> {
    append_engine_ace(
        path,
        mask,
        ACE_FLAGS(OBJECT_INHERIT_ACE.0 | INHERIT_ONLY_ACE.0),
    )
}

fn append_engine_ace(path: &Path, mask: u32, inheritance: ACE_FLAGS) -> Result<(), String> {
    let sid = crate::engine::engine_sid()?;
    let wide = wide(path);
    unsafe {
        enable_owner_privileges()?;
        let mut old_dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OBJECT_SECURITY_INFORMATION(DACL_SECURITY_INFORMATION.0),
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut descriptor,
        );
        if status.0 != 0 {
            return Err(format!("cannot read DACL for {}", path.display()));
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        if !old_dacl.is_null() {
            GetAclInformation(
                old_dacl,
                &mut info as *mut _ as *mut _,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
            .map_err(|e| format!("GetAclInformation failed: {e}"))?;
        }
        let sid_len = GetLengthSid(PSID(sid.as_ptr() as *mut _));
        let ace_len = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>()
            + sid_len as usize;
        let new_len = info.AclBytesInUse as usize + ace_len;
        let mut buffer = vec![0u8; new_len.max(std::mem::size_of::<ACL>())];
        let new_acl = buffer.as_mut_ptr().cast::<ACL>();
        let built = (|| {
            InitializeAcl(new_acl, buffer.len() as u32, ACL_REVISION)
                .map_err(|e| format!("InitializeAcl failed: {e}"))?;
            if !old_dacl.is_null() {
                for index in 0..info.AceCount {
                    let mut ace = std::ptr::null_mut();
                    GetAce(old_dacl, index, &mut ace).map_err(|e| format!("GetAce failed: {e}"))?;
                    let header = &*(ace as *const ACE_HEADER);
                    AddAce(
                        new_acl,
                        ACL_REVISION,
                        u32::MAX,
                        ace,
                        u32::from(header.AceSize),
                    )
                    .map_err(|e| format!("AddAce failed: {e}"))?;
                }
            }
            AddAccessAllowedAceEx(
                new_acl,
                ACL_REVISION,
                inheritance,
                mask,
                PSID(sid.as_ptr() as *mut _),
            )
            .map_err(|e| format!("AddAccessAllowedAceEx failed: {e}"))?;
            Ok(())
        })();
        if let Err(reason) = built {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            return Err(reason);
        }
        let applied = SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_acl),
            None,
        );
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        if applied.0 != 0 {
            return Err(format!("SetNamedSecurityInfoW failed: {}", applied.0));
        }
    }
    Ok(())
}

fn grant_engine_ace_with(path: &Path, mask: u32, inheritance: ACE_FLAGS) -> Result<(), String> {
    let sid = crate::engine::engine_sid()?;
    let wide = wide(path);
    unsafe {
        enable_owner_privileges()?;
        let mut old_dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OBJECT_SECURITY_INFORMATION(DACL_SECURITY_INFORMATION.0),
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut descriptor,
        );
        if status.0 != 0 {
            return Err(format!("cannot read DACL for {}", path.display()));
        }
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: SET_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: windows::Win32::Security::Authorization::TRUSTEE_IS_USER,
                ptstrName: windows::core::PWSTR(sid.as_ptr() as *mut u16),
                ..Default::default()
            },
        };
        let mut acl = std::ptr::null_mut();
        let set = SetEntriesInAclW(Some(&[entry]), Some(old_dacl), &mut acl);
        if set.0 != 0 {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            return Err(format!("SetEntriesInAclW failed: {}", set.0));
        }
        let applied = SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl),
            None,
        );
        let _ = LocalFree(Some(HLOCAL(acl as *mut _)));
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        if applied.0 != 0 {
            return Err(format!("SetNamedSecurityInfoW failed: {}", applied.0));
        }
    }
    Ok(())
}

pub fn grant_engine_read(path: &Path) -> Result<(), String> {
    const READ: u32 = 0x0012_0089;
    grant_engine_ace(path, READ, false)
}

pub fn grant_engine_access(state_dir: &Path, db: &Path, policy: &Path) -> Result<(), String> {
    const READ_EXECUTE: u32 = 0x0012_00A9;
    const DB_DIR_SHARED: u32 = 0x0012_00A3; // read, traverse, add file; no delete-child
    const MODIFY: u32 = 0x0013_01BF;
    grant_engine_ace(state_dir, READ_EXECUTE, true)?;
    if let Some(parent) = policy.parent() {
        grant_engine_ace(parent, READ_EXECUTE, false)?;
    }
    grant_engine_ace(policy, READ_EXECUTE, false)?;
    let db_dir = db.parent().unwrap_or(db);
    let shared = state_dir.starts_with(db_dir) || policy.starts_with(db_dir);
    // A shared parent also holds the policy and the state directory. Directory
    // access stays on this folder. New queue files inherit engine modify.
    // Existing policy and state keep their protected administrator DACLs.
    if shared {
        grant_engine_ace(db_dir, DB_DIR_SHARED, false)?;
        grant_engine_file_inherit(db_dir, MODIFY)?;
    } else {
        grant_engine_ace(db_dir, MODIFY, true)?;
    }
    if !db.exists() {
        std::fs::File::create(db).map_err(|e| format!("cannot create {}: {e}", db.display()))?;
    }
    for path in [db.to_path_buf(), sidecar(db, "-wal"), sidecar(db, "-shm")] {
        if path.exists() {
            grant_engine_ace(&path, MODIFY, false)?;
        }
    }
    trusted_path_ok(state_dir, false)?;
    trusted_path_ok(db_dir, true)?;
    Ok(())
}

fn sidecar(db: &Path, suffix: &str) -> std::path::PathBuf {
    let mut path = db.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
