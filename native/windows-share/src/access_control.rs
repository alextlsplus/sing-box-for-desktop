use std::cmp::Reverse;
use std::ffi::c_void;
use std::fs::{self, File, Metadata, OpenOptions};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use napi::{Error, Result as NapiResult, Status};
use napi_derive::napi;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACL, ACL_REVISION, AddAccessAllowedAceEx,
    CONTAINER_INHERIT_ACE, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetLengthSid,
    GetTokenInformation, InitializeAcl, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES, READ_CONTROL,
    WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

// SIDs and ACLs must be DWORD aligned, so their storage is a Vec<u32>.
struct Sid(Vec<u32>);

impl Sid {
    fn as_psid(&self) -> PSID {
        PSID(self.0.as_ptr().cast_mut().cast::<c_void>())
    }

    fn length(&self) -> u32 {
        unsafe { GetLengthSid(self.as_psid()) }
    }

    fn copy_from(source: PSID) -> windows::core::Result<Self> {
        let length = unsafe { GetLengthSid(source) };
        let mut storage = vec![0u32; (length as usize).div_ceil(size_of::<u32>())];
        unsafe {
            CopySid(length, PSID(storage.as_mut_ptr().cast()), source)?;
        }
        Ok(Self(storage))
    }

    fn well_known(kind: WELL_KNOWN_SID_TYPE) -> windows::core::Result<Self> {
        let mut length = SECURITY_MAX_SID_SIZE;
        let mut storage = vec![0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<u32>())];
        unsafe {
            CreateWellKnownSid(kind, None, Some(PSID(storage.as_mut_ptr().cast())), &mut length)?;
        }
        Ok(Self(storage))
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

// The process token's user, which is what
// [System.Security.Principal.WindowsIdentity]::GetCurrent().User returned to
// the previous implementation (the main thread never impersonates).
fn current_user_sid() -> windows::core::Result<Sid> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
    }
    let token = OwnedHandle(token);
    let mut length = 0u32;
    // The size query fails with ERROR_INSUFFICIENT_BUFFER by design.
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut length) };
    // u64 storage keeps the pointer inside TOKEN_USER aligned.
    let mut storage = vec![0u64; (length as usize).div_ceil(size_of::<u64>()).max(1)];
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(storage.as_mut_ptr().cast()),
            length,
            &mut length,
        )?;
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        Sid::copy_from(user.User.Sid)
    }
}

struct Acl(Vec<u32>);

impl Acl {
    // One FILE_ALL_ACCESS allow entry per SID, in order. FILE_ALL_ACCESS is
    // FileSystemRights.FullControl (0x1F01FF).
    fn allow_full_control(sids: &[&Sid], flags: ACE_FLAGS) -> windows::core::Result<Self> {
        let entry_header = size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>();
        let length = sids
            .iter()
            .map(|sid| entry_header + sid.length() as usize)
            .sum::<usize>()
            + size_of::<ACL>();
        let length = length.next_multiple_of(size_of::<u32>());
        let mut storage = vec![0u32; length / size_of::<u32>()];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        unsafe {
            InitializeAcl(acl, length as u32, ACL_REVISION)?;
            for sid in sids {
                AddAccessAllowedAceEx(acl, ACL_REVISION, flags, FILE_ALL_ACCESS.0, sid.as_psid())?;
            }
        }
        Ok(Self(storage))
    }

    fn as_ptr(&self) -> *const ACL {
        self.0.as_ptr().cast()
    }
}

struct Policy {
    owner: Sid,
    directory_acl: Acl,
    file_acl: Acl,
}

impl Policy {
    fn new() -> Result<Self, String> {
        let owner = current_user_sid().map_err(|error| format!("get the current user: {error}"))?;
        let system = Sid::well_known(WinLocalSystemSid)
            .map_err(|error| format!("create the SYSTEM SID: {error}"))?;
        let administrators = Sid::well_known(WinBuiltinAdministratorsSid)
            .map_err(|error| format!("create the Administrators SID: {error}"))?;
        let principals = [&owner, &system, &administrators];
        let directory_acl =
            Acl::allow_full_control(&principals, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                .map_err(|error| format!("build the directory ACL: {error}"))?;
        let file_acl = Acl::allow_full_control(&principals, ACE_FLAGS(0))
            .map_err(|error| format!("build the file ACL: {error}"))?;
        Ok(Self {
            owner,
            directory_acl,
            file_acl,
        })
    }

    // Owner and a protected DACL in one call, like
    // [System.IO.Directory]::SetAccessControl / [System.IO.File]::SetAccessControl
    // did. SetSecurityInfo propagates the inheritable entries to children the
    // same way SetNamedSecurityInfo does.
    fn apply(&self, file: &File, directory: bool) -> windows::core::Result<()> {
        let acl = if directory {
            &self.directory_acl
        } else {
            &self.file_acl
        };
        unsafe {
            SetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(self.owner.as_psid()),
                None,
                Some(acl.as_ptr()),
                None,
            )
            .ok()
        }
    }
}

fn is_reparse_point(metadata: &Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

// The attributes of the path itself, the same check Get-Item made for the
// previous implementation; a reparse point reports its own attributes here.
fn path_is_reparse_point(path: &Path) -> Result<bool, String> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let attributes = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(format!(
            "inspect {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

// Opens the entry itself, never a reparse point's target, with only the
// rights needed to replace its owner and DACL. Checking the opened handle
// closes the window between the reparse point scan and the change.
fn open_for_security(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
}

// Every entry below root, refusing the whole tree if any entry is a reparse
// point, before anything is modified.
fn collect_entries(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let listing = fs::read_dir(&directory)
            .map_err(|error| format!("list {}: {error}", directory.display()))?;
        for entry in listing {
            let entry = entry.map_err(|error| format!("list {}: {error}", directory.display()))?;
            let path = entry.path();
            // From the directory listing itself; reparse points are not followed.
            let metadata = entry
                .metadata()
                .map_err(|error| format!("inspect {}: {error}", path.display()))?;
            if is_reparse_point(&metadata) {
                return Err(format!(
                    "The sing-box user data directory contains a reparse point: {}",
                    path.display()
                ));
            }
            if metadata.is_dir() {
                pending.push(path.clone());
            }
            entries.push(path);
        }
    }
    Ok(entries)
}

fn utf16_length(path: &Path) -> usize {
    path.as_os_str().encode_wide().count()
}

fn secure(root: &Path, include_existing_entries: bool) -> Result<(), String> {
    if root.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err("the sing-box user data path contains a NUL character".to_owned());
    }
    let policy = Policy::new()?;
    if path_is_reparse_point(root)? {
        return Err("The sing-box user data directory is a reparse point".to_owned());
    }
    let root_file =
        open_for_security(root).map_err(|error| format!("open {}: {error}", root.display()))?;
    let root_metadata = root_file
        .metadata()
        .map_err(|error| format!("inspect {}: {error}", root.display()))?;
    if is_reparse_point(&root_metadata) {
        return Err("The sing-box user data directory is a reparse point".to_owned());
    }
    if !root_metadata.is_dir() {
        return Err(format!("{} is not a directory", root.display()));
    }

    if include_existing_entries {
        let mut entries = collect_entries(root)?;
        // Deepest entries first, as the previous implementation did.
        entries.sort_by_cached_key(|path| Reverse(utf16_length(path)));
        for path in &entries {
            let file = open_for_security(path)
                .map_err(|error| format!("open {}: {error}", path.display()))?;
            let metadata = file
                .metadata()
                .map_err(|error| format!("inspect {}: {error}", path.display()))?;
            if is_reparse_point(&metadata) {
                return Err(format!(
                    "The sing-box user data directory contains a reparse point: {}",
                    path.display()
                ));
            }
            policy
                .apply(&file, metadata.is_dir())
                .map_err(|error| format!("secure {}: {error}", path.display()))?;
        }
    }

    policy
        .apply(&root_file, true)
        .map_err(|error| format!("secure {}: {error}", root.display()))
}

/// Makes `path` owned by the current user with a protected DACL that grants
/// full control to the current user, SYSTEM and Administrators only. With
/// `include_existing_entries`, every existing entry below it gets the same
/// owner and DACL first. Fails before changing anything when `path` or any
/// entry below it is a reparse point.
#[napi]
pub fn secure_user_data_directory(path: String, include_existing_entries: bool) -> NapiResult<()> {
    secure(Path::new(&path), include_existing_entries)
        .map_err(|message| Error::new(Status::GenericFailure, message))
}
