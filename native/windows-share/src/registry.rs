use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use napi::{Error, Result as NapiResult, Status};
use napi_derive::napi;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::PCWSTR;

use crate::registry_data::{DecodedValue, decode_value};

// A value can change size between the size query and the read; retry a few
// times before giving up.
const QUERY_ATTEMPTS: usize = 8;

#[napi(object)]
pub struct RegistryValue {
    /// "string", "integer" or "other".
    pub kind: String,
    pub text: Option<String>,
    pub integer: Option<f64>,
}

struct RegistryKey(HKEY);

impl Drop for RegistryKey {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn wide_string(value: &str) -> Result<Vec<u16>, String> {
    if value.contains('\0') {
        return Err(format!("{value:?} contains a NUL character"));
    }
    Ok(OsStr::new(value).encode_wide().chain(Some(0)).collect())
}

// Always read the native 64-bit view, as the installer writes it with
// SetRegView 64. KEY_WOW64_64KEY is ignored on 32-bit Windows, which matches
// the previous implementation's Registry32 fallback there.
fn open_local_machine_key(sub_key: &str) -> Result<Option<RegistryKey>, String> {
    let sub_key_wide = wide_string(sub_key)?;
    let mut key = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_key_wide.as_ptr()),
            Some(0),
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    status
        .ok()
        .map_err(|error| format!("open HKLM\\{sub_key}: {error}"))?;
    Ok(Some(RegistryKey(key)))
}

fn query_value(key: &RegistryKey, name: &str) -> Result<Option<RegistryValue>, String> {
    let name_wide = wide_string(name)?;
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..QUERY_ATTEMPTS {
        let mut value_type = REG_VALUE_TYPE::default();
        let mut size = u32::try_from(data.len()).map_err(|_| format!("{name} is too large"))?;
        let buffer = if data.is_empty() {
            None
        } else {
            Some(data.as_mut_ptr())
        };
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                PCWSTR(name_wide.as_ptr()),
                None,
                Some(&mut value_type),
                buffer,
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        // Without a buffer the call succeeds and only reports the size.
        if status == ERROR_MORE_DATA || (status.is_ok() && data.is_empty() && size > 0) {
            data.resize(size as usize, 0);
            continue;
        }
        status
            .ok()
            .map_err(|error| format!("read registry value {name}: {error}"))?;
        data.truncate(size as usize);
        let decoded = decode_value(value_type.0, &data)
            .map_err(|message| format!("read registry value {name}: {message}"))?;
        return Ok(Some(match decoded {
            DecodedValue::String(text) => RegistryValue {
                kind: "string".to_owned(),
                text: Some(text),
                integer: None,
            },
            DecodedValue::Integer(integer) => RegistryValue {
                kind: "integer".to_owned(),
                text: None,
                integer: Some(integer as f64),
            },
            DecodedValue::Other => RegistryValue {
                kind: "other".to_owned(),
                text: None,
                integer: None,
            },
        }));
    }
    Err(format!("registry value {name} kept changing while it was read"))
}

/// Reads values below HKEY_LOCAL_MACHINE\{sub_key} in the 64-bit view.
/// Returns null when the key does not exist, otherwise one entry per name,
/// null for a value that does not exist.
#[napi]
pub fn read_local_machine_registry_values(
    sub_key: String,
    names: Vec<String>,
) -> NapiResult<Option<Vec<Option<RegistryValue>>>> {
    let read = || -> Result<Option<Vec<Option<RegistryValue>>>, String> {
        let Some(key) = open_local_machine_key(&sub_key)? else {
            return Ok(None);
        };
        names
            .iter()
            .map(|name| query_value(&key, name))
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    };
    read().map_err(|message| Error::new(Status::GenericFailure, message))
}

/// The ProgramData known folder, the same directory .NET returns for
/// Environment.SpecialFolder.CommonApplicationData.
#[napi]
pub fn common_application_data_directory() -> NapiResult<String> {
    let path = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
        .map_err(|error| {
            Error::new(
                Status::GenericFailure,
                format!("get the ProgramData folder: {error}"),
            )
        })?;
    let result = unsafe { path.to_string() };
    unsafe {
        CoTaskMemFree(Some(path.0.cast_const().cast()));
    }
    result.map_err(|_| {
        Error::new(
            Status::GenericFailure,
            "the ProgramData folder path is not valid UTF-16".to_owned(),
        )
    })
}
