//! Minimal HKLM registry access for the hot paths (NRPT checks every few seconds, search lists,
//! saved adapter settings) and the tray Run value, without spawning PowerShell.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ,
    RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ, RegCloseKey, RegDeleteKeyValueW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegSetKeyValueW,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Names of the subkeys of `HKLM\path`; `None` when the key does not exist.
pub fn subkeys(path: &str) -> Option<Vec<String>> {
    let wpath = wide(path);
    let mut key: HKEY = ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wpath.as_ptr(), 0, KEY_READ, &mut key) } != ERROR_SUCCESS {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = [0u16; 512];
    for i in 0.. {
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                key,
                i,
                buf.as_mut_ptr(),
                &mut len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    unsafe { RegCloseKey(key) };
    Some(out)
}

/// Raw string data of `HKLM\path\value` (REG_SZ, REG_EXPAND_SZ unexpanded, or REG_MULTI_SZ).
fn read_raw(path: &str, value: &str) -> Option<(u32, Vec<u16>)> {
    let wpath = wide(path);
    let wvalue = wide(value);
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_MULTI_SZ | RRF_NOEXPAND;
    let mut size = 0u32;
    let mut ty = 0u32;
    let rc = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, wpath.as_ptr(), wvalue.as_ptr(), flags, &mut ty, ptr::null_mut(), &mut size)
    };
    if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
        return None;
    }
    for _ in 0..4 {
        let mut buf = vec![0u16; (size as usize).div_ceil(2) + 2];
        let mut bytes = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wpath.as_ptr(),
                wvalue.as_ptr(),
                flags,
                &mut ty,
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if rc == ERROR_SUCCESS {
            buf.truncate((bytes as usize).div_ceil(2));
            return Some((ty, buf));
        }
        if rc != ERROR_MORE_DATA {
            return None;
        }
        size = bytes;
    }
    None
}

/// A string value; REG_MULTI_SZ values are joined with commas.
pub fn read_string(path: &str, value: &str) -> Option<String> {
    let (ty, buf) = read_raw(path, value)?;
    match ty {
        REG_SZ | REG_EXPAND_SZ => Some(from_wide(&buf)),
        REG_MULTI_SZ => Some(split_multi(&buf).join(",")),
        _ => None,
    }
}

/// A list value: REG_MULTI_SZ items, or a REG_SZ split on commas, semicolons and whitespace.
pub fn read_list(path: &str, value: &str) -> Option<Vec<String>> {
    let (ty, buf) = read_raw(path, value)?;
    match ty {
        REG_MULTI_SZ => Some(split_multi(&buf)),
        REG_SZ | REG_EXPAND_SZ => Some(split_list(&from_wide(&buf))),
        _ => None,
    }
}

fn split_multi(buf: &[u16]) -> Vec<String> {
    buf.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

/// Splits registry list strings such as `10.0.0.1,10.0.0.2`, `a.example b.example` or `1.1.1.1;::1`.
pub fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|p| !p.is_empty()).map(str::to_string).collect()
}

pub fn set_string(path: &str, value: &str, data: &str) -> io::Result<()> {
    let wpath = wide(path);
    let wvalue = wide(value);
    let wdata = wide(data);
    let rc = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            wpath.as_ptr(),
            wvalue.as_ptr(),
            REG_SZ,
            wdata.as_ptr().cast(),
            (wdata.len() * 2) as u32,
        )
    };
    if rc == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(rc as i32)) }
}

/// Deletes `HKLM\path\value`; `Ok(false)` when it did not exist.
pub fn delete_value(path: &str, value: &str) -> io::Result<bool> {
    let wpath = wide(path);
    let wvalue = wide(value);
    match unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, wpath.as_ptr(), wvalue.as_ptr()) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        rc => Err(io::Error::from_raw_os_error(rc as i32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_well_known_values() {
        let v = read_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName").unwrap();
        assert!(v.contains("Windows"), "{v}");
        let keys = subkeys(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces").unwrap();
        assert!(keys.iter().all(|k| k.starts_with('{')), "{keys:?}");
        assert!(subkeys(r"SOFTWARE\ItsAlwaysDNS-does-not-exist").is_none());
        assert!(read_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "no-such-value").is_none());
    }

    #[test]
    fn list_splitting() {
        assert_eq!(split_list("10.0.0.1,10.0.0.2"), vec!["10.0.0.1", "10.0.0.2"]);
        assert_eq!(split_list(" 127.0.0.1;::1 "), vec!["127.0.0.1", "::1"]);
        assert_eq!(split_list("a.example b.example"), vec!["a.example", "b.example"]);
        assert!(split_list("").is_empty());
    }
}
