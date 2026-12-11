// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 Joel Blackthorne
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Safe Rust wrappers around macOS `IOKit` and `CoreFoundation` C APIs.
//!
//! Provides RAII ownership guards ([`CfOwned`] and [`IoObject`]) to guarantee
//! deterministic `CFRelease` / `IOObjectRelease` cleanup, dictionary value
//! extractors for `PerformanceStatistics` and device metadata, and recursive
//! IORegistry plane traversal helpers (`IOService`, `IODeviceTree`, `IOUSB`).

#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};

pub type CFTypeRef = *const c_void;
pub type CFDictionaryRef = *const c_void;
pub type CFMutableDictionaryRef = *mut c_void;
pub type CFStringRef = *const c_void;
pub type CFNumberRef = *const c_void;
pub type CFAllocatorRef = *const c_void;
pub type CFIndex = isize;
pub type CFStringEncoding = u32;
pub type CFNumberType = isize;

pub type mach_port_t = u32;
pub type io_object_t = mach_port_t;
pub type io_iterator_t = io_object_t;
pub type io_registry_entry_t = io_object_t;
pub type kern_return_t = i32;

pub const kCFStringEncodingUTF8: CFStringEncoding = 0x0800_0100;
pub const kCFNumberSInt64Type: CFNumberType = 4;
pub const kCFNumberFloat64Type: CFNumberType = 6;
pub const kIOMainPortDefault: mach_port_t = 0;
pub const KERN_SUCCESS: kern_return_t = 0;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    pub fn CFRelease(cf: CFTypeRef);
    pub fn CFGetTypeID(cf: CFTypeRef) -> usize;
    pub fn CFStringGetTypeID() -> usize;
    pub fn CFNumberGetTypeID() -> usize;
    pub fn CFDictionaryGetTypeID() -> usize;
    pub fn CFBooleanGetTypeID() -> usize;
    pub fn CFDataGetTypeID() -> usize;

    pub fn CFBooleanGetValue(boolean: CFTypeRef) -> bool;
    pub fn CFDataGetLength(the_data: CFTypeRef) -> CFIndex;
    pub fn CFDataGetBytePtr(the_data: CFTypeRef) -> *const u8;

    pub fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const c_char,
        encoding: CFStringEncoding,
    ) -> CFStringRef;
    pub fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: CFStringEncoding,
    ) -> bool;

    pub fn CFDictionaryGetCount(the_dict: CFDictionaryRef) -> CFIndex;
    pub fn CFDictionaryGetKeysAndValues(
        the_dict: CFDictionaryRef,
        keys: *mut CFTypeRef,
        values: *mut CFTypeRef,
    );
    pub fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    pub fn CFNumberGetValue(
        number: CFNumberRef,
        the_type: CFNumberType,
        value_ptr: *mut c_void,
    ) -> bool;

    pub fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    pub fn IOServiceGetMatchingServices(
        main_port: mach_port_t,
        matching: CFDictionaryRef,
        existing: *mut io_iterator_t,
    ) -> kern_return_t;
    pub fn IOIteratorNext(iterator: io_iterator_t) -> io_object_t;
    pub fn IOObjectRelease(object: io_object_t) -> kern_return_t;
    pub fn IOObjectCopyClass(object: io_object_t) -> CFStringRef;
    pub fn IORegistryGetRootEntry(main_port: mach_port_t) -> io_registry_entry_t;
    pub fn IORegistryEntryGetName(
        entry: io_registry_entry_t,
        name: *mut c_char,
    ) -> kern_return_t;
    pub fn IORegistryEntryGetRegistryEntryID(
        entry: io_registry_entry_t,
        entry_id: *mut u64,
    ) -> kern_return_t;
    pub fn IORegistryEntryGetChildIterator(
        entry: io_registry_entry_t,
        plane: *const c_char,
        iterator: *mut io_iterator_t,
    ) -> kern_return_t;
    pub fn IORegistryEntryCreateCFProperties(
        entry: io_registry_entry_t,
        properties: *mut CFMutableDictionaryRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> kern_return_t;
}

/// RAII wrapper for owned CoreFoundation objects.
pub struct CfOwned(CFTypeRef);

impl CfOwned {
    pub fn new(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }

    pub fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        unsafe {
            if !self.0.is_null() {
                CFRelease(self.0);
            }
        }
    }
}

/// RAII wrapper for an owned IOKit object handle.
pub struct IoObject(io_object_t);

impl IoObject {
    pub fn new(handle: io_object_t) -> Option<Self> {
        if handle == 0 {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn raw(&self) -> io_object_t {
        self.0
    }
}

impl Drop for IoObject {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        unsafe {
            if self.0 != 0 {
                IOObjectRelease(self.0);
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn make_cf_string(s: &str) -> Option<CfOwned> {
    let cstr = CString::new(s).ok()?;
    let cf = unsafe {
        CFStringCreateWithCString(std::ptr::null(), cstr.as_ptr(), kCFStringEncodingUTF8)
    };
    CfOwned::new(cf)
}

#[cfg(target_os = "macos")]
pub fn cf_string_to_rust(cf: CFTypeRef) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFStringGetTypeID() {
            return None;
        }
        let mut buf = [0u8; 512];
        let ok = CFStringGetCString(
            cf,
            buf.as_mut_ptr() as *mut c_char,
            buf.len() as CFIndex,
            kCFStringEncodingUTF8,
        );
        if ok {
            let cstr = CStr::from_ptr(buf.as_ptr() as *const c_char);
            Some(cstr.to_string_lossy().into_owned())
        } else {
            None
        }
    }
}

#[cfg(target_os = "macos")]
pub fn cf_number_to_i64(cf: CFTypeRef) -> Option<i64> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFNumberGetTypeID() {
            return None;
        }
        let mut val: i64 = 0;
        if CFNumberGetValue(
            cf,
            kCFNumberSInt64Type,
            &mut val as *mut i64 as *mut c_void,
        ) {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(target_os = "macos")]
pub fn cf_number_to_f64(cf: CFTypeRef) -> Option<f64> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFNumberGetTypeID() {
            return None;
        }
        let mut val: f64 = 0.0;
        if CFNumberGetValue(
            cf,
            kCFNumberFloat64Type,
            &mut val as *mut f64 as *mut c_void,
        ) {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(target_os = "macos")]
pub fn dict_get_value(dict: CFDictionaryRef, key: &str) -> Option<CFTypeRef> {
    if dict.is_null() {
        return None;
    }
    let cf_key = make_cf_string(key)?;
    let val = unsafe { CFDictionaryGetValue(dict, cf_key.as_ptr()) };
    if val.is_null() {
        None
    } else {
        Some(val)
    }
}

#[cfg(target_os = "macos")]
pub fn dict_get_string(dict: CFDictionaryRef, key: &str) -> Option<String> {
    dict_get_value(dict, key).and_then(cf_string_to_rust)
}

#[cfg(target_os = "macos")]
pub fn dict_get_i64(dict: CFDictionaryRef, key: &str) -> Option<i64> {
    dict_get_value(dict, key).and_then(cf_number_to_i64)
}

#[cfg(target_os = "macos")]
pub fn dict_get_f64(dict: CFDictionaryRef, key: &str) -> Option<f64> {
    dict_get_value(dict, key).and_then(cf_number_to_f64)
}

#[cfg(target_os = "macos")]
pub fn dict_get_dict(dict: CFDictionaryRef, key: &str) -> Option<CFDictionaryRef> {
    let val = dict_get_value(dict, key)?;
    unsafe {
        if CFGetTypeID(val) == CFDictionaryGetTypeID() {
            Some(val)
        } else {
            None
        }
    }
}

/// Visits every IOKit service matching `class_name` and passes its properties CFDictionary.
#[cfg(target_os = "macos")]
pub fn visit_matching_services<F>(class_name: &str, mut f: F)
where
    F: FnMut(CFDictionaryRef),
{
    let Ok(c_class) = CString::new(class_name) else {
        return;
    };
    unsafe {
        let matching = IOServiceMatching(c_class.as_ptr());
        if matching.is_null() {
            return;
        }
        // IOServiceGetMatchingServices consumes one reference to `matching`.
        let mut iter: io_iterator_t = 0;
        let kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &mut iter);
        if kr != KERN_SUCCESS {
            return;
        }
        let Some(iter_guard) = IoObject::new(iter) else {
            return;
        };
        loop {
            let entry = IOIteratorNext(iter_guard.raw());
            let Some(entry_guard) = IoObject::new(entry) else {
                break;
            };
            let mut props: CFMutableDictionaryRef = std::ptr::null_mut();
            let res = IORegistryEntryCreateCFProperties(
                entry_guard.raw(),
                &mut props,
                std::ptr::null(),
                0,
            );
            if res == KERN_SUCCESS && !props.is_null() {
                if let Some(owned) = CfOwned::new(props as CFTypeRef) {
                    f(owned.as_ptr());
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn entry_name(entry: io_registry_entry_t) -> String {
    let mut buf = [0 as c_char; 128];
    let kr = unsafe { IORegistryEntryGetName(entry, buf.as_mut_ptr()) };
    if kr == KERN_SUCCESS {
        unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
    } else {
        "Unknown".to_string()
    }
}

#[cfg(target_os = "macos")]
pub fn entry_class(entry: io_registry_entry_t) -> String {
    let cf = unsafe { IOObjectCopyClass(entry) };
    if let Some(owned) = CfOwned::new(cf) {
        cf_string_to_rust(owned.as_ptr()).unwrap_or_else(|| "IOObject".to_string())
    } else {
        "IOObject".to_string()
    }
}

#[cfg(target_os = "macos")]
pub fn entry_id(entry: io_registry_entry_t) -> u64 {
    let mut id: u64 = 0;
    let kr = unsafe { IORegistryEntryGetRegistryEntryID(entry, &mut id) };
    if kr == KERN_SUCCESS { id } else { 0 }
}

/// Formats a CoreFoundation value into a concise human-readable string (strings, numbers,
/// booleans, and printable ASCII/UTF-8 CFData such as IODeviceTree `compatible`/`model`).
#[cfg(target_os = "macos")]
pub fn cf_value_to_display(cf: CFTypeRef) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        let tid = CFGetTypeID(cf);
        if tid == CFStringGetTypeID() {
            let s = cf_string_to_rust(cf)?;
            if s.is_empty() {
                return None;
            }
            return Some(s);
        }
        if tid == CFNumberGetTypeID() {
            if let Some(v) = cf_number_to_i64(cf) {
                return Some(v.to_string());
            }
            if let Some(v) = cf_number_to_f64(cf) {
                return Some(format!("{v:.3}"));
            }
            return None;
        }
        if tid == CFBooleanGetTypeID() {
            return Some(if CFBooleanGetValue(cf) { "Yes" } else { "No" }.to_string());
        }
        if tid == CFDataGetTypeID() {
            let len = CFDataGetLength(cf);
            if len <= 0 || len > 128 {
                return if len > 0 {
                    Some(format!("<{len} bytes>"))
                } else {
                    None
                };
            }
            let ptr = CFDataGetBytePtr(cf);
            if ptr.is_null() {
                return None;
            }
            let bytes = std::slice::from_raw_parts(ptr, len as usize);
            // Many IODeviceTree properties are NUL-separated ASCII strings (e.g. `compatible`).
            let parts: Vec<String> = bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| {
                    if s.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                        String::from_utf8(s.to_vec()).ok()
                    } else {
                        None
                    }
                })
                .collect();
            if !parts.is_empty() && bytes.iter().all(|&b| b == 0 || (0x20..=0x7E).contains(&b)) {
                return Some(parts.join(", "));
            }
            if bytes.len() <= 16 {
                let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                return Some(format!("0x{}", hex.join("")));
            }
            return Some(format!("<{len} bytes>"));
        }
    }
    None
}

/// Extracts scalar/string properties from an IOKit registry entry as sorted `(key, value)` pairs.
#[cfg(target_os = "macos")]
pub fn entry_properties(entry: io_registry_entry_t, max_props: usize) -> Vec<(String, String)> {
    let mut props_ptr: CFMutableDictionaryRef = std::ptr::null_mut();
    let res = unsafe {
        IORegistryEntryCreateCFProperties(entry, &mut props_ptr, std::ptr::null(), 0)
    };
    if res != KERN_SUCCESS || props_ptr.is_null() {
        return Vec::new();
    }
    let Some(owned) = CfOwned::new(props_ptr as CFTypeRef) else {
        return Vec::new();
    };
    let dict = owned.as_ptr();
    let count = unsafe { CFDictionaryGetCount(dict) };
    if count <= 0 {
        return Vec::new();
    }
    let n = (count as usize).min(256);
    let mut keys: Vec<CFTypeRef> = vec![std::ptr::null(); n];
    let mut vals: Vec<CFTypeRef> = vec![std::ptr::null(); n];
    if count as usize <= n {
        unsafe {
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), vals.as_mut_ptr());
        }
    } else {
        let mut all_keys: Vec<CFTypeRef> = vec![std::ptr::null(); count as usize];
        let mut all_vals: Vec<CFTypeRef> = vec![std::ptr::null(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, all_keys.as_mut_ptr(), all_vals.as_mut_ptr());
        }
        keys = all_keys;
        vals = all_vals;
    }

    let mut out = Vec::new();
    for (k, v) in keys.into_iter().zip(vals.into_iter()) {
        if let Some(key_str) = cf_string_to_rust(k) {
            if let Some(val_str) = cf_value_to_display(v) {
                out.push((key_str, val_str));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.truncate(max_props);
    out
}

/// Lists direct child IOKit entries of `entry` in the given IOKit `plane` (e.g. `"IOService"`,
/// `"IODeviceTree"`, `"IOUSB"`).
#[cfg(target_os = "macos")]
pub fn entry_children(entry: io_registry_entry_t, plane: &str) -> Vec<IoObject> {
    let Ok(c_plane) = CString::new(plane) else {
        return Vec::new();
    };
    let mut iter: io_iterator_t = 0;
    let kr = unsafe { IORegistryEntryGetChildIterator(entry, c_plane.as_ptr(), &mut iter) };
    if kr != KERN_SUCCESS {
        return Vec::new();
    }
    let Some(iter_guard) = IoObject::new(iter) else {
        return Vec::new();
    };
    let mut children = Vec::new();
    loop {
        let child = unsafe { IOIteratorNext(iter_guard.raw()) };
        let Some(child_obj) = IoObject::new(child) else {
            break;
        };
        children.push(child_obj);
    }
    children
}

#[cfg(target_os = "macos")]
pub fn root_entry() -> Option<IoObject> {
    let root = unsafe { IORegistryGetRootEntry(kIOMainPortDefault) };
    IoObject::new(root)
}

#[cfg(target_os = "macos")]
pub fn matching_service_entries(class_name: &str) -> Vec<IoObject> {
    let Ok(c_class) = CString::new(class_name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    unsafe {
        let matching = IOServiceMatching(c_class.as_ptr());
        if matching.is_null() {
            return out;
        }
        let mut iter: io_iterator_t = 0;
        let kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &mut iter);
        if kr != KERN_SUCCESS {
            return out;
        }
        let Some(iter_guard) = IoObject::new(iter) else {
            return out;
        };
        loop {
            let entry = IOIteratorNext(iter_guard.raw());
            let Some(entry_guard) = IoObject::new(entry) else {
                break;
            };
            out.push(entry_guard);
        }
    }
    out
}
